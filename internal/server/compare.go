package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/justpolidor/pratique/internal/policy"

	"github.com/justpolidor/pratique/internal/archive"
	"golang.org/x/mod/semver"
)

// --- Queue

// isPrerelease is deliberately simple. Prereleases of busy packages arrive daily and are rarely
// installed, so they're only inspected when someone asks.
func isPrerelease(eco, version string) bool {
	if eco == "npm" {
		return semver.Prerelease("v"+version) != ""
	}
	return preVersion.MatchString(strings.ToLower(version))
}

var preVersion = regexp.MustCompile(`(a|b|rc|alpha|beta|dev|pre|preview)[._-]?[0-9]*(\+.*)?$|-(alpha|beta|rc|dev|pre)`)

// errReportedMalware stops inspection fetching a version a threat feed has reported. Reading it could
// tell us nothing we don't already know, and known malware shouldn't be pulled onto this server.
var errReportedMalware = errors.New("reported as malware, so it isn't downloaded")

// reportedMalware returns the check every inspection download goes through. It covers OSV and custom
// feeds. When threat data is unavailable it returns an error, so nothing is fetched on a guess.
func (s *Server) reportedMalware(ctx context.Context, eco, name string) (func(string) string, error) {
	mal, err := s.malware(ctx, eco, name, false)
	if err != nil {
		return nil, err
	}
	custom, err := s.customFeedEntries(ctx, eco, name)
	if err != nil {
		return nil, err
	}
	all := append(slices.Clip(mal), custom...)
	return func(version string) string {
		for _, m := range all {
			if m.Matches(version) {
				return m.ID
			}
		}
		return ""
	}, nil
}

// previousVersion is what this release's users upgrade from: the highest lower version published
// before it, so a backport compares with its own line, and the next release with the one before.
func previousVersion(eco string, versions map[string]versionInfo, version string, at time.Time) string {
	best := ""
	for v, info := range versions {
		if v == version || v == "" || isPrerelease(eco, v) || !info.Published.Before(at) {
			continue
		}
		if c, ok := policy.CompareVersions(v, version); !ok || c >= 0 {
			continue
		}
		if best == "" {
			best = v
		} else if c, ok := policy.CompareVersions(v, best); ok && c > 0 {
			best = v
		}
	}
	return best
}

// fetchForCompare gets a release into the store, with the usual host checks, hash verification and
// pinning. Its caller has checked that the release is cleared.
func (s *Server) fetchForCompare(ctx context.Context, a artifactReq) (string, error) {
	if a.Declared == "" {
		return "", errors.New("the registry declares no hash")
	}
	if !s.upstreamAllowed(a.UpstreamURL) {
		return "", errors.New("the metadata points at an unexpected host")
	}
	var sum, pinned string
	var size, evicted int64
	err := s.db.QueryRowContext(ctx, `SELECT sha256, declared, size, evicted_at FROM artifacts WHERE eco=? AND name=? AND file=?`, a.Eco, a.Name, a.File).Scan(&sum, &pinned, &size, &evicted)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		// A registry only sometimes states a size, so the limit is enforced on the download itself.
		a.MaxBytes = archive.MaxBytes
		sum, err = s.download(ctx, a)
		if errors.Is(err, errHashMismatch) {
			s.openIncident(ctx, "hash-mismatch", a.Eco, a.Name, a.Version, a.File+": "+err.Error())
		}
		return sum, err
	case err != nil:
		return "", err
	case pinned != a.Declared:
		s.openIncident(ctx, "hash-changed", a.Eco, a.Name, a.Version, fmt.Sprintf("%s: pinned %s, registry now says %s", a.File, pinned, a.Declared))
		return "", errors.New("the registry changed the hash of a published file")
	case size > archive.MaxBytes:
		return "", archive.ErrSkipped
	case evicted > 0:
		a.MaxBytes = archive.MaxBytes
		fresh, err := s.refetch(ctx, a, sum)
		if errors.Is(err, errFileChanged) {
			s.openIncident(ctx, "hash-changed", a.Eco, a.Name, a.Version, a.File+": a removed file came back different")
		}
		return fresh, err
	}
	return sum, nil
}

// spoolBlob copies a stored file to a local temp file, for formats that need random access.
func (s *Server) spoolBlob(ctx context.Context, sum string) (string, func(), error) {
	rc, _, err := s.store.Open(ctx, sum)
	if err != nil {
		return "", nil, err
	}
	defer rc.Close()
	tmp, err := os.CreateTemp(s.scratch, "incoming-*")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { os.Remove(tmp.Name()) }
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(tmp, h), rc)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil && hex.EncodeToString(h.Sum(nil)) != sum {
		err = errors.New("a stored file doesn't match its hash")
	}
	if err != nil {
		cleanup()
		return "", nil, err
	}
	return tmp.Name(), cleanup, nil
}
