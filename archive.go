package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/mod/semver"
)

// Reading a package never runs it or writes its files out. Everything an archive claims is untrusted,
// so paths are only labels, anything but a plain file is skipped, nested archives aren't opened, and
// these limits apply to every read.
const (
	maxArchiveBytes   = 256 << 20 // larger archives can't be compared
	maxArchiveEntries = 20000
	maxArchiveTotal   = 512 << 20 // uncompressed bytes read from one archive, across all entries
	maxEntryName      = 4096      // a longer entry name makes the archive unreadable
)

// walkArchive calls visit for each plain file. It reads from a local spool file, so zip's random
// access doesn't need a whole package in memory, and nothing inside the archive is written out.
func walkArchive(file, spool string, visit func(name string, size int64, r io.Reader) error) error {
	lower := strings.ToLower(file)
	budget := int64(maxArchiveTotal)
	entries := 0
	check := func(name string) error {
		entries++
		if entries > maxArchiveEntries {
			return fmt.Errorf("%w: too many files in the archive", errArchiveSkipped)
		}
		// Names are kept for the whole walk, and a small archive can hold thousands of huge ones.
		if len(name) > maxEntryName {
			return fmt.Errorf("%w: an entry name is too long", errArchiveOdd)
		}
		if budget <= 0 {
			return fmt.Errorf("%w: the archive is too large once uncompressed", errArchiveSkipped)
		}
		return nil
	}
	switch {
	case strings.HasSuffix(lower, ".tgz") || strings.HasSuffix(lower, ".tar.gz"):
		f, err := os.Open(spool)
		if err != nil {
			return err
		}
		defer f.Close()
		gz, err := gzip.NewReader(f)
		if err != nil {
			return fmt.Errorf("not a gzip archive: %w", err)
		}
		defer gz.Close()
		tr := tar.NewReader(gz)
		for {
			hdr, err := tr.Next()
			if errors.Is(err, io.EOF) {
				return nil
			}
			if err != nil {
				return err
			}
			if err := check(hdr.Name); err != nil {
				return err
			}
			// Everything else is treated as a file, because that's what unpackers do with types such as
			// contiguous files, so an unusual type can't hide content from inspection.
			switch hdr.Typeflag {
			case tar.TypeDir, tar.TypeSymlink, tar.TypeLink, tar.TypeChar, tar.TypeBlock, tar.TypeFifo, tar.TypeXGlobalHeader:
				continue
			}
			// Skipping an entry still decompresses it, so its whole size counts, read or not.
			if hdr.Size > budget {
				return fmt.Errorf("%w: the archive is too large once uncompressed", errArchiveSkipped)
			}
			budget -= hdr.Size
			if err := visit(hdr.Name, hdr.Size, tr); err != nil {
				return err
			}
		}
	case strings.HasSuffix(lower, ".zip") || strings.HasSuffix(lower, ".whl") || strings.HasSuffix(lower, ".egg"):
		zr, err := zip.OpenReader(spool)
		if err != nil {
			return fmt.Errorf("not a zip archive: %w", err)
		}
		defer zr.Close()
		for _, f := range zr.File {
			// Mode bits aren't a reason to skip: installers extract these entries as ordinary files.
			if strings.HasSuffix(f.Name, "/") {
				continue
			}
			if err := check(f.Name); err != nil {
				return err
			}
			rc, err := f.Open()
			if err != nil {
				// Python can read compression Go can't, so skipping just this entry could hide its code.
				return fmt.Errorf("%w: an entry can't be read", errArchiveOdd)
			}
			lr := &io.LimitedReader{R: rc, N: budget}
			err = visit(f.Name, int64(f.UncompressedSize64), lr)
			rc.Close()
			if err != nil {
				return err
			}
			budget = lr.N
		}
		return nil
	}
	return errUnsupportedArchive
}

var errUnsupportedArchive = errors.New("unsupported archive format")

// stripTopFolder removes the wrapping folder most archives have (package/, owner-repo-hash/,
// name-1.0/), so paths line up between releases. It only strips when every file shares it.
func stripTopFolder(paths []string) string {
	top := ""
	for _, p := range paths {
		i := strings.Index(p, "/")
		if i <= 0 {
			return ""
		}
		if top == "" {
			top = p[:i+1]
		} else if !strings.HasPrefix(p, top) {
			return ""
		}
	}
	return top
}

// cleanEntryName only tidies a label. Entry names are never used as filesystem paths.
func cleanEntryName(name string) string {
	name = strings.ToValidUTF8(strings.ReplaceAll(name, "\x00", ""), "?")
	return strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(name, "\\", "/")), "/")
}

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

var (
	errArchiveSkipped = errors.New("too large to inspect")
	errArchiveOdd     = fmt.Errorf("%w: unusual archive", errArchiveSkipped)
)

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
			if m.matches(version) {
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
		if c, ok := compareVersions(v, version); !ok || c >= 0 {
			continue
		}
		if best == "" {
			best = v
		} else if c, ok := compareVersions(v, best); ok && c > 0 {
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
		a.MaxBytes = maxArchiveBytes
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
	case size > maxArchiveBytes:
		return "", errArchiveSkipped
	case evicted > 0:
		a.Repin = sum
		a.MaxBytes = maxArchiveBytes
		fresh, err := s.download(ctx, a)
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
