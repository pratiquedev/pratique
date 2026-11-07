package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	"github.com/justpolidor/pratique/internal/policy"

	"github.com/justpolidor/pratique/internal/archive"
)

// npm's registry lists what a version's manifest says, but clients run what's in the tarball, and
// nothing makes the two agree. So a package can show no install script in its listing and ship one,
// which is known as manifest confusion. This compares them for files already stored, because a client
// asked for them. It never fetches anything, and it only flags what the tarball has that the listing
// doesn't: the registry itself adds to listings, such as an install script for a native build.

const (
	manifestEvery    = time.Minute
	manifestBatch    = 50
	maxManifestBytes = 1 << 20
	manifestBudget   = 30 * time.Second
)

var npmInstallPhases = []string{"preinstall", "install", "postinstall"}

type npmManifest struct {
	Name         string            `json:"name"`
	Version      string            `json:"version"`
	Scripts      map[string]string `json:"scripts"`
	Dependencies map[string]string `json:"dependencies"`
	Optional     map[string]string `json:"optionalDependencies"`
}

// compareManifests describes what the tarball has that the listing hides, in fixed words, because this
// reaches alerts and a package's author chooses its text.
func compareManifests(inTarball, listed npmManifest, listedHasScript bool) string {
	var out []string
	if inTarball.Name != listed.Name || inTarball.Version != listed.Version {
		out = append(out, "its file names a different package or version than the registry lists")
	}
	if !listedHasScript {
		var hidden []string
		for _, phase := range npmInstallPhases {
			if inTarball.Scripts[phase] != "" && listed.Scripts[phase] == "" {
				hidden = append(hidden, phase)
			}
		}
		if len(hidden) > 0 {
			out = append(out, "its file has a "+strings.Join(hidden, " and ")+" script the registry doesn't list")
		}
	}
	missing := 0
	for _, deps := range []map[string]string{inTarball.Dependencies, inTarball.Optional} {
		for name := range deps {
			_, a := listed.Dependencies[name]
			_, b := listed.Optional[name]
			if !a && !b {
				missing++
			}
		}
	}
	if missing > 0 {
		out = append(out, "its file has "+plural(missing, "dependency")+" the registry doesn't list")
	}
	return strings.Join(out, "; ")
}

// readTarballManifest returns the package.json clients would use. An archive can hold the same path
// twice, and extraction leaves the last one, so that's the one that counts.
func readTarballManifest(file, spool string) ([]byte, error) {
	var names []string
	if err := archive.Walk(file, spool, func(name string, _ int64, _ io.Reader) error {
		names = append(names, archive.CleanEntryName(name))
		return nil
	}); err != nil {
		return nil, err
	}
	top := archive.StripTopFolder(names)
	var found []byte
	err := archive.Walk(file, spool, func(name string, _ int64, r io.Reader) error {
		if strings.TrimPrefix(archive.CleanEntryName(name), top) != "package.json" {
			return nil
		}
		b, err := io.ReadAll(io.LimitReader(r, maxManifestBytes+1))
		if err != nil {
			return err
		}
		if len(b) > maxManifestBytes {
			return fmt.Errorf("%w: package.json is too large", archive.ErrSkipped)
		}
		found = b
		return nil
	})
	return found, err
}

// runManifestChecks works through stored npm releases not yet compared.
func (s *Server) runManifestChecks(ctx context.Context) error {
	// In firewall mode, a file is only here for a short while after its first download.
	recent := s.now().Unix()
	if s.cfg.Firewall {
		recent -= int64(firewallKeep / time.Second)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT a.name, a.version, min(a.file), min(a.sha256), max(a.size) FROM artifacts a
		LEFT JOIN manifest_checks m ON m.eco=a.eco AND m.name=a.name AND m.version=a.version
		WHERE a.eco='npm' AND (a.evicted_at=0 OR a.first_seen>?) AND m.version IS NULL GROUP BY a.name, a.version ORDER BY a.name, a.version LIMIT ?`, recent, manifestBatch)
	if err != nil {
		return err
	}
	type item struct {
		name, version, file, sum string
		size                     int64
	}
	var todo []item
	for rows.Next() {
		var it item
		if err := rows.Scan(&it.name, &it.version, &it.file, &it.sum, &it.size); err != nil {
			rows.Close()
			return err
		}
		todo = append(todo, it)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	deadline := time.Now().Add(manifestBudget)
	for _, it := range todo {
		if time.Now().After(deadline) {
			return nil
		}
		status, detail := s.checkManifest(ctx, it.name, it.version, it.file, it.sum, it.size)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if _, err := s.db.ExecContext(ctx, `INSERT INTO manifest_checks (eco, name, version, status, detail, checked_at) VALUES ('npm',?,?,?,?,?) ON CONFLICT DO NOTHING`,
			it.name, it.version, status, detail, s.now().Unix()); err != nil {
			return err
		}
		if status == "mismatch" {
			s.openIncident(ctx, policy.ManifestMismatch, "npm", it.name, it.version, detail)
		}
	}
	return nil
}

// checkManifest compares one release. Anything it can't read is noted and left alone, because a file
// that can't be compared isn't evidence of anything.
func (s *Server) checkManifest(ctx context.Context, name, version, file, sum string, size int64) (string, string) {
	if size > archive.MaxBytes {
		return "skipped", "too large to read"
	}
	// Only what's cached: this job must not cause traffic for a package nobody is asking about.
	doc, err := s.npmLoad(preferCached(ctx), name)
	if err != nil {
		return "skipped", "no listing to compare with"
	}
	raw, ok := doc.versions[version]
	if !ok {
		return "skipped", "the registry no longer lists this version"
	}
	var listed npmManifest
	if err := json.Unmarshal(raw, &listed); err != nil {
		return "skipped", "the registry's listing can't be read"
	}
	var flags struct {
		HasInstallScript any `json:"hasInstallScript"`
	}
	_ = json.Unmarshal(raw, &flags)
	spool, cleanup, err := s.spoolBlob(ctx, sum)
	if err != nil {
		slog.Warn("could not read a stored file to compare its manifest", "name", name, "err", err)
		return "skipped", "the stored file can't be read"
	}
	defer cleanup()
	body, err := readTarballManifest(file, spool)
	if err != nil {
		return "skipped", "the file can't be read"
	}
	if body == nil {
		return "skipped", "the file has no package.json"
	}
	var inTarball npmManifest
	if err := json.Unmarshal(body, &inTarball); err != nil {
		return "skipped", "its package.json can't be read"
	}
	hasScript := flags.HasInstallScript != nil && flags.HasInstallScript != false
	if detail := compareManifests(inTarball, listed, hasScript); detail != "" {
		return "mismatch", detail
	}
	return "match", ""
}

// manifestProblems returns what's known about a package's versions, for the policy check.
func (s *Server) manifestProblems(ctx context.Context, eco, name string) (map[string]string, error) {
	if eco != "npm" {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT version, detail FROM manifest_checks WHERE eco=? AND name=? AND status='mismatch'`, eco, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var v, d string
		if err := rows.Scan(&v, &d); err != nil {
			return nil, err
		}
		out[v] = d
	}
	return out, rows.Err()
}
