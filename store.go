package main

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const (
	metaTTL      = 5 * time.Minute
	maxMetaBytes = 512 << 20
	maxBlobBytes = 8 << 30
)

const schema = `
CREATE TABLE IF NOT EXISTS meta (
  eco TEXT NOT NULL, name TEXT NOT NULL, body BLOB NOT NULL, etag TEXT NOT NULL,
  fetched_at INTEGER NOT NULL, PRIMARY KEY (eco, name));
CREATE TABLE IF NOT EXISTS intel (
  eco TEXT NOT NULL, name TEXT NOT NULL, body BLOB NOT NULL,
  fetched_at INTEGER NOT NULL, PRIMARY KEY (eco, name));
CREATE TABLE IF NOT EXISTS artifacts (
  eco TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL, file TEXT NOT NULL,
  sha256 TEXT NOT NULL, declared TEXT NOT NULL, size INTEGER NOT NULL,
  first_seen INTEGER NOT NULL, PRIMARY KEY (eco, name, file));
CREATE TABLE IF NOT EXISTS overrides (
  eco TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL, action TEXT NOT NULL,
  reason TEXT NOT NULL, actor TEXT NOT NULL, created_at INTEGER NOT NULL,
  PRIMARY KEY (eco, name, version));
CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, actor TEXT NOT NULL, ip TEXT NOT NULL,
  eco TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL, file TEXT NOT NULL,
  action TEXT NOT NULL, rule TEXT NOT NULL, detail TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS events_ts ON events (ts);
CREATE INDEX IF NOT EXISTS events_pkg ON events (eco, name, version, action);
CREATE TABLE IF NOT EXISTS incidents (
  id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, kind TEXT NOT NULL, eco TEXT NOT NULL,
  name TEXT NOT NULL, version TEXT NOT NULL, detail TEXT NOT NULL, resolved_at INTEGER,
  UNIQUE (kind, eco, name, version));
`

// migrations run in order, once each, tracked by PRAGMA user_version. Never edit a shipped entry.
var migrations = []string{schema, `
ALTER TABLE overrides ADD COLUMN expires_at INTEGER;
CREATE TABLE sessions (
  hash TEXT PRIMARY KEY, email TEXT NOT NULL, expires_at INTEGER NOT NULL);
CREATE TABLE tokens (
  id INTEGER PRIMARY KEY, hash TEXT NOT NULL UNIQUE, name TEXT NOT NULL, owner TEXT NOT NULL,
  publish INTEGER NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER, last_used INTEGER);
CREATE TABLE quarantine (
  eco TEXT NOT NULL, name TEXT NOT NULL, seconds INTEGER NOT NULL, actor TEXT NOT NULL,
  updated_at INTEGER NOT NULL, PRIMARY KEY (eco, name));
CREATE TABLE requests (
  id INTEGER PRIMARY KEY, eco TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL,
  reason TEXT NOT NULL, requester TEXT NOT NULL, created_at INTEGER NOT NULL,
  status TEXT NOT NULL, decided_by TEXT NOT NULL DEFAULT '', decided_at INTEGER,
  note TEXT NOT NULL DEFAULT '', expires_at INTEGER);
CREATE UNIQUE INDEX requests_one_pending ON requests (eco, name, version) WHERE status='pending';
CREATE TABLE private_files (
  eco TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL, file TEXT NOT NULL,
  sha256 TEXT NOT NULL, size INTEGER NOT NULL, meta BLOB NOT NULL, publisher TEXT NOT NULL,
  published_at INTEGER NOT NULL, PRIMARY KEY (eco, name, file));
CREATE UNIQUE INDEX private_npm_version ON private_files (name, version) WHERE eco='npm';
CREATE TABLE private_tags (
  name TEXT NOT NULL, tag TEXT NOT NULL, version TEXT NOT NULL, PRIMARY KEY (name, tag));
`, `
ALTER TABLE artifacts ADD COLUMN sha1 TEXT;
CREATE TABLE seen_versions (
  eco TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL, ref TEXT NOT NULL,
  first_seen INTEGER NOT NULL, PRIMARY KEY (eco, name, version));
CREATE TABLE rules (
  code TEXT PRIMARY KEY, mode TEXT NOT NULL, param TEXT NOT NULL, actor TEXT NOT NULL,
  updated_at INTEGER NOT NULL);
CREATE TABLE feed_cursor (
  eco TEXT PRIMARY KEY, cursor TEXT NOT NULL, synced_at INTEGER NOT NULL);
`}

func openDB(path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)")
	if err != nil {
		return nil, err
	}
	var version int
	if err := db.QueryRow(`PRAGMA user_version`).Scan(&version); err != nil {
		return nil, err
	}
	for i := version; i < len(migrations); i++ {
		tx, err := db.Begin()
		if err != nil {
			return nil, err
		}
		if _, err := tx.Exec(migrations[i]); err != nil {
			tx.Rollback()
			return nil, fmt.Errorf("migration %d: %w", i+1, err)
		}
		if _, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, i+1)); err != nil {
			tx.Rollback()
			return nil, fmt.Errorf("migration %d: %w", i+1, err)
		}
		if err := tx.Commit(); err != nil {
			return nil, fmt.Errorf("migration %d: %w", i+1, err)
		}
	}
	return db, nil
}

type event struct {
	ID                                  int64
	TS                                  time.Time
	Actor, IP, Eco, Name, Version, File string
	Action, Rule, Detail                string
}

func (s *Server) logEvent(ctx context.Context, e event) {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO events (ts, actor, ip, eco, name, version, file, action, rule, detail) VALUES (?,?,?,?,?,?,?,?,?,?)`,
		s.now().Unix(), e.Actor, e.IP, e.Eco, e.Name, e.Version, e.File, e.Action, e.Rule, e.Detail)
	if err != nil {
		slog.Error("audit log write failed", "err", err, "action", e.Action, "name", e.Name)
	}
}

// logEventOnce records an event unless the same one was recorded in the past hour, so repeated
// metadata reads do not flood the log.
func (s *Server) logEventOnce(ctx context.Context, e event) {
	var n int
	err := s.db.QueryRowContext(ctx,
		`SELECT count(*) FROM events WHERE eco=? AND name=? AND version=? AND action=? AND ts>?`,
		e.Eco, e.Name, e.Version, e.Action, s.now().Add(-time.Hour).Unix()).Scan(&n)
	if err == nil && n > 0 {
		return
	}
	s.logEvent(ctx, e)
}

// openIncident returns true only the first time an incident is recorded.
func (s *Server) openIncident(ctx context.Context, kind, eco, name, version, detail string) bool {
	res, err := s.db.ExecContext(ctx,
		`INSERT OR IGNORE INTO incidents (ts, kind, eco, name, version, detail) VALUES (?,?,?,?,?,?)`,
		s.now().Unix(), kind, eco, name, version, detail)
	if err != nil {
		slog.Error("incident write failed", "err", err, "kind", kind, "name", name)
		return false
	}
	n, _ := res.RowsAffected()
	if n > 0 {
		s.logEvent(ctx, event{Actor: "system", Eco: eco, Name: name, Version: version, Action: "incident", Rule: kind, Detail: detail})
		slog.Warn("incident opened", "kind", kind, "eco", eco, "name", name, "version", version)
		s.notify(fmt.Sprintf("Pratique incident: %s %s@%s", incidentTitle(kind), name, version), detail+"\n"+s.cfg.PublicURL+"/incidents")
	}
	return n > 0
}

var errNotFound = errors.New("not found upstream")

// metaURL returns the upstream metadata URL and Accept header for a package.
func (s *Server) metaURL(eco, name string) (string, string) {
	switch eco {
	case "npm":
		// Always the full document: the abbreviated one omits the publish times quarantine needs.
		return s.cfg.NPMUpstream + "/" + strings.ReplaceAll(url.PathEscape(name), "%40", "@"), "application/json"
	case "composer":
		return s.cfg.PackagistURL + "/p2/" + name + ".json", "application/json"
	case "pypi-json":
		return s.cfg.PyPIUpstream + "/pypi/" + name + "/json", "application/json"
	}
	return s.cfg.PyPIUpstream + "/simple/" + name + "/", "application/vnd.pypi.simple.v1+json"
}

// fetchMeta returns raw upstream metadata, cached briefly. Filtering always happens at serve
// time, so overrides and fresh intel apply immediately.
func (s *Server) fetchMeta(ctx context.Context, eco, name string) ([]byte, error) {
	var body []byte
	var etag string
	var fetched int64
	err := s.db.QueryRowContext(ctx, `SELECT body, etag, fetched_at FROM meta WHERE eco=? AND name=?`, eco, name).Scan(&body, &etag, &fetched)
	cached := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if cached && s.now().Sub(time.Unix(fetched, 0)) < metaTTL {
		return body, nil
	}

	u, accept := s.metaURL(eco, name)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "pratique/0.1")
	if cached && etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := s.http.Do(req)
	if err != nil {
		if cached {
			slog.Warn("upstream unavailable, serving stale metadata", "eco", eco, "name", name, "err", err)
			return body, nil
		}
		return nil, fmt.Errorf("fetching %s metadata: %w", eco, err)
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusNotModified && cached:
		_, err = s.db.ExecContext(ctx, `UPDATE meta SET fetched_at=? WHERE eco=? AND name=?`, s.now().Unix(), eco, name)
		return body, err
	case resp.StatusCode == http.StatusNotFound:
		_, _ = s.db.ExecContext(ctx, `DELETE FROM meta WHERE eco=? AND name=?`, eco, name)
		return nil, errNotFound
	case resp.StatusCode != http.StatusOK:
		if cached {
			slog.Warn("upstream error, serving stale metadata", "eco", eco, "name", name, "status", resp.StatusCode)
			return body, nil
		}
		return nil, fmt.Errorf("fetching %s metadata: upstream returned %d", eco, resp.StatusCode)
	}

	fresh, err := io.ReadAll(io.LimitReader(resp.Body, maxMetaBytes+1))
	if err != nil {
		return nil, err
	}
	if len(fresh) > maxMetaBytes {
		return nil, fmt.Errorf("%s metadata for %s exceeds the size limit", eco, name)
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO meta (eco, name, body, etag, fetched_at) VALUES (?,?,?,?,?)
		 ON CONFLICT (eco, name) DO UPDATE SET body=excluded.body, etag=excluded.etag, fetched_at=excluded.fetched_at`,
		eco, name, fresh, resp.Header.Get("ETag"), s.now().Unix())
	return fresh, err
}

// upstreamAllowed reports whether a URL points at a configured upstream. Metadata is untrusted,
// so it never gets to choose which hosts Pratique contacts.
func (s *Server) upstreamAllowed(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil {
		return false
	}
	for _, base := range []string{s.cfg.NPMUpstream, s.cfg.PyPIUpstream, s.cfg.PyPIFiles, s.cfg.PackagistURL, s.cfg.PackagistAPI} {
		b, err := url.Parse(base)
		if err == nil && u.Scheme == b.Scheme && u.Host == b.Host {
			return true
		}
	}
	return u.Scheme == "https" && slices.Contains(s.cfg.ComposerDistHosts, u.Host)
}

// artifactReq describes one file a client wants, already resolved from trusted metadata.
type artifactReq struct {
	Eco, Name, Version, File string
	UpstreamURL              string
	Declared                 string // "sha512-<base64>", "sha256-<hex>" or "sha1-<hex>"
	Published                time.Time
	Sidecar                  bool // a PEP 658 metadata file, audited with its parent file
	Facts                    versionFacts
}

// serveArtifact is the hard stop. Policy runs again here because lockfiles and direct URLs never
// consult filtered metadata.
func (s *Server) serveArtifact(w http.ResponseWriter, r *http.Request, a artifactReq) {
	ctx := r.Context()
	base := event{Actor: actorOf(r), IP: s.clientIP(r), Eco: a.Eco, Name: a.Name, Version: a.Version, File: a.File}

	pol, err := s.policyFor(ctx, a.Eco, a.Name)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	v := pol.check(a.Version, a.Published, a.Facts)
	if !v.OK {
		e := base
		e.Action, e.Rule, e.Detail = v.Status(), v.Rule, v.Reason
		s.logEvent(ctx, e)
		http.Error(w, fmt.Sprintf("pratique: %s %s@%s: %s. %s", v.Status(), a.Name, a.Version, v.Reason, s.exceptionHint(a.Eco, a.Name)), http.StatusForbidden)
		return
	}
	if a.Declared == "" {
		s.refuse(w, r, base, "no-hash", "the registry declares no hash for this file")
		return
	}
	if !s.upstreamAllowed(a.UpstreamURL) {
		s.refuse(w, r, base, "bad-url", "registry metadata points at an unexpected host: "+a.UpstreamURL)
		return
	}

	var sum, pinned string
	err = s.db.QueryRowContext(ctx, `SELECT sha256, declared FROM artifacts WHERE eco=? AND name=? AND file=?`, a.Eco, a.Name, a.File).Scan(&sum, &pinned)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		sum, err = s.download(ctx, a)
		if errors.Is(err, errHashMismatch) {
			s.openIncident(ctx, "hash-mismatch", a.Eco, a.Name, a.Version, a.File+": "+err.Error())
			s.refuse(w, r, base, "hash-mismatch", "downloaded file does not match the hash the registry declares")
			return
		}
		if err != nil {
			slog.Error("artifact download failed", "name", a.Name, "file", a.File, "err", err)
			http.Error(w, "pratique: could not fetch the file from upstream, try again", http.StatusBadGateway)
			return
		}
	case err != nil:
		s.unavailable(w, err)
		return
	case pinned != a.Declared:
		s.openIncident(ctx, "hash-changed", a.Eco, a.Name, a.Version, fmt.Sprintf("%s: pinned %s, registry now says %s", a.File, pinned, a.Declared))
		s.refuse(w, r, base, "hash-changed", "the registry changed the hash of a published file")
		return
	}

	if !a.Sidecar {
		e := base
		e.Action, e.Rule, e.Detail = "cleared", v.Rule, "sha256:"+sum
		s.logEvent(ctx, e)
		if len(v.Signals) > 0 {
			details := make([]string, 0, len(v.Signals))
			for _, sig := range v.Signals {
				details = append(details, ruleLabel(sig.Code)+": "+sig.Detail)
			}
			e.Action, e.Rule, e.Detail = "flagged", v.Signals[0].Code, "served with warnings. "+strings.Join(details, "; ")
			s.logEvent(ctx, e)
		}
	}
	s.serveBlob(w, r, sum)
}

func (s *Server) serveBlob(w http.ResponseWriter, r *http.Request, sum string) {
	f, err := os.Open(s.blobPath(sum))
	if err != nil {
		s.unavailable(w, err)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	http.ServeContent(w, r, "", time.Time{}, f)
}

// storeBlob writes content to the content-addressed store and returns its sha256 and size.
func (s *Server) storeBlob(src io.Reader) (string, int64, error) {
	tmp, err := os.CreateTemp(s.blobs, "incoming-*")
	if err != nil {
		return "", 0, err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), src)
	if err != nil {
		return "", 0, err
	}
	if err := tmp.Close(); err != nil {
		return "", 0, err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if err := os.MkdirAll(filepath.Dir(s.blobPath(sum)), 0o700); err != nil {
		return "", 0, err
	}
	return sum, n, os.Rename(tmp.Name(), s.blobPath(sum))
}

func (s *Server) refuse(w http.ResponseWriter, r *http.Request, e event, rule, reason string) {
	e.Action, e.Rule, e.Detail = "refused", rule, reason
	s.logEvent(r.Context(), e)
	http.Error(w, fmt.Sprintf("pratique: refused %s@%s: %s", e.Name, e.Version, reason), http.StatusForbidden)
}

func (s *Server) unavailable(w http.ResponseWriter, err error) {
	slog.Error("request failed closed", "err", err)
	w.Header().Set("Retry-After", "30")
	http.Error(w, "pratique: cannot evaluate this package right now, so it is not being served: "+publicErr(err), http.StatusServiceUnavailable)
}

func publicErr(err error) string {
	if errors.Is(err, errIntelUnavailable) {
		return "threat data is unavailable"
	}
	return "internal error"
}

var errHashMismatch = errors.New("hash mismatch")

func (s *Server) blobPath(sum string) string {
	return filepath.Join(s.blobs, sum[:2], sum)
}

// download streams a file to disk, verifies it against the declared hash and only then publishes
// it to the content-addressed store.
func (s *Server) download(ctx context.Context, a artifactReq) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.UpstreamURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "pratique/0.1")
	resp, err := s.http.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("upstream returned %d", resp.StatusCode)
	}

	tmp, err := os.CreateTemp(s.blobs, "incoming-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()

	h256, h512, h1 := sha256.New(), sha512.New(), sha1.New()
	n, err := io.Copy(io.MultiWriter(tmp, h256, h512, h1), io.LimitReader(resp.Body, maxBlobBytes+1))
	if err != nil {
		return "", err
	}
	if n > maxBlobBytes {
		return "", fmt.Errorf("file exceeds the size limit")
	}

	algo, want, ok := strings.Cut(a.Declared, "-")
	if !ok {
		return "", fmt.Errorf("%w: malformed declared hash %q", errHashMismatch, a.Declared)
	}
	var got string
	switch algo {
	case "sha512":
		got = base64.StdEncoding.EncodeToString(h512.Sum(nil))
	case "sha256":
		got = hex.EncodeToString(h256.Sum(nil))
	case "sha1":
		got = hex.EncodeToString(h1.Sum(nil))
	case "ref":
		// The registry has no file hash to compare. Pinning this download's hash happens below.
		got = want
	default:
		return "", fmt.Errorf("%w: unsupported algorithm %q", errHashMismatch, algo)
	}
	if got != want {
		return "", fmt.Errorf("%w: declared %s, got %s-%s", errHashMismatch, a.Declared, algo, got)
	}

	sum := hex.EncodeToString(h256.Sum(nil))
	dst := s.blobPath(sum)
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmp.Name(), dst); err != nil {
		return "", err
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT OR IGNORE INTO artifacts (eco, name, version, file, sha256, declared, size, first_seen, sha1) VALUES (?,?,?,?,?,?,?,?,?)`,
		a.Eco, a.Name, a.Version, a.File, sum, a.Declared, n, s.now().Unix(), hex.EncodeToString(h1.Sum(nil)))
	return sum, err
}
