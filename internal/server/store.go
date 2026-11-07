package server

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
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/justpolidor/pratique/internal/archive"
	"golang.org/x/sync/semaphore"
)

const (
	metaTTL            = 5 * time.Minute // how long metadata is cached, unless a setting changes it
	minMetadataCache   = time.Minute
	maxMetadataCache   = 24 * time.Hour
	metaRefreshTimeout = 5 * time.Minute
	maxMetaBytes       = 512 << 20
	maxBlobBytes       = 8 << 30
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

// migrations run in order, once each. Write them in SQLite's dialect: pgSchema translates them for
// Postgres. Never edit a shipped entry.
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
`, `
ALTER TABLE events ADD COLUMN prev TEXT;
ALTER TABLE events ADD COLUMN hash TEXT;
ALTER TABLE events ADD COLUMN sig TEXT;
CREATE TABLE chain_head (id INTEGER PRIMARY KEY, hash TEXT NOT NULL);
INSERT INTO chain_head (id, hash) VALUES (1, '');
CREATE TABLE leases (
  name TEXT PRIMARY KEY, holder TEXT NOT NULL, expires_at INTEGER NOT NULL);
`, `
CREATE TABLE inspections (
  eco TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL, status TEXT NOT NULL,
  file TEXT NOT NULL DEFAULT '', previous TEXT NOT NULL DEFAULT '', findings TEXT NOT NULL,
  new_findings TEXT NOT NULL, attempts INTEGER NOT NULL, error TEXT NOT NULL DEFAULT '',
  queued_at INTEGER NOT NULL, scanned_at INTEGER, PRIMARY KEY (eco, name, version));
CREATE INDEX inspections_status ON inspections (status, queued_at);
`, `
ALTER TABLE tokens ADD COLUMN bot INTEGER NOT NULL DEFAULT 0;
CREATE INDEX events_action ON events (action, ts);
CREATE INDEX events_actor ON events (actor, ts);
CREATE TABLE feed_entries (
  feed TEXT NOT NULL, eco TEXT NOT NULL, name TEXT NOT NULL, body TEXT NOT NULL,
  PRIMARY KEY (feed, eco, name));
CREATE INDEX feed_entries_pkg ON feed_entries (eco, name);
CREATE TABLE feed_status (
  feed TEXT PRIMARY KEY, entries INTEGER NOT NULL, last_ok INTEGER NOT NULL, last_try INTEGER NOT NULL,
  last_error TEXT NOT NULL);
`, `
UPDATE inspections SET status='queued', attempts=0 WHERE status='done' AND new_findings<>'[]';
`, `
ALTER TABLE tokens ADD COLUMN triage INTEGER NOT NULL DEFAULT 0;
ALTER TABLE tokens ADD COLUMN who_pulled INTEGER NOT NULL DEFAULT 0;
CREATE TABLE assessments (
  eco TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL, actor TEXT NOT NULL,
  verdict TEXT NOT NULL, confidence TEXT NOT NULL, reasoning TEXT NOT NULL, files TEXT NOT NULL,
  created_at INTEGER NOT NULL, PRIMARY KEY (eco, name, version, actor));
`, `
CREATE TABLE reviews (
  eco TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL, actor TEXT NOT NULL,
  created_at INTEGER NOT NULL, PRIMARY KEY (eco, name, version));
CREATE INDEX inspections_scanned ON inspections (scanned_at);
`, `
CREATE INDEX meta_seen ON meta (eco, name, fetched_at);
`, `
CREATE TABLE settings (
  name TEXT PRIMARY KEY, seconds INTEGER NOT NULL, actor TEXT NOT NULL, updated_at INTEGER NOT NULL);
`, `
DROP TABLE reviews;
DROP TABLE inspections;
DELETE FROM rules WHERE code='suspicious-code';
`, `
CREATE TABLE projects (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, source TEXT NOT NULL,
  updated_by TEXT NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE project_packages (
  project_id INTEGER NOT NULL, eco TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL,
  PRIMARY KEY (project_id, eco, name, version));
CREATE INDEX project_packages_pkg ON project_packages (eco, name, version);
`, `
CREATE TABLE teams (
  name TEXT PRIMARY KEY, quarantine_seconds INTEGER, actor TEXT NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE team_rules (
  team TEXT NOT NULL, code TEXT NOT NULL, mode TEXT NOT NULL, param TEXT NOT NULL, PRIMARY KEY (team, code));
ALTER TABLE tokens ADD COLUMN team TEXT NOT NULL DEFAULT '';
`, `
ALTER TABLE overrides ADD COLUMN owner TEXT NOT NULL DEFAULT '';
ALTER TABLE overrides ADD COLUMN reminded_at INTEGER NOT NULL DEFAULT 0;
`, `
CREATE TABLE manifest_checks (
  eco TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL, status TEXT NOT NULL,
  detail TEXT NOT NULL, checked_at INTEGER NOT NULL, PRIMARY KEY (eco, name, version));
`, `
CREATE TABLE provenance (
  eco TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL, status TEXT NOT NULL,
  repo TEXT NOT NULL, workflow TEXT NOT NULL, commit_sha TEXT NOT NULL, detail TEXT NOT NULL,
  attempts INTEGER NOT NULL, published INTEGER NOT NULL, checked_at INTEGER NOT NULL,
  PRIMARY KEY (eco, name, version));
CREATE INDEX provenance_pending ON provenance (status, attempts);
CREATE TABLE package_repos (
  eco TEXT NOT NULL, name TEXT NOT NULL, repo TEXT NOT NULL, actor TEXT NOT NULL,
  created_at INTEGER NOT NULL, PRIMARY KEY (eco, name));
`, `
CREATE TABLE go_versions (
  module TEXT NOT NULL, version TEXT NOT NULL, published INTEGER NOT NULL,
  h1_zip TEXT NOT NULL, h1_mod TEXT NOT NULL, PRIMARY KEY (module, version));
CREATE TABLE go_sum_state (name TEXT PRIMARY KEY, value BLOB NOT NULL);
`, `
CREATE TABLE people (
  id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, external_id TEXT NOT NULL, name TEXT NOT NULL,
  active INTEGER NOT NULL, deleted INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE people_groups (id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, external_id TEXT NOT NULL);
CREATE TABLE people_group_members (group_id TEXT NOT NULL, person_id TEXT NOT NULL, PRIMARY KEY (group_id, person_id));
CREATE TABLE saml_requests (relay TEXT PRIMARY KEY, request_id TEXT NOT NULL, next TEXT NOT NULL, expires_at INTEGER NOT NULL);
CREATE TABLE saml_assertions (id TEXT PRIMARY KEY, expires_at INTEGER NOT NULL);
ALTER TABLE sessions ADD COLUMN admin INTEGER NOT NULL DEFAULT 0;
`, `
CREATE TABLE builds (
  id INTEGER PRIMARY KEY, name TEXT NOT NULL, number TEXT NOT NULL, commit_sha TEXT NOT NULL, repo TEXT NOT NULL,
  branch TEXT NOT NULL, url TEXT NOT NULL, status TEXT NOT NULL, recorded_by TEXT NOT NULL, created_at INTEGER NOT NULL,
  UNIQUE (name, number));
CREATE INDEX builds_created ON builds (created_at);
CREATE TABLE build_items (
  build_id INTEGER NOT NULL, role TEXT NOT NULL, eco TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL,
  sha256 TEXT NOT NULL, PRIMARY KEY (build_id, role, eco, name, version, sha256));
CREATE INDEX build_items_pkg ON build_items (eco, name, version);
CREATE INDEX build_items_sha ON build_items (sha256);
`, `
ALTER TABLE artifacts ADD COLUMN evicted_at INTEGER NOT NULL DEFAULT 0;
CREATE TABLE cleanup_policy (
  id INTEGER PRIMARY KEY, enabled INTEGER NOT NULL, unused_days INTEGER NOT NULL, keep_newest INTEGER NOT NULL,
  undelivered_days INTEGER NOT NULL, max_gb INTEGER NOT NULL, build_days INTEGER NOT NULL, actor TEXT NOT NULL, updated_at INTEGER NOT NULL);
`, `
ALTER TABLE projects ADD COLUMN owner TEXT NOT NULL DEFAULT '';
ALTER TABLE builds ADD COLUMN owner TEXT NOT NULL DEFAULT '';
UPDATE projects SET owner='actor:'||updated_by;
UPDATE builds SET owner='actor:'||recorded_by;
CREATE INDEX builds_name ON builds (name, created_at);
`, `
CREATE TABLE person_groups (email TEXT NOT NULL, name TEXT NOT NULL, PRIMARY KEY (email, name));
CREATE TABLE team_groups (team TEXT NOT NULL, name TEXT NOT NULL, PRIMARY KEY (team, name));
`}

type event struct {
	ID                                  int64
	TS                                  time.Time
	Actor, IP, Eco, Name, Version, File string
	Action, Rule, Detail                string
}

// logEventOnce records an event unless the same client recorded it in the past hour, so repeated
// metadata reads do not flood the log, and every client affected still appears in it.
func (s *Server) logEventOnce(ctx context.Context, e event) {
	var n int
	err := s.db.QueryRowContext(ctx,
		`SELECT count(*) FROM events WHERE eco=? AND name=? AND version=? AND action=? AND actor=? AND ts>?`,
		e.Eco, e.Name, e.Version, e.Action, e.Actor, s.now().Add(-time.Hour).Unix()).Scan(&n)
	if err == nil && n > 0 {
		return
	}
	s.logEvent(ctx, e)
}

// openIncident returns true only the first time an incident is recorded.
func (s *Server) openIncident(ctx context.Context, kind, eco, name, version, detail string) bool {
	// A resolved incident stays resolved when the same thing is seen again, but something new reopens it.
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO incidents (ts, kind, eco, name, version, detail) VALUES (?,?,?,?,?,?)
		 ON CONFLICT (kind, eco, name, version) DO UPDATE SET ts=excluded.ts, detail=excluded.detail, resolved_at=NULL
		 WHERE incidents.resolved_at IS NOT NULL AND incidents.detail<>excluded.detail`,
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

var errFileChanged = errors.New("a removed file came back different")

// metaURL returns the upstream metadata URL and Accept header for a package.
func (s *Server) metaURL(eco, name string) (string, string) {
	switch eco {
	case "npm":
		// Always the full document: the abbreviated one omits the publish times quarantine needs.
		return s.cfg.NPMUpstream + "/" + strings.ReplaceAll(url.PathEscape(name), "%40", "@"), "application/json"
	case "composer":
		return s.cfg.PackagistURL + "/p2/" + name + ".json", "application/json"
	case "go":
		return s.cfg.GoProxy + "/" + goEscape(name) + "/@v/list", "text/plain"
	case "pypi-json":
		return s.cfg.PyPIUpstream + "/pypi/" + name + "/json", "application/json"
	}
	return s.cfg.PyPIUpstream + "/simple/" + name + "/", "application/vnd.pypi.simple.v1+json"
}

// fetchMeta returns raw upstream metadata, cached briefly. Filtering always happens at serve
// time, so overrides and fresh intel apply immediately.
func (s *Server) fetchMeta(ctx context.Context, eco, name string) ([]byte, error) {
	// The last line of defence: whichever path asked, an internal name never goes upstream.
	private, err := s.isPrivate(ctx, strings.TrimSuffix(eco, "-json"), name)
	if err != nil {
		return nil, err
	}
	if private {
		return nil, errNotFound
	}
	var body []byte
	var etag string
	var fetched int64
	err = s.db.QueryRowContext(ctx, `SELECT body, etag, fetched_at FROM meta WHERE eco=? AND name=?`, eco, name).Scan(&body, &etag, &fetched)
	cached := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if cached {
		ttl, err := s.metadataCache(ctx)
		if err != nil {
			return nil, err
		}
		if s.now().Sub(time.Unix(fetched, 0)) < ttl || cachedIsEnough(ctx) {
			return body, nil
		}
	}
	// Clients asking at once share one request upstream. It's detached from whoever started it, so
	// one client hanging up doesn't fail the others.
	done := s.metaFlight.DoChan(eco+"\x00"+name, func() (any, error) {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), metaRefreshTimeout)
		defer cancel()
		// A client that read the old row just as the last refresh finished gets that refresh's result.
		var body []byte
		var etag string
		var fetched int64
		err := s.db.QueryRowContext(ctx, `SELECT body, etag, fetched_at FROM meta WHERE eco=? AND name=?`, eco, name).Scan(&body, &etag, &fetched)
		cached := err == nil
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		if cached {
			ttl, err := s.metadataCache(ctx)
			if err != nil {
				return nil, err
			}
			if s.now().Sub(time.Unix(fetched, 0)) < ttl {
				return body, nil
			}
		}
		return s.refreshMeta(ctx, eco, name, body, etag, cached)
	})
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case r := <-done:
		if r.Err != nil {
			return nil, r.Err
		}
		return r.Val.([]byte), nil
	}
}

// metadataCache is how long metadata is reused before asking upstream again. It only decides when
// news arrives: quarantine, rules and exceptions are checked on every request regardless.
func (s *Server) metadataCache(ctx context.Context) (time.Duration, error) {
	if s.cfg.Managed != nil && s.cfg.Managed.MetadataCache > 0 {
		return s.cfg.Managed.MetadataCache, nil
	}
	var seconds int64
	err := s.db.QueryRowContext(ctx, `SELECT seconds FROM settings WHERE name='metadata_cache'`).Scan(&seconds)
	if errors.Is(err, sql.ErrNoRows) {
		return metaTTL, nil
	}
	if err != nil {
		return 0, err
	}
	return time.Duration(seconds) * time.Second, nil
}

type cachedIsEnoughKey struct{}

// preferCached is for pages that only describe things, which can live with what's cached rather than
// wait on upstream for every package. A proxy decision must never use it.
func preferCached(ctx context.Context) context.Context {
	return context.WithValue(ctx, cachedIsEnoughKey{}, true)
}

func cachedIsEnough(ctx context.Context) bool {
	return ctx.Value(cachedIsEnoughKey{}) != nil
}

func (s *Server) refreshMeta(ctx context.Context, eco, name string, body []byte, etag string, cached bool) ([]byte, error) {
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
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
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

// metaMemory limits how much metadata is being parsed at once. A popular package's document can be
// tens of megabytes and takes several times that to parse, so concurrent reads could otherwise exhaust
// memory. It's weighted by size, so ordinary packages don't wait for each other.
// Together with npmDocCache, which shares parsed npm documents, this also keeps reads of a big
// package from crowding out everything else.
var metaMemory = semaphore.NewWeighted(maxMetaBytes)

// metaGate reserves room for a package's metadata and returns the function that gives it back, which
// is safe to call twice. A package not yet cached is counted as small, and it's cached after that.
func (s *Server) metaGate(ctx context.Context, eco, name string) (func(), error) {
	var size int64
	err := s.db.QueryRowContext(ctx, `SELECT length(body) FROM meta WHERE eco=? AND name=?`, eco, name).Scan(&size)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	weight := min(max(size, 1<<20), maxMetaBytes)
	if err := metaMemory.Acquire(ctx, weight); err != nil {
		return nil, err
	}
	return sync.OnceFunc(func() { metaMemory.Release(weight) }), nil
}

// backdateGrace allows for a registry's replicas lagging behind each other.
const backdateGrace = time.Hour

// firstSeen catches a compromised registry adding a release dated in the past to get around
// quarantine. If a release appears that claims to be older than a listing that didn't include it, its
// clock starts now instead. A package that hasn't been requested for a while keeps its upstream dates,
// because its new releases really could be that old. dates maps a key, a version or a file name, to
// its upstream date. The result holds only the keys whose date moved.
// ponytail: a release dated just after the last listing still passes, so a package idle for longer
// than its quarantine has less protection. Polling tracked packages would close that.
func (s *Server) firstSeen(ctx context.Context, eco, name string, dates map[string]time.Time) (map[string]time.Time, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT version, first_seen FROM seen_versions WHERE eco=? AND name=?`, eco, name)
	if err != nil {
		return nil, err
	}
	known := map[string]int64{}
	for rows.Next() {
		var key string
		var first int64
		if err := rows.Scan(&key, &first); err != nil {
			rows.Close()
			return nil, err
		}
		known[key] = first
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// The row with no version records when a listing of this package was last read.
	listed, tracked := known[""]
	now := s.now()
	moved := map[string]time.Time{}
	fresh := map[string]int64{}
	var backdated []string
	for key, at := range dates {
		if key == "" || at.IsZero() {
			continue // no date is already refused, and it mustn't gain one here
		}
		first, ok := known[key]
		if !ok {
			if tracked && at.Before(time.Unix(listed, 0).Add(-backdateGrace)) {
				first = now.Unix()
				backdated = append(backdated, key)
			}
			fresh[key] = first
		}
		if t := time.Unix(first, 0); first > 0 && t.After(at) {
			moved[key] = t
		}
	}
	if len(fresh) == 0 && tracked && now.Unix()-listed < int64(time.Hour/time.Second) {
		return moved, nil
	}
	// When the listing was fetched, not now: during an outage, a stale listing proves nothing new.
	var fetched int64
	if err := s.db.QueryRowContext(ctx, `SELECT fetched_at FROM meta WHERE eco=? AND name=?`, eco, name).Scan(&fetched); err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	for key, first := range fresh {
		if _, err := tx.ExecContext(ctx, `INSERT INTO seen_versions (eco, name, version, ref, first_seen) VALUES (?,?,?,'',?) ON CONFLICT DO NOTHING`, eco, name, key, first); err != nil {
			return nil, err
		}
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO seen_versions (eco, name, version, ref, first_seen) VALUES (?,?,'','',?)
		ON CONFLICT (eco, name, version) DO UPDATE SET first_seen=excluded.first_seen`, eco, name, fetched); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	sort.Strings(backdated)
	for _, key := range backdated {
		version := key
		if eco == "pypi" {
			version = pypiVersion(key)
		}
		s.openIncident(ctx, "backdated", eco, name, version, key+" appeared with a date older than a listing that didn't include it, dated "+dates[key].UTC().Format(time.RFC3339))
	}
	return moved, nil
}

// upstreamAllowed reports whether a URL points at a configured upstream. Metadata is untrusted,
// so it never gets to choose which hosts Pratique contacts.
func (s *Server) upstreamAllowed(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil {
		return false
	}
	for _, base := range []string{s.cfg.GoProxy, s.cfg.NPMUpstream, s.cfg.PyPIUpstream, s.cfg.PyPIFiles, s.cfg.PackagistURL, s.cfg.PackagistAPI} {
		b, err := url.Parse(base)
		if err == nil && u.Scheme == b.Scheme && u.Host == b.Host {
			return true
		}
	}
	return u.Scheme == "https" && slices.Contains(s.cfg.ComposerDistHosts, u.Host)
}

// goProxyStorage allows the one redirect proxy.golang.org makes for larger modules, to its own bucket.
// Anyone can host a bucket on this host, so it's limited to that bucket and to a redirect straight from
// the Go proxy. The file is still checked against the checksum database before it's served.
// ponytail: the bucket's name is hard-coded, so these modules fail with a 502 if Google renames it.
func (s *Server) goProxyStorage(to, from *url.URL) bool {
	g, err := url.Parse(s.cfg.GoProxy)
	if err != nil || from.Scheme != g.Scheme || from.Host != g.Host {
		return false
	}
	return to.Scheme == "https" && to.User == nil && to.Host == "storage.googleapis.com" &&
		strings.HasPrefix(to.Path, "/proxy-golang-org-prod/") && !strings.Contains(to.Path, "..")
}

// artifactReq describes one file a client wants, already resolved from trusted metadata.
type artifactReq struct {
	Eco, Name, Version, File string
	UpstreamURL              string
	Declared                 string // "sha512-<base64>", "sha256-<hex>" or "sha1-<hex>"
	Published                time.Time
	Sidecar                  bool // a PEP 658 metadata file, audited with its parent file
	Facts                    versionFacts
	Size                     int64  // when the registry states it
	MaxBytes                 int64  // a lower download limit, for comparing
	Repin                    string // the hash a removed file must come back with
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
	var evicted int64
	err = s.db.QueryRowContext(ctx, `SELECT sha256, declared, evicted_at FROM artifacts WHERE eco=? AND name=? AND file=?`, a.Eco, a.Name, a.File).Scan(&sum, &pinned, &evicted)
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
	case evicted > 0:
		sum, err = s.refetch(ctx, a, sum)
		if errors.Is(err, errHashMismatch) || errors.Is(err, errFileChanged) {
			s.openIncident(ctx, "hash-changed", a.Eco, a.Name, a.Version, a.File+": a removed file came back different")
			s.refuse(w, r, base, "hash-changed", "this file was removed from storage, and came back different from the one first seen")
			return
		}
		if err != nil {
			slog.Error("fetching a removed file again failed", "name", a.Name, "file", a.File, "err", err)
			http.Error(w, "pratique: could not fetch the file from upstream, try again", http.StatusBadGateway)
			return
		}
	}

	// HEAD passes the same checks, but only a GET delivers the file, so only a GET counts as a download.
	if !a.Sidecar && r.Method == http.MethodGet {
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

// serveBlob sends a stored file. A remote store can't seek, and it's outside this server's control,
// so its bytes are hashed on the way through and the connection is cut if they don't match.
func (s *Server) serveBlob(w http.ResponseWriter, r *http.Request, sum string) {
	rc, size, err := s.store.Open(r.Context(), sum)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	defer rc.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	if f, ok := rc.(*os.File); ok {
		http.ServeContent(w, r, "", time.Time{}, f)
		return
	}
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	if r.Method == http.MethodHead {
		return
	}
	// The last byte is held back until the hash checks out. Everything before it may already be on
	// the wire, so this is what guarantees a client never receives a complete tampered file.
	h := sha256.New()
	if size > 1 {
		if _, err := io.CopyN(io.MultiWriter(w, h), rc, size-1); err != nil {
			slog.Warn("download interrupted", "sha256", sum, "err", err)
			panic(http.ErrAbortHandler)
		}
	}
	tail, err := io.ReadAll(io.LimitReader(rc, 2))
	if err != nil {
		slog.Warn("download interrupted", "sha256", sum, "err", err)
		panic(http.ErrAbortHandler)
	}
	h.Write(tail)
	if hex.EncodeToString(h.Sum(nil)) != sum {
		slog.Error("a stored file doesn't match its hash, so the download was aborted", "sha256", sum)
		panic(http.ErrAbortHandler)
	}
	w.Write(tail)
}

// storeBlob spools content to a temp file, lets inspect reject it, and only then stores it.
func (s *Server) storeBlob(ctx context.Context, src io.Reader, inspect func(path string) error) (string, int64, error) {
	tmp, err := os.CreateTemp(s.scratch, "incoming-*")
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
	if inspect != nil {
		if err := inspect(tmp.Name()); err != nil {
			return "", 0, err
		}
	}
	sum := hex.EncodeToString(h.Sum(nil))
	return sum, n, s.store.Put(ctx, sum, tmp.Name(), n)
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

	tmp, err := os.CreateTemp(s.scratch, "incoming-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()

	h256, h512, h1 := sha256.New(), sha512.New(), sha1.New()
	limit := int64(maxBlobBytes)
	if a.MaxBytes > 0 {
		limit = a.MaxBytes
	}
	n, err := io.Copy(io.MultiWriter(tmp, h256, h512, h1), io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return "", err
	}
	if n > limit {
		if a.MaxBytes > 0 {
			return "", archive.ErrSkipped
		}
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
	case "go":
		if err := tmp.Sync(); err != nil {
			return "", err
		}
		if got, err = verifyGoFile(a.File, tmp.Name()); err != nil {
			return "", fmt.Errorf("%w: %v", errHashMismatch, err)
		}
	default:
		return "", fmt.Errorf("%w: unsupported algorithm %q", errHashMismatch, algo)
	}
	if got != want {
		return "", fmt.Errorf("%w: declared %s, got %s-%s", errHashMismatch, a.Declared, algo, got)
	}

	sum := hex.EncodeToString(h256.Sum(nil))
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if a.Repin != "" && sum != a.Repin {
		return "", errFileChanged
	}
	if err := s.store.Put(ctx, sum, tmp.Name(), n); err != nil {
		return "", err
	}
	if a.Repin != "" && !s.cfg.Firewall {
		if _, err := s.db.ExecContext(ctx, `UPDATE artifacts SET evicted_at=0 WHERE eco=? AND name=? AND file=?`, a.Eco, a.Name, a.File); err != nil {
			return "", err
		}
	}
	var evicted int64 // a record with no lasting copy in firewall mode, so the sweep can take the file
	if s.cfg.Firewall {
		evicted = s.now().Unix()
	}
	if _, err = s.db.ExecContext(ctx,
		`INSERT INTO artifacts (eco, name, version, file, sha256, declared, size, first_seen, sha1, evicted_at) VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING`,
		a.Eco, a.Name, a.Version, a.File, sum, a.Declared, n, s.now().Unix(), hex.EncodeToString(h1.Sum(nil)), evicted); err != nil {
		return "", err
	}
	if s.cfg.Firewall && strings.HasPrefix(a.Declared, "ref-") {
		// No copy pins these bytes, so the record follows the latest download.
		_, err := s.db.ExecContext(ctx, `UPDATE artifacts SET sha256=?, size=?, sha1=? WHERE eco=? AND name=? AND file=?`, sum, n, hex.EncodeToString(h1.Sum(nil)), a.Eco, a.Name, a.File)
		return sum, err
	}
	// Whichever download got there first is the pin, so simultaneous first requests get the same bytes.
	// That only differs for Composer, which has no upstream hash to compare with.
	var pinned string
	err = s.db.QueryRowContext(ctx, `SELECT sha256 FROM artifacts WHERE eco=? AND name=? AND file=?`, a.Eco, a.Name, a.File).Scan(&pinned)
	return pinned, err
}
