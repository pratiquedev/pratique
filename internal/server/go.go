package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pratiquedev/pratique/internal/policy"

	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
	"golang.org/x/mod/sumdb"
	"golang.org/x/mod/sumdb/dirhash"
	"golang.org/x/sync/errgroup"
)

// Go clients speak the GOPROXY protocol, which has no publish times or hashes in its listing. So each
// version's time is read from its own .info file and kept, because they never change. Each file is
// verified against the Go checksum database, a public log nobody can quietly rewrite, because the
// module proxy itself states no hash.

const (
	maxGoInfoBytes  = 64 << 10
	goInfoFetches   = 8
	maxGoVersions   = 5000
	maxGoSumDBBytes = 8 << 20
	goSumDBName     = "sum.golang.org"
	goSumDBKey      = "sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8"
)

// goEscape is the module path as it appears in a proxy URL, where capitals are written with a "!".
func goEscape(path string) string {
	escaped, err := module.EscapePath(path)
	if err != nil {
		return path
	}
	return escaped
}

func (s *Server) goUpstreamFile(path, version, suffix string) (string, error) {
	v, err := module.EscapeVersion(version)
	if err != nil {
		return "", err
	}
	return s.conf().GoProxy + "/" + goEscape(path) + "/@v/" + v + suffix, nil
}

// goInfo returns when a version was published, reading it upstream the first time.
func (s *Server) goInfo(ctx context.Context, path, version string) (time.Time, bool, error) {
	var at int64
	err := s.db.QueryRowContext(ctx, `SELECT published FROM go_versions WHERE module=? AND version=?`, path, version).Scan(&at)
	if err == nil {
		return time.Unix(at, 0), true, nil
	}
	u, err := s.goUpstreamFile(path, version, ".info")
	if err != nil {
		return time.Time{}, false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return time.Time{}, false, err
	}
	req.Header.Set("User-Agent", "pratique/0.1")
	resp, err := s.http.Do(req)
	if err != nil {
		return time.Time{}, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
		return time.Time{}, false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return time.Time{}, false, fmt.Errorf("upstream returned %d", resp.StatusCode)
	}
	var info struct {
		Version string
		Time    time.Time
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxGoInfoBytes)).Decode(&info); err != nil {
		return time.Time{}, false, fmt.Errorf("reading %s: %w", version, err)
	}
	if info.Version != version || info.Time.IsZero() {
		return time.Time{}, false, nil // the file isn't about this version, so it says nothing about it
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO go_versions (module, version, published, h1_zip, h1_mod) VALUES (?,?,?,'','') ON CONFLICT DO NOTHING`, path, version, info.Time.Unix())
	return info.Time, true, err
}

// goLoad returns a module's listed versions. A version whose time can't be read is left out, because
// its age can't be verified.
func (s *Server) goLoad(ctx context.Context, path string) (map[string]versionInfo, error) {
	body, err := s.fetchMeta(ctx, "go", path)
	if err != nil {
		return nil, err
	}
	var versions []string
	for _, v := range strings.Fields(string(body)) {
		if module.Check(path, v) == nil && len(versions) < maxGoVersions {
			versions = append(versions, v)
		}
	}
	dates := make(map[string]time.Time, len(versions))
	var mu sync.Mutex
	var g errgroup.Group
	g.SetLimit(goInfoFetches)
	for _, v := range versions {
		g.Go(func() error {
			at, ok, err := s.goInfo(ctx, path, v)
			if err != nil {
				slog.Warn("could not read a Go version's time", "module", path, "version", v, "err", err)
				return nil
			}
			if ok {
				mu.Lock()
				dates[v] = at
				mu.Unlock()
			}
			return nil
		})
	}
	_ = g.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	moved, err := s.firstSeen(ctx, "go", path, dates)
	if err != nil {
		return nil, err
	}
	for v, at := range moved {
		dates[v] = at
	}
	return goFacts(dates, s.now()), nil
}

func goFacts(dates map[string]time.Time, now time.Time) map[string]versionInfo {
	ordered := make([]string, 0, len(dates))
	for v := range dates {
		ordered = append(ordered, v)
	}
	sort.Slice(ordered, func(i, j int) bool {
		if !dates[ordered[i]].Equal(dates[ordered[j]]) {
			return dates[ordered[i]].Before(dates[ordered[j]])
		}
		return semver.Compare(ordered[i], ordered[j]) < 0
	})
	out := make(map[string]versionInfo, len(ordered))
	established := len(ordered) > 0 && policy.IsEstablished(dates[ordered[0]], len(ordered), now)
	for i, v := range ordered {
		f := policy.Facts{Established: established, Idle: now.Sub(dates[ordered[len(ordered)-1]])}
		if i > 0 {
			f.ReleaseGap = policy.RecentGap(dates[ordered[i-1]], dates[v], now)
		}
		out[v] = versionInfo{dates[v], f}
	}
	return out
}

// goVersion finds one version. A pseudo-version isn't listed, so its time is the commit's own, which
// its author controls. That's a known limit of Go's protocol, and a reason to prefer tagged releases.
func (s *Server) goVersion(ctx context.Context, path, version string) (versionInfo, bool, error) {
	versions, err := s.goLoad(ctx, path)
	if err != nil && !errors.Is(err, errNotFound) {
		return versionInfo{}, false, err
	}
	if info, ok := versions[version]; ok {
		return info, true, nil
	}
	at, ok, err := s.goInfo(ctx, path, version)
	if err != nil || !ok {
		return versionInfo{}, false, err
	}
	// A tag the listing doesn't show yet is newer than the listing. Its commit time can be
	// backdated, so it waits from now until the next listing records when it was first seen.
	if !module.IsPseudoVersion(version) {
		at = s.now()
	}
	return versionInfo{Published: at}, true, nil
}

// --- Checksums

// goSums returns the hashes the checksum database records for a version's zip and go.mod.
func (s *Server) goSums(ctx context.Context, path, version string) (string, string, error) {
	var zipHash, modHash string
	err := s.db.QueryRowContext(ctx, `SELECT h1_zip, h1_mod FROM go_versions WHERE module=? AND version=?`, path, version).Scan(&zipHash, &modHash)
	if err == nil && zipHash != "" && modHash != "" {
		return zipHash, modHash, nil
	}
	lookup := s.goSumLookup
	if lookup == nil {
		lookup = s.goSumClient().lookup
	}
	if zipHash, modHash, err = lookup(path, version); err != nil {
		return "", "", err
	}
	_, err = s.db.ExecContext(ctx, `UPDATE go_versions SET h1_zip=?, h1_mod=? WHERE module=? AND version=?`, zipHash, modHash, path, version)
	return zipHash, modHash, err
}

// goSumDB connects the checksum client to Pratique's storage and HTTP client.
type goSumDB struct {
	s      *Server
	client *sumdb.Client
	mu     sync.Mutex
	cache  map[string][]byte
}

func (s *Server) goSumClient() *goSumDB {
	s.goSumOnce.Do(func() {
		s.goSum = &goSumDB{s: s, cache: map[string][]byte{}}
		s.goSum.client = sumdb.NewClient(s.goSum)
	})
	return s.goSum
}

func (d *goSumDB) lookup(path, version string) (string, string, error) {
	var hashes [2]string
	// The zip and the go.mod are asked for separately, and each answer has its own go.sum line.
	for i, key := range []string{version, version + "/go.mod"} {
		lines, err := d.client.Lookup(path, key)
		if err != nil {
			return "", "", err
		}
		for _, line := range lines {
			if f := strings.Fields(line); len(f) == 3 && f[0] == path && f[1] == key {
				hashes[i] = f[2]
			}
		}
		if hashes[i] == "" {
			return "", "", errors.New("the checksum database has no record of this version")
		}
	}
	return hashes[0], hashes[1], nil
}

func (d *goSumDB) ReadRemote(p string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.s.conf().GoSumDB+p, nil)
	if err != nil {
		return nil, err
	}
	resp, err := d.s.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the checksum database returned %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxGoSumDBBytes))
}

// ReadConfig holds the database's key, and the newest log state seen. Keeping that state means a
// database that later shows a different history gets caught.
func (d *goSumDB) ReadConfig(file string) ([]byte, error) {
	if file == "key" {
		return []byte(goSumDBKey), nil
	}
	var value []byte
	err := d.s.db.QueryRowContext(context.Background(), `SELECT value FROM go_sum_state WHERE name=?`, file).Scan(&value)
	if err != nil {
		return []byte{}, nil // an empty state is how the client starts
	}
	return value, nil
}

func (d *goSumDB) WriteConfig(file string, old, new []byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	ctx := context.Background()
	current, err := d.ReadConfig(file)
	if err != nil {
		return err
	}
	if string(current) != string(old) {
		return sumdb.ErrWriteConflict
	}
	_, err = d.s.db.ExecContext(ctx, `INSERT INTO go_sum_state (name, value) VALUES (?,?) ON CONFLICT (name) DO UPDATE SET value=excluded.value`, file, new)
	return err
}

// ponytail: an in-memory cache that's dropped when full, which only costs a few refetches.
func (d *goSumDB) ReadCache(file string) ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if b, ok := d.cache[file]; ok {
		return b, nil
	}
	return nil, os.ErrNotExist
}

func (d *goSumDB) WriteCache(file string, data []byte) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.cache) >= 4096 {
		d.cache = map[string][]byte{}
	}
	d.cache[file] = data
}

func (d *goSumDB) Log(msg string) { slog.Debug("go checksum database", "msg", msg) }

// SecurityError means the database showed two different histories, which should never happen.
func (d *goSumDB) SecurityError(msg string) {
	slog.Error("the Go checksum database failed a security check", "msg", msg)
	d.s.openIncident(context.Background(), "goproxy-sumdb", "go", goSumDBName, "", "the checksum database failed a consistency check")
}

// verifyGoFile compares a downloaded file with the checksum database's record for it.
func verifyGoFile(file, tmp string) (string, error) {
	if strings.HasSuffix(file, ".mod") {
		return dirhash.Hash1([]string{"go.mod"}, func(string) (io.ReadCloser, error) { return os.Open(tmp) })
	}
	return dirhash.HashZip(tmp, dirhash.Hash1)
}

// --- Serving

func (s *Server) handleGo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "pratique: this registry is read-only", http.StatusMethodNotAllowed)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/go/")
	if strings.HasPrefix(rest, "sumdb/") {
		s.goSumDBProxy(w, r, strings.TrimPrefix(rest, "sumdb/"))
		return
	}
	escaped, tail := "", ""
	switch {
	case strings.HasSuffix(rest, "/@latest"):
		escaped, tail = strings.TrimSuffix(rest, "/@latest"), "@latest"
	case strings.Contains(rest, "/@v/"):
		escaped, tail, _ = strings.Cut(rest, "/@v/")
	default:
		http.NotFound(w, r)
		return
	}
	path, err := module.UnescapePath(escaped)
	if err != nil || module.CheckPath(path) != nil {
		http.Error(w, "pratique: that isn't a valid module path", http.StatusNotFound)
		return
	}
	ctx := r.Context()
	private, err := s.isPrivate(ctx, "go", path)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	if private {
		// Go treats a 404 as "not here", and this name must never be looked up outside.
		http.Error(w, "pratique: "+path+" is a reserved internal name, and it's never fetched upstream", http.StatusNotFound)
		return
	}
	switch {
	case tail == "@latest":
		s.goLatest(w, r, path)
	case tail == "list":
		s.goList(w, r, path)
	case strings.HasSuffix(tail, ".info"):
		s.goInfoFile(w, r, path, strings.TrimSuffix(tail, ".info"))
	case strings.HasSuffix(tail, ".mod"):
		s.goFile(w, r, path, strings.TrimSuffix(tail, ".mod"), ".mod")
	case strings.HasSuffix(tail, ".zip"):
		s.goFile(w, r, path, strings.TrimSuffix(tail, ".zip"), ".zip")
	default:
		http.NotFound(w, r)
	}
}

func goUnescapedVersion(path, raw string) (string, bool) {
	v, err := module.UnescapeVersion(raw)
	if err != nil || module.Check(path, v) != nil {
		return "", false
	}
	return v, true
}

// goList offers only what's cleared. A held release simply isn't there, so go picks the newest allowed.
func (s *Server) goList(w http.ResponseWriter, r *http.Request, path string) {
	ctx := r.Context()
	versions, err := s.goLoad(ctx, path)
	if err != nil {
		s.metaError(w, err)
		return
	}
	pol, err := s.policyFor(ctx, "go", path)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	kept := s.listingFilter(r, "go", path, versions, pol)
	sort.Slice(kept, func(i, j int) bool { return semver.Compare(kept[i], kept[j]) < 0 })
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	for _, v := range kept {
		fmt.Fprintln(w, v)
	}
}

// listingFilter keeps the versions policy clears, and logs the newest one it withholds.
func (s *Server) listingFilter(r *http.Request, eco, path string, versions map[string]versionInfo, pol *policy.Policy) []string {
	var kept []string
	withheld := 0
	var newest string
	var newestAt, newestOffered time.Time
	var newestVerdict policy.Verdict
	for v, info := range versions {
		vd := pol.Check(v, info.Published, info.Facts)
		if vd.OK {
			kept = append(kept, v)
			if info.Published.After(newestOffered) {
				newestOffered = info.Published
			}
			continue
		}
		withheld++
		if newest == "" || info.Published.After(newestAt) {
			newest, newestAt, newestVerdict = v, info.Published, vd
		}
	}
	if withheld > 0 && policy.WorthLogging(newestVerdict, newestAt, newestOffered) {
		s.logEventOnce(r.Context(), event{
			Actor: actorOf(r), IP: s.clientIP(r), Eco: eco, Name: path, Version: newest,
			Action: newestVerdict.Status(), Rule: newestVerdict.Rule,
			Detail: fmt.Sprintf("%d of %s withheld from metadata. Newest: %s", withheld, plural(len(versions), "version"), newestVerdict.Reason),
		})
	}
	return kept
}

func (s *Server) goLatest(w http.ResponseWriter, r *http.Request, path string) {
	ctx := r.Context()
	versions, err := s.goLoad(ctx, path)
	if err != nil {
		s.metaError(w, err)
		return
	}
	pol, err := s.policyFor(ctx, "go", path)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	kept := s.listingFilter(r, "go", path, versions, pol)
	// A release is preferred to a prerelease, the same way go chooses.
	sort.Slice(kept, func(i, j int) bool {
		pi, pj := semver.Prerelease(kept[i]) != "", semver.Prerelease(kept[j]) != ""
		if pi != pj {
			return pi
		}
		return semver.Compare(kept[i], kept[j]) < 0
	})
	if len(kept) > 0 {
		v := kept[len(kept)-1]
		writeJSON(w, http.StatusOK, map[string]any{"Version": v, "Time": versions[v].Published.UTC().Format(time.RFC3339)})
		return
	}
	if len(versions) > 0 {
		http.Error(w, "pratique: no version of "+path+" is cleared. "+s.exceptionHint("go", path, ""), http.StatusForbidden)
		return
	}
	http.Error(w, "pratique: "+path+" has no tagged release, so ask for a specific version", http.StatusNotFound)
}

func (s *Server) goInfoFile(w http.ResponseWriter, r *http.Request, path, raw string) {
	version, ok := goUnescapedVersion(path, raw)
	if !ok {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	info, found, err := s.goVersion(ctx, path, version)
	if err != nil {
		s.metaError(w, err)
		return
	}
	if !found {
		http.Error(w, "pratique: "+path+" has no version "+version, http.StatusNotFound)
		return
	}
	pol, err := s.policyFor(ctx, "go", path)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	if v := pol.Check(version, info.Published, info.Facts); !v.OK {
		http.Error(w, fmt.Sprintf("pratique: %s %s@%s: %s.%s %s", v.Status(), path, version, v.Reason, refusalAdvice(v.Rule), s.exceptionHint("go", path, version)), http.StatusForbidden)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"Version": version, "Time": info.Published.UTC().Format(time.RFC3339)})
}

func (s *Server) goFile(w http.ResponseWriter, r *http.Request, path, raw, suffix string) {
	version, ok := goUnescapedVersion(path, raw)
	if !ok {
		http.NotFound(w, r)
		return
	}
	a, err := s.goArtifact(r.Context(), path, version, suffix)
	if err != nil {
		if errors.Is(err, errNotFound) {
			http.Error(w, "pratique: "+path+" has no version "+version, http.StatusNotFound)
			return
		}
		slog.Warn("could not prepare a Go file", "module", path, "version", version, "err", err)
		http.Error(w, "pratique: "+path+"@"+version+" can't be verified against the Go checksum database, so it isn't served", http.StatusBadGateway)
		return
	}
	a.Sidecar = suffix == ".mod" // go reads go.mod for many versions it never installs
	s.serveArtifact(w, r, a)
}

func (s *Server) goArtifact(ctx context.Context, path, version, suffix string) (artifactReq, error) {
	info, found, err := s.goVersion(ctx, path, version)
	if err != nil {
		return artifactReq{}, err
	}
	if !found {
		return artifactReq{}, errNotFound
	}
	a := artifactReq{Eco: "go", Name: path, Version: version, File: version + suffix, Published: info.Published, Facts: info.Facts}
	if a.UpstreamURL, err = s.goUpstreamFile(path, version, suffix); err != nil {
		return artifactReq{}, err
	}
	// A held release isn't looked up: it won't be served, so there's nothing yet to verify.
	pol, err := s.policyFor(ctx, "go", path)
	if err != nil {
		return artifactReq{}, err
	}
	if !pol.Check(version, info.Published, info.Facts).OK {
		a.Declared = "go-unverified"
		return a, nil
	}
	zipHash, modHash, err := s.goSums(ctx, path, version)
	if err != nil {
		return artifactReq{}, err
	}
	a.Declared = "go-" + zipHash
	if suffix == ".mod" {
		a.Declared = "go-" + modHash
	}
	return a, nil
}

// goSumDBProxy passes Go's checksum lookups through, so that clients can verify what they get without
// reaching outside themselves. The client checks the database's signatures, so nothing here is trusted.
func (s *Server) goSumDBProxy(w http.ResponseWriter, r *http.Request, rest string) {
	name, sub, ok := strings.Cut(rest, "/")
	if !ok || name != goSumDBName {
		http.NotFound(w, r)
		return
	}
	if sub == "supported" {
		w.WriteHeader(http.StatusOK)
		return
	}
	// The path goes into the upstream URL, so it must not be able to leave latest, tile and lookup.
	if strings.ContainsAny(sub, "?#%\\") {
		http.NotFound(w, r)
		return
	}
	for _, seg := range strings.Split(sub, "/") {
		if seg == "" || seg == "." || seg == ".." {
			http.NotFound(w, r)
			return
		}
	}
	ctx := r.Context()
	// A lookup names the module, so an internal one mustn't leave this way either.
	if target, isLookup := strings.CutPrefix(sub, "lookup/"); isLookup {
		escaped, _, _ := strings.Cut(target, "@")
		path, err := module.UnescapePath(escaped)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		private, err := s.isPrivate(ctx, "go", path)
		if err != nil {
			s.unavailable(w, err)
			return
		}
		if private {
			http.Error(w, "pratique: "+path+" is a reserved internal name", http.StatusNotFound)
			return
		}
	} else if sub != "latest" && !strings.HasPrefix(sub, "tile/") {
		http.NotFound(w, r)
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.conf().GoSumDB+"/"+sub, nil)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	resp, err := s.http.Do(req)
	if err != nil {
		http.Error(w, "pratique: could not reach the Go checksum database", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, maxGoSumDBBytes))
}
