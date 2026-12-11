package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pratiquedev/pratique/internal/policy"

	"golang.org/x/mod/semver"
)

var npmName = regexp.MustCompile(`^(@[A-Za-z0-9~-][A-Za-z0-9._~-]*/)?[A-Za-z0-9~-][A-Za-z0-9._~-]*$`)

// abbreviated fields, per npm's install-v1 metadata format.
var npmAbbrevFields = []string{
	"name", "version", "dist", "deprecated", "dependencies", "optionalDependencies",
	"devDependencies", "peerDependencies", "peerDependenciesMeta", "bundleDependencies",
	"bundledDependencies", "acceptDependencies", "bin", "directories", "engines", "cpu", "os",
	"libc", "funding", "_hasShrinkwrap", "hasInstallScript",
}

func (s *Server) handleNPM(w http.ResponseWriter, r *http.Request) {
	// Scoped names arrive as @scope%2Fname, so routing must use the escaped path.
	rest := strings.TrimPrefix(r.URL.EscapedPath(), "/npm/")
	if strings.HasPrefix(rest, "-/") {
		if r.Method == http.MethodPost && rest == "-/npm/v1/security/advisories/bulk" {
			s.npmAudit(w, r)
			return
		}
		http.NotFound(w, r) // search and the other npm service endpoints aren't offered
		return
	}
	escName, file, isTarball := strings.Cut(rest, "/-/")
	name, err := url.PathUnescape(escName)
	if err != nil || !npmName.MatchString(name) {
		http.Error(w, "pratique: invalid package name", http.StatusBadRequest)
		return
	}
	if r.Method == http.MethodPut && !isTarball {
		s.npmPublish(w, r, name)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "pratique: this method is not supported here", http.StatusMethodNotAllowed)
		return
	}
	private, err := s.isPrivate(r.Context(), "npm", name)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	switch {
	case private && isTarball:
		s.privateFile(w, r, "npm", name, file)
	case private:
		s.npmPrivateMetadata(w, r, name)
	case isTarball:
		s.npmTarball(w, r, name, file)
	default:
		s.npmMetadata(w, r, name)
	}
}

type npmDoc struct {
	raw      map[string]json.RawMessage
	versions map[string]json.RawMessage
	times    map[string]string
	tags     map[string]string
	cached   *npmEntry // set when this document is shared, which makes it read-only
	moved    bool      // a release's date differs from the document's
}

// Parsing a popular package's document, and rewriting every version in it, takes hundreds of
// milliseconds and hundreds of megabytes per request. Nothing kept here depends on policy, which is
// checked on every request, or on a person's settings. The key covers the name and the whole body, so
// a change upstream is a new entry.
const (
	npmCacheMinBody = 1 << 20 // smaller documents are quick to parse
	npmCacheBudget  = 512 << 20
	npmCacheFactor  = 4 // a parsed document and its rewrites, against the size of its body
	npmFactsTTL     = time.Minute
)

type npmEntry struct {
	doc      *npmDoc
	cost     int64
	used     time.Time
	rewrites sync.Map // abbreviated or full, then version, to the rewritten JSON

	mu      sync.Mutex
	facts   map[string]policy.Facts
	factsAt time.Time
}

type npmDocCache struct {
	mu      sync.Mutex
	entries map[[sha256.Size]byte]*npmEntry
	total   int64
}

func (c *npmDocCache) parse(name string, body []byte, now time.Time) (*npmDoc, error) {
	if len(body) < npmCacheMinBody {
		return parseNPM(body)
	}
	h := sha256.New()
	h.Write([]byte(name))
	h.Write([]byte{0})
	h.Write(body)
	key := [sha256.Size]byte(h.Sum(nil))
	c.mu.Lock()
	if e, ok := c.entries[key]; ok {
		e.used = now
		c.mu.Unlock()
		return e.doc, nil
	}
	c.mu.Unlock()
	doc, err := parseNPM(body)
	if err != nil {
		return nil, err
	}
	cost := int64(len(body)) * npmCacheFactor
	if cost > npmCacheBudget {
		return doc, nil
	}
	e := &npmEntry{doc: doc, cost: cost, used: now}
	doc.cached = e
	c.mu.Lock()
	defer c.mu.Unlock()
	if have, ok := c.entries[key]; ok {
		return have.doc, nil
	}
	if c.entries == nil {
		c.entries = map[[sha256.Size]byte]*npmEntry{}
	}
	// ponytail: a linear scan for the oldest, which is fine for the few documents this budget holds.
	for c.total+cost > npmCacheBudget {
		var oldest [sha256.Size]byte
		var at time.Time
		for k, v := range c.entries {
			if at.IsZero() || v.used.Before(at) {
				oldest, at = k, v.used
			}
		}
		c.total -= c.entries[oldest].cost
		delete(c.entries, oldest)
	}
	c.entries[key] = e
	c.total += cost
	return doc, nil
}

// factsFor reuses a shared document's facts for a short while, because signals depend on the time.
// A document with a moved date works them out afresh, because their order depends on those dates.
func (d *npmDoc) factsFor(now time.Time) map[string]policy.Facts {
	e := d.cached
	if e == nil || d.moved {
		return npmFacts(d, now)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.facts == nil || now.Sub(e.factsAt) >= npmFactsTTL || now.Before(e.factsAt) {
		e.facts, e.factsAt = npmFacts(d, now), now
	}
	return e.facts
}

func (s *Server) rewriteVersion(doc *npmDoc, ver string, raw json.RawMessage, name string, abbreviated bool) (json.RawMessage, error) {
	if doc.cached == nil {
		return s.rewriteNPMVersion(raw, name, abbreviated)
	}
	key := "full\x00" + ver
	if abbreviated {
		key = "short\x00" + ver
	}
	if out, ok := doc.cached.rewrites.Load(key); ok {
		return out.(json.RawMessage), nil
	}
	out, err := s.rewriteNPMVersion(raw, name, abbreviated)
	if err == nil {
		doc.cached.rewrites.Store(key, out)
	}
	return out, err
}

func parseNPM(body []byte) (*npmDoc, error) {
	d := &npmDoc{}
	if err := json.Unmarshal(body, &d.raw); err != nil {
		return nil, fmt.Errorf("parsing npm metadata: %w", err)
	}
	for key, dst := range map[string]any{"versions": &d.versions, "time": &d.times, "dist-tags": &d.tags} {
		if b, ok := d.raw[key]; ok {
			if err := json.Unmarshal(b, dst); err != nil {
				return nil, fmt.Errorf("parsing npm %s: %w", key, err)
			}
		}
	}
	return d, nil
}

// npmLoad returns a package's metadata, with any release that appeared backdated moved to when it
// was first seen, so that everything reading a publish date sees the same one.
func (s *Server) npmLoad(ctx context.Context, name string) (*npmDoc, error) {
	body, err := s.fetchMeta(ctx, "npm", name)
	if err != nil {
		return nil, err
	}
	doc, err := s.npmDocs.parse(name, body, s.now())
	if err != nil {
		return nil, err
	}
	dates := make(map[string]time.Time, len(doc.versions))
	for v := range doc.versions {
		dates[v] = doc.published(v)
	}
	moved, err := s.firstSeen(ctx, "npm", name, dates)
	if err != nil {
		return nil, err
	}
	if len(moved) > 0 {
		// A shared document is read-only, so this request gets its own dates.
		own := *doc
		own.times = maps.Clone(doc.times)
		own.moved = true
		doc = &own
		for v, t := range moved {
			doc.times[v] = t.UTC().Format(time.RFC3339)
		}
	}
	return doc, nil
}

func (d *npmDoc) published(version string) time.Time {
	t, err := time.Parse(time.RFC3339, d.times[version])
	if err != nil {
		return time.Time{}
	}
	return t
}

// metaError turns a metadata failure into the right client response.
func (s *Server) metaError(w http.ResponseWriter, err error) {
	if errors.Is(err, errNotFound) {
		http.Error(w, "pratique: package not found upstream", http.StatusNotFound)
		return
	}
	slog.Error("metadata fetch failed", "err", err)
	http.Error(w, "pratique: could not reach the upstream registry", http.StatusBadGateway)
}

func (s *Server) npmMetadata(w http.ResponseWriter, r *http.Request, name string) {
	ctx := r.Context()
	release, err := s.metaGate(ctx, "npm", name)
	if err != nil {
		s.metaError(w, err)
		return
	}
	defer release()
	doc, err := s.npmLoad(ctx, name)
	if err != nil {
		s.metaError(w, err)
		return
	}
	pol, err := s.policyFor(ctx, "npm", name)
	if err != nil {
		s.unavailable(w, err)
		return
	}

	kept := map[string]json.RawMessage{}
	allowed := []string{}
	var withheld []string
	var newestBlocked string
	var newestBlockedAt time.Time
	var newestVerdict policy.Verdict
	abbreviated := strings.Contains(r.Header.Get("Accept"), "application/vnd.npm.install-v1+json")
	facts := doc.factsFor(s.now())
	var newestOffered time.Time
	published := make(map[string]time.Time, len(doc.versions))
	for ver, raw := range doc.versions {
		pub := doc.published(ver)
		published[ver] = pub
		v := pol.Check(ver, pub, facts[ver])
		if !v.OK {
			withheld = append(withheld, ver)
			if newestBlocked == "" || pub.After(newestBlockedAt) {
				newestBlocked, newestBlockedAt, newestVerdict = ver, pub, v
			}
			// Listed as deprecated rather than left out, so a client that asks for it says why instead of
			// "no matching version". npm picks a deprecated version only when nothing else fits, and the
			// download is refused anyway.
			if out, err := s.rewriteVersion(doc, ver, raw, name, abbreviated); err == nil {
				if out, err = deprecate(out, s.listingNote(v, "npm", name, ver)); err == nil {
					kept[ver] = out
				}
			}
			continue
		}
		out, err := s.rewriteVersion(doc, ver, raw, name, abbreviated)
		if err != nil {
			slog.Warn("dropping unparseable npm version", "name", name, "version", ver, "err", err)
			continue
		}
		kept[ver] = out
		if pub.After(newestOffered) {
			newestOffered = pub
		}
		allowed = append(allowed, ver)
	}

	s.queueProvenance(ctx, "npm", name, published)
	if len(withheld) > 0 && policy.WorthLogging(newestVerdict, newestBlockedAt, newestOffered) {
		s.logEventOnce(ctx, event{
			Actor: actorOf(r), IP: s.clientIP(r), Eco: "npm", Name: name, Version: newestBlocked,
			Action: newestVerdict.Status(), Rule: newestVerdict.Rule,
			Detail: fmt.Sprintf("%d of %s withheld from metadata. Newest: %s", len(withheld), plural(len(doc.versions), "version"), newestVerdict.Reason),
		})
	}
	if len(allowed) == 0 && len(withheld) > 0 {
		// The JSON "error" field is what npm prints to the developer.
		writeJSON(w, http.StatusForbidden, map[string]string{"error": fmt.Sprintf("pratique: no version of %s is cleared. %s. %s", name, newestVerdict.Reason, s.exceptionHint("npm", name, ""))})
		return
	}

	cleared := make(map[string]json.RawMessage, len(allowed))
	for _, v := range allowed {
		cleared[v] = kept[v]
	}
	tags := repointTags(doc.tags, cleared, allowed)
	times := map[string]string{}
	for k, t := range doc.times {
		_, keep := kept[k]
		if keep || k == "created" || k == "modified" {
			times[k] = t
		}
	}

	out := map[string]any{"name": name, "dist-tags": tags, "versions": kept, "time": times}
	if !abbreviated {
		for _, k := range []string{"description", "homepage", "repository", "license", "maintainers", "keywords", "author", "bugs"} {
			if b, ok := doc.raw[k]; ok {
				out[k] = b
			}
		}
	} else if b, ok := doc.times["modified"]; ok {
		out["modified"] = b
	}

	b, err := json.Marshal(out)
	if err != nil {
		http.Error(w, "pratique: encoding failed", http.StatusInternalServerError)
		return
	}
	// A slow client shouldn't hold up everyone else's metadata while this is sent.
	release()
	serveRaw(w, r, b, "application/json")
}

// serveBytes writes JSON with an ETag derived from the filtered output, so a policy change
// invalidates client caches. Metadata is never cacheable without revalidation.
func serveBytes(w http.ResponseWriter, r *http.Request, v any, contentType string) {
	b, err := json.Marshal(v)
	if err != nil {
		http.Error(w, "pratique: encoding failed", http.StatusInternalServerError)
		return
	}
	serveRaw(w, r, b, contentType)
}

func serveRaw(w http.ResponseWriter, r *http.Request, b []byte, contentType string) {
	sum := sha256.Sum256(b)
	etag := `"` + hex.EncodeToString(sum[:16]) + `"`
	w.Header().Set("ETag", etag)
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Vary", "Accept, Accept-Encoding")
	// Checked before compressing so revalidation costs no CPU.
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if len(b) > 1024 && strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		var buf bytes.Buffer
		zw, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
		if err == nil {
			if _, err = zw.Write(b); err == nil {
				err = zw.Close()
			}
		}
		if err == nil {
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
			if r.Method != http.MethodHead {
				w.Write(buf.Bytes())
			}
			return
		}
	}
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(b))
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func (s *Server) rewriteNPMVersion(raw json.RawMessage, name string, abbreviated bool) (json.RawMessage, error) {
	var v map[string]json.RawMessage
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	var dist map[string]json.RawMessage
	if err := json.Unmarshal(v["dist"], &dist); err != nil {
		return nil, err
	}
	var tarball string
	if err := json.Unmarshal(dist["tarball"], &tarball); err != nil {
		return nil, err
	}
	nu, err := json.Marshal(s.cfg.PublicURL + "/npm/" + name + "/-/" + path.Base(tarball))
	if err != nil {
		return nil, err
	}
	dist["tarball"] = nu
	if v["dist"], err = json.Marshal(dist); err != nil {
		return nil, err
	}
	if abbreviated {
		short := make(map[string]json.RawMessage, len(npmAbbrevFields))
		for _, k := range npmAbbrevFields {
			if b, ok := v[k]; ok {
				short[k] = b
			}
		}
		v = short
	}
	return json.Marshal(v)
}

// repointTags keeps tags on cleared versions and moves latest to the best cleared stable release
// not newer than the original. Other tags on withheld versions are removed.
func repointTags(tags map[string]string, kept map[string]json.RawMessage, allowed []string) map[string]string {
	out := map[string]string{}
	for tag, ver := range tags {
		if _, ok := kept[ver]; ok {
			out[tag] = ver
		}
	}
	if _, ok := out["latest"]; ok {
		return out
	}
	orig := "v" + tags["latest"]
	var below, stable []string
	for _, v := range allowed {
		sv := "v" + v
		if !semver.IsValid(sv) || semver.Prerelease(sv) != "" {
			continue
		}
		stable = append(stable, sv)
		if !semver.IsValid(orig) || semver.Compare(sv, orig) < 0 {
			below = append(below, sv)
		}
	}
	pool := below
	if len(pool) == 0 {
		pool = stable
	}
	if len(pool) > 0 {
		sort.Slice(pool, func(i, j int) bool { return semver.Compare(pool[i], pool[j]) < 0 })
		out["latest"] = strings.TrimPrefix(pool[len(pool)-1], "v")
	}
	return out
}

func npmFile(tarball string) string { return path.Base(tarball) }

func (s *Server) npmTarball(w http.ResponseWriter, r *http.Request, name, file string) {
	ctx := r.Context()
	if file == "" || strings.ContainsAny(file, "/\\") {
		http.Error(w, "pratique: invalid file name", http.StatusBadRequest)
		return
	}
	release, err := s.metaGate(ctx, "npm", name)
	if err != nil {
		s.metaError(w, err)
		return
	}
	defer release()
	doc, err := s.npmLoad(ctx, name)
	if err != nil {
		s.metaError(w, err)
		return
	}
	facts := doc.factsFor(s.now())
	for ver, raw := range doc.versions {
		var v struct {
			Dist struct {
				Tarball   string `json:"tarball"`
				Integrity string `json:"integrity"`
				Shasum    string `json:"shasum"`
			} `json:"dist"`
		}
		if json.Unmarshal(raw, &v) != nil || path.Base(v.Dist.Tarball) != file {
			continue
		}
		declared := ""
		switch {
		case strings.HasPrefix(v.Dist.Integrity, "sha512-"):
			declared = v.Dist.Integrity
		case v.Dist.Shasum != "":
			declared = "sha1-" + v.Dist.Shasum
		}
		release() // a download can take a long time
		// An npm version has one tarball. The pin is kept by file name, so a new name for a pinned
		// version would otherwise be served as a first download.
		var other string
		if s.db.QueryRowContext(ctx, `SELECT file FROM artifacts WHERE eco='npm' AND name=? AND version=? AND file<>? LIMIT 1`, name, ver, file).Scan(&other) == nil {
			s.openIncident(ctx, "hash-changed", "npm", name, ver, fmt.Sprintf("%s: pinned as %s, registry now names another file", file, other))
			s.refuse(w, r, event{Actor: actorOf(r), IP: s.clientIP(r), Eco: "npm", Name: name, Version: ver, File: file}, "hash-changed", "the registry changed the file of a published version")
			return
		}
		s.serveArtifact(w, r, artifactReq{
			Eco: "npm", Name: name, Version: ver, File: file,
			UpstreamURL: v.Dist.Tarball, Declared: declared, Published: doc.published(ver), Facts: facts[ver],
		})
		return
	}
	http.Error(w, "pratique: "+name+" has no published file named "+file, http.StatusNotFound)
}

// deprecate marks an npm version deprecated with a message, which npm shows when it's chosen.
func deprecate(raw json.RawMessage, msg string) (json.RawMessage, error) {
	var v map[string]json.RawMessage
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	b, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}
	v["deprecated"] = b
	return json.Marshal(v)
}
