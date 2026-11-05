package main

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
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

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
	doc, err := parseNPM(body)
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
	for v, t := range moved {
		doc.times[v] = t.UTC().Format(time.RFC3339)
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
	var newestVerdict verdict
	abbreviated := strings.Contains(r.Header.Get("Accept"), "application/vnd.npm.install-v1+json")
	facts := npmFacts(doc, s.now())
	held := map[string]time.Time{}
	var newestOffered time.Time
	for ver, raw := range doc.versions {
		pub := doc.published(ver)
		v := pol.check(ver, pub, facts[ver])
		if !v.OK {
			if v.Rule == "quarantine" {
				held[ver] = pub
			}
			withheld = append(withheld, ver)
			if newestBlocked == "" || pub.After(newestBlockedAt) {
				newestBlocked, newestBlockedAt, newestVerdict = ver, pub, v
			}
			continue
		}
		out, err := s.rewriteNPMVersion(raw, name, abbreviated)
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

	s.enqueueHeld(ctx, "npm", name, held)
	if len(withheld) > 0 && worthLogging(newestVerdict, newestBlockedAt, newestOffered) {
		s.logEventOnce(ctx, event{
			Actor: actorOf(r), IP: s.clientIP(r), Eco: "npm", Name: name, Version: newestBlocked,
			Action: newestVerdict.Status(), Rule: newestVerdict.Rule,
			Detail: fmt.Sprintf("%d of %s withheld from metadata. Newest: %s", len(withheld), plural(len(doc.versions), "version"), newestVerdict.Reason),
		})
	}
	if len(kept) == 0 && len(withheld) > 0 {
		// The JSON "error" field is what npm prints to the developer.
		writeJSON(w, http.StatusForbidden, map[string]string{"error": fmt.Sprintf("pratique: no version of %s is cleared. %s. %s", name, newestVerdict.Reason, s.exceptionHint("npm", name))})
		return
	}

	tags := repointTags(doc.tags, kept, allowed)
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
	facts := npmFacts(doc, s.now())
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
		s.serveArtifact(w, r, artifactReq{
			Eco: "npm", Name: name, Version: ver, File: file,
			UpstreamURL: v.Dist.Tarball, Declared: declared, Published: doc.published(ver), Facts: facts[ver],
		})
		return
	}
	http.Error(w, "pratique: "+name+" has no published file named "+file, http.StatusNotFound)
}
