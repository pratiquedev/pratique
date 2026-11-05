package main

import (
	"archive/zip"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

var (
	composerNameRe    = regexp.MustCompile(`^[a-z0-9]([_.-]?[a-z0-9]+)*/[a-z0-9](([_.]|-{1,2})?[a-z0-9]+)*$`)
	composerVersionRe = regexp.MustCompile(`^v?[0-9]+(\.[0-9]+){0,3}(-[A-Za-z0-9.]+)?$`)
	githubZipball     = regexp.MustCompile(`^https://api\.github\.com/repos/([^/]+)/([^/]+)/zipball/([^/]+)$`)
)

// composerVersion is one fully expanded release from Packagist.
type composerVersion struct {
	Raw       map[string]json.RawMessage
	Version   string
	Reference string
	DistURL   string
	Shasum    string
	Published time.Time
	Facts     versionFacts
}

func rawString(m map[string]json.RawMessage, key string) string {
	var s string
	if b, ok := m[key]; ok {
		json.Unmarshal(b, &s)
	}
	return s
}

// expandComposer undoes Packagist's minification: each entry only lists what changed since the
// previous one, and "__unset" removes a field.
func expandComposer(entries []map[string]json.RawMessage) []map[string]json.RawMessage {
	out := make([]map[string]json.RawMessage, 0, len(entries))
	cur := map[string]json.RawMessage{}
	for _, e := range entries {
		for k, v := range e {
			if string(v) == `"__unset"` {
				delete(cur, k)
			} else {
				cur[k] = v
			}
		}
		full := make(map[string]json.RawMessage, len(cur))
		for k, v := range cur {
			full[k] = v
		}
		out = append(out, full)
	}
	return out
}

func parseComposer(body []byte, name string) ([]map[string]json.RawMessage, error) {
	var doc struct {
		Packages map[string][]map[string]json.RawMessage `json:"packages"`
		Minified string                                  `json:"minified"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("parsing Packagist metadata: %w", err)
	}
	entries := doc.Packages[name]
	if doc.Minified != "" {
		entries = expandComposer(entries)
	}
	return entries, nil
}

func composerTime(m map[string]json.RawMessage, key string) time.Time {
	t, err := time.Parse(time.RFC3339, rawString(m, key))
	if err != nil {
		return time.Time{}
	}
	return t
}

// composerLicense joins alternatives. A Composer license array means the user may choose any one.
func composerLicense(m map[string]json.RawMessage) string {
	var list []string
	if b, ok := m["license"]; ok {
		json.Unmarshal(b, &list)
	}
	return strings.Join(list, " OR ")
}

// composerLoad returns a package's releases with their facts applied. Packagist's "time" comes
// from Git commit data, which an author can backdate to dodge quarantine, so a release's age is
// counted from the latest of "time", "published-time" and when Pratique first saw it.
func (s *Server) composerLoad(ctx context.Context, name string) ([]composerVersion, error) {
	release, err := s.metaGate(ctx, "composer", name)
	if err != nil {
		return nil, err
	}
	defer release()
	body, err := s.fetchMeta(ctx, "composer", name)
	if err != nil {
		return nil, err
	}
	entries, err := parseComposer(body, name)
	if err != nil {
		return nil, err
	}
	out := make([]composerVersion, 0, len(entries))
	for _, e := range entries {
		v := composerVersion{Raw: e, Version: rawString(e, "version")}
		if v.Version == "" {
			continue
		}
		var dist struct {
			URL       string `json:"url"`
			Type      string `json:"type"`
			Shasum    string `json:"shasum"`
			Reference string `json:"reference"`
		}
		if b, ok := e["dist"]; ok && string(b) != "null" {
			if err := json.Unmarshal(b, &dist); err != nil {
				slog.Warn("dropping a Composer version with invalid dist", "name", name, "version", v.Version, "err", err)
				continue
			}
		}
		if dist.Type == "zip" {
			v.DistURL, v.Shasum, v.Reference = dist.URL, dist.Shasum, dist.Reference
		}
		v.Published = composerTime(e, "time")
		if t := composerTime(e, "published-time"); t.After(v.Published) {
			v.Published = t
		}
		v.Facts.License = composerLicense(e)
		// Composer 2 still loads the legacy composer-installer type as code, with only a warning.
		if t := rawString(e, "type"); t == "composer-plugin" || t == "composer-installer" {
			v.Facts.Signals = append(v.Facts.Signals, riskSignal{Code: "composer-plugin", Detail: "Composer plugins run code during install"})
		}
		v.Facts.Deprecated = composerAbandoned(e["abandoned"])
		out = append(out, v)
	}
	if err := s.composerSeen(ctx, name, out); err != nil {
		return nil, err
	}
	var first time.Time
	for _, v := range out {
		if !v.Published.IsZero() && (first.IsZero() || v.Published.Before(first)) {
			first = v.Published
		}
	}
	established := isEstablished(first, len(out), s.now())
	order := make([]int, len(out))
	for i := range out {
		out[i].Facts.Established = established
		order[i] = i
	}
	// composerSeen may have moved dates, so the order and the gaps come after it.
	sort.SliceStable(order, func(a, b int) bool { return out[order[a]].Published.Before(out[order[b]].Published) })
	if n := len(order); n > 0 && !out[order[n-1]].Published.IsZero() {
		newest := out[order[n-1]].Published
		for k, i := range order {
			out[i].Facts.Idle = s.now().Sub(newest)
			if k > 0 {
				out[i].Facts.ReleaseGap = recentGap(out[order[k-1]].Published, out[i].Published, s.now())
			}
		}
	}
	return out, nil
}

// composerAbandoned reads a version's abandoned field: true, or the name of a replacement.
func composerAbandoned(raw json.RawMessage) string {
	switch t := strings.TrimSpace(string(raw)); t {
	case "", "null", "false":
		return ""
	case "true":
		return "abandoned by its maintainer"
	}
	var replacement string
	if json.Unmarshal(raw, &replacement) != nil || replacement == "" {
		return ""
	}
	return clampText("abandoned by its maintainer, who suggests " + replacement)
}

// composerSeen records when each release first appeared and which commit it pointed to. The first
// time Pratique sees a package there's no history to compare, so it accepts upstream dates. After
// that, a new release's clock starts when it's first seen, and a release that moves to a different
// commit is refused, because that's what a hijacked tag looks like.
func (s *Server) composerSeen(ctx context.Context, name string, versions []composerVersion) error {
	type seen struct {
		ref   string
		first int64
	}
	known := map[string]seen{}
	rows, err := s.db.QueryContext(ctx, `SELECT version, ref, first_seen FROM seen_versions WHERE eco='composer' AND name=?`, name)
	if err != nil {
		return err
	}
	for rows.Next() {
		var v string
		var e seen
		if err := rows.Scan(&v, &e.ref, &e.first); err != nil {
			rows.Close()
			return err
		}
		known[v] = e
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	baseline := len(known) == 0
	var moved []*composerVersion
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for i := range versions {
		v := &versions[i]
		e, ok := known[v.Version]
		if !ok {
			first := s.now().Unix()
			if baseline {
				first = 0
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO seen_versions (eco, name, version, ref, first_seen) VALUES ('composer',?,?,?,?) ON CONFLICT DO NOTHING`, name, v.Version, v.Reference, first); err != nil {
				return err
			}
			e = seen{ref: v.Reference, first: first}
		}
		if t := time.Unix(e.first, 0); e.first > 0 && t.After(v.Published) {
			v.Published = t
		}
		if e.ref != "" && v.Reference != "" && e.ref != v.Reference {
			v.Facts.Refuse = "this release moved from commit " + e.ref + " to " + v.Reference + " after it was published"
			moved = append(moved, v)
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	// After the commit: opening an incident writes on another connection, and on SQLite it would
	// wait on this transaction's lock until it gave up, losing the incident.
	for _, v := range moved {
		s.openIncident(ctx, "hash-changed", "composer", name, v.Version, v.Facts.Refuse)
	}
	return nil
}

func composerDeclared(v composerVersion) string {
	switch {
	case v.Shasum != "":
		return "sha1-" + v.Shasum
	case v.Reference != "":
		// Packagist publishes no file hash for GitHub archives. The commit identifies the content,
		// and the first download's hash is pinned from then on.
		return "ref-" + v.Reference
	}
	return ""
}

// composerFetchURL goes straight to GitHub's archive host. The address Packagist lists is an API
// redirect, which anonymous callers can only use 60 times an hour.
func composerFetchURL(u string) string {
	if m := githubZipball.FindStringSubmatch(u); m != nil {
		return "https://codeload.github.com/" + m[1] + "/" + m[2] + "/legacy.zip/" + m[3]
	}
	return u
}

func (s *Server) handleComposer(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/composer/")
	switch {
	case r.Method == http.MethodPost && strings.TrimSuffix(rest, "/") == "api/security-advisories":
		s.composerAdvisories(w, r)
		return
	case r.Method == http.MethodPut && rest == "upload":
		s.composerUpload(w, r)
		return
	case r.Method != http.MethodGet && r.Method != http.MethodHead:
		http.Error(w, "pratique: this method is not supported here", http.StatusMethodNotAllowed)
		return
	case rest == "packages.json":
		serveBytes(w, r, map[string]any{
			"packages":     []string{},
			"metadata-url": s.cfg.PublicURL + "/composer/p2/%package%.json",
			"security-advisories": map[string]any{
				"metadata": false, "api-url": s.cfg.PublicURL + "/composer/api/security-advisories/",
			},
		}, "application/json")
		return
	}
	if sub, ok := strings.CutPrefix(rest, "p2/"); ok {
		name, ok := strings.CutSuffix(sub, ".json")
		if !ok {
			http.NotFound(w, r)
			return
		}
		// Development branches move constantly and can't be pinned to a release, so they're not offered.
		if strings.HasSuffix(name, "~dev") {
			http.Error(w, "pratique: development versions aren't offered", http.StatusNotFound)
			return
		}
		s.composerMetadata(w, r, name)
		return
	}
	if sub, ok := strings.CutPrefix(rest, "dists/"); ok {
		i := strings.LastIndex(sub, "/")
		if i > 0 {
			s.composerDist(w, r, sub[:i], sub[i+1:])
			return
		}
	}
	http.NotFound(w, r)
}

// composerName validates a name and reports whether it's served locally. When ok is false, the
// response has already been written.
func (s *Server) composerName(w http.ResponseWriter, r *http.Request, name string) (private, ok bool) {
	if !composerNameRe.MatchString(name) {
		http.Error(w, "pratique: invalid package name", http.StatusBadRequest)
		return false, false
	}
	private, err := s.isPrivate(r.Context(), "composer", name)
	if err != nil {
		s.unavailable(w, err)
		return false, false
	}
	return private, true
}

func (s *Server) composerMetadata(w http.ResponseWriter, r *http.Request, name string) {
	ctx := r.Context()
	private, ok := s.composerName(w, r, name)
	if !ok {
		return
	}
	if private {
		s.composerPrivateMetadata(w, r, name)
		return
	}
	versions, err := s.composerLoad(ctx, name)
	if err != nil {
		s.metaError(w, err)
		return
	}
	pol, err := s.policyFor(ctx, "composer", name)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	shas := map[string]string{}
	rows, err := s.db.QueryContext(ctx, `SELECT file, coalesce(sha1, '') FROM artifacts WHERE eco='composer' AND name=?`, name)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	defer rows.Close()
	for rows.Next() {
		var f, h string
		if err := rows.Scan(&f, &h); err != nil {
			s.unavailable(w, err)
			return
		}
		shas[f] = h
	}

	var newestOffered time.Time
	kept := []map[string]json.RawMessage{}
	withheld := 0
	var newest string
	var newestAt time.Time
	var newestVerdict verdict
	for _, v := range versions {
		vd := pol.check(v.Version, v.Published, v.Facts)
		if vd.OK && v.DistURL == "" {
			vd = verdict{Rule: "no-dist", Reason: "this release has no downloadable archive, and installing from Git isn't allowed"}
		}
		if !vd.OK {
			withheld++
			if newest == "" || v.Published.After(newestAt) {
				newest, newestAt, newestVerdict = v.Version, v.Published, vd
			}
			continue
		}
		file := v.Version + ".zip"
		sha := v.Shasum
		if sha == "" {
			sha = shas[file] // the first download's hash, so clients verify what was pinned
		}
		dist, err := json.Marshal(map[string]string{
			"type": "zip", "url": s.cfg.PublicURL + "/composer/dists/" + name + "/" + url.PathEscape(file),
			"reference": v.Reference, "shasum": sha,
		})
		if err != nil {
			s.unavailable(w, err)
			return
		}
		out := make(map[string]json.RawMessage, len(v.Raw))
		for k, b := range v.Raw {
			out[k] = b
		}
		out["dist"] = dist
		// Without a source, Composer can't fall back to cloning from Git and skipping this proxy.
		// The other keys are ways a package entry could send a download somewhere else.
		for _, k := range []string{"source", "source-mirrors", "dist-mirrors", "transport-options", "notification-url"} {
			delete(out, k)
		}
		kept = append(kept, out)
		if v.Published.After(newestOffered) {
			newestOffered = v.Published
		}
	}
	if withheld > 0 && worthLogging(newestVerdict, newestAt, newestOffered) {
		s.logEventOnce(ctx, event{
			Actor: actorOf(r), IP: s.clientIP(r), Eco: "composer", Name: name, Version: newest,
			Action: newestVerdict.Status(), Rule: newestVerdict.Rule,
			Detail: fmt.Sprintf("%d of %s withheld from metadata. Newest: %s", withheld, plural(len(versions), "version"), newestVerdict.Reason),
		})
	}
	if len(kept) == 0 && withheld > 0 {
		http.Error(w, fmt.Sprintf("pratique: no version of %s is cleared. %s. %s", name, newestVerdict.Reason, s.exceptionHint("composer", name)), http.StatusForbidden)
		return
	}
	serveBytes(w, r, map[string]any{"packages": map[string]any{name: kept}}, "application/json")
}

func (s *Server) composerDist(w http.ResponseWriter, r *http.Request, name, file string) {
	private, ok := s.composerName(w, r, name)
	if !ok {
		return
	}
	if private {
		s.privateFile(w, r, "composer", name, file)
		return
	}
	versions, err := s.composerLoad(r.Context(), name)
	if err != nil {
		s.metaError(w, err)
		return
	}
	for _, v := range versions {
		if v.Version+".zip" != file {
			continue
		}
		s.serveArtifact(w, r, artifactReq{
			Eco: "composer", Name: name, Version: v.Version, File: file,
			UpstreamURL: composerFetchURL(v.DistURL), Declared: composerDeclared(v),
			Published: v.Published, Facts: v.Facts,
		})
		return
	}
	http.Error(w, "pratique: "+name+" has no published file named "+file, http.StatusNotFound)
}

// composerAdvisories forwards `composer audit` upstream, without the names of private packages.
func (s *Server) composerAdvisories(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	r.Body = http.MaxBytesReader(w, r.Body, maxAuditBytes)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "pratique: invalid advisories request", http.StatusBadRequest)
		return
	}
	out := url.Values{}
	for _, name := range r.PostForm["packages[]"] {
		private, err := s.isPrivate(ctx, "composer", strings.ToLower(name))
		if err != nil {
			s.unavailable(w, err)
			return
		}
		if !private {
			out.Add("packages[]", name)
		}
	}
	if v := r.PostForm.Get("updatedSince"); v != "" {
		out.Set("updatedSince", v)
	}
	if len(out["packages[]"]) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"advisories": map[string]any{}})
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.PackagistAPI+"/api/security-advisories/", strings.NewReader(out.Encode()))
	if err != nil {
		s.unavailable(w, err)
		return
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "pratique/0.3")
	resp, err := s.http.Do(req)
	if err != nil {
		slog.Warn("Composer advisories upstream failed", "err", err)
		http.Error(w, "pratique: the upstream advisories service is unavailable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	if _, err := io.Copy(w, io.LimitReader(resp.Body, maxAuditBytes)); err != nil {
		slog.Warn("Composer advisories response interrupted", "err", err)
	}
}

// composerUpload stores a private package. Composer has no publish command, so this takes a zip:
//
//	curl -u token:TOKEN --upload-file pkg.zip 'https://host/composer/upload?version=1.0.0'
func (s *Server) composerUpload(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	version := r.URL.Query().Get("version")
	if !composerVersionRe.MatchString(version) {
		http.Error(w, "pratique: add ?version=, using a release version such as 1.2.0", http.StatusBadRequest)
		return
	}
	if !principalOf(r).Publish {
		http.Error(w, "pratique: publishing needs a token with publish access. An admin can create one at "+s.cfg.PublicURL+"/tokens", http.StatusForbidden)
		return
	}
	var manifest map[string]json.RawMessage
	h := sha1.New()
	// The manifest decides whether this upload is allowed, so it's read before anything is stored.
	sum, size, err := s.storeBlob(ctx, io.TeeReader(http.MaxBytesReader(w, r.Body, maxPublishBytes), h), func(path string) error {
		var err error
		manifest, err = readComposerManifest(path)
		if err != nil {
			return errUploadRejected{err.Error()}
		}
		name := rawString(manifest, "name")
		if !composerNameRe.MatchString(name) {
			return errUploadRejected{"composer.json needs a valid lowercase name, such as acme/core"}
		}
		if !s.reserved(name) {
			return errUploadRejected{name + " doesn't match PRATIQUE_RESERVED. Only reserved names can be published, so a private package can't shadow a public one"}
		}
		return nil
	})
	var rejected errUploadRejected
	if errors.As(err, &rejected) {
		code := http.StatusBadRequest
		if strings.Contains(rejected.msg, "PRATIQUE_RESERVED") {
			code = http.StatusForbidden
		}
		http.Error(w, "pratique: "+rejected.msg, code)
		return
	}
	if err != nil {
		http.Error(w, "pratique: could not read the upload", http.StatusBadRequest)
		return
	}
	shasum := hex.EncodeToString(h.Sum(nil))
	name := rawString(manifest, "name")
	manifest["version"], _ = json.Marshal(version)
	manifest["time"], _ = json.Marshal(s.now().UTC().Format(time.RFC3339))
	meta, err := json.Marshal(struct {
		Manifest map[string]json.RawMessage `json:"manifest"`
		Shasum   string                     `json:"shasum"`
	}{manifest, shasum})
	if err != nil {
		s.unavailable(w, err)
		return
	}
	file := version + ".zip"
	inserted, err := s.insertPrivate(ctx, s.db, "composer", name, version, file, sum, size, meta, actorOf(r))
	if err != nil {
		s.unavailable(w, err)
		return
	}
	if !inserted {
		http.Error(w, "pratique: "+name+" "+version+" is already published, and published versions can't change", http.StatusConflict)
		return
	}
	s.recordPublish(ctx, r, "composer", name, version, file, sum)
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "name": name, "version": version})
}

type errUploadRejected struct{ msg string }

func (e errUploadRejected) Error() string { return e.msg }

// readComposerManifest reads composer.json from a zip's root or its single top-level folder. It
// only ever reads that one small file, so an uploaded archive is never unpacked.
func readComposerManifest(path string) (map[string]json.RawMessage, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, errors.New("the upload isn't a valid zip file")
	}
	defer zr.Close()
	var found *zip.File
	for _, f := range zr.File {
		depth := strings.Count(f.Name, "/")
		if strings.HasSuffix(f.Name, "/composer.json") || f.Name == "composer.json" {
			if depth <= 1 && (found == nil || depth < strings.Count(found.Name, "/")) {
				found = f
			}
		}
	}
	if found == nil {
		return nil, errors.New("the zip has no composer.json at its root")
	}
	rc, err := found.Open()
	if err != nil {
		return nil, errors.New("could not read composer.json from the zip")
	}
	defer rc.Close()
	var manifest map[string]json.RawMessage
	if err := json.NewDecoder(io.LimitReader(rc, 4<<20)).Decode(&manifest); err != nil {
		return nil, errors.New("composer.json isn't valid JSON")
	}
	return manifest, nil
}

func (s *Server) composerPrivateMetadata(w http.ResponseWriter, r *http.Request, name string) {
	files, err := s.privateFiles(r.Context(), "composer", name)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	if len(files) == 0 {
		http.Error(w, "pratique: "+name+" is a reserved internal name with nothing published, and it's never fetched upstream", http.StatusNotFound)
		return
	}
	sort.Slice(files, func(i, j int) bool { return files[i].PublishedAt.After(files[j].PublishedAt) })
	out := make([]map[string]json.RawMessage, 0, len(files))
	for _, f := range files {
		var meta struct {
			Manifest map[string]json.RawMessage `json:"manifest"`
			Shasum   string                     `json:"shasum"`
		}
		if err := json.Unmarshal(f.Meta, &meta); err != nil {
			s.unavailable(w, err)
			return
		}
		dist, err := json.Marshal(map[string]string{
			"type": "zip", "url": s.cfg.PublicURL + "/composer/dists/" + name + "/" + url.PathEscape(f.File),
			"reference": f.SHA256, "shasum": meta.Shasum,
		})
		if err != nil {
			s.unavailable(w, err)
			return
		}
		meta.Manifest["dist"] = dist
		delete(meta.Manifest, "source")
		out = append(out, meta.Manifest)
	}
	serveBytes(w, r, map[string]any{"packages": map[string]any{name: out}}, "application/json")
}
