package server

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Helm has no central registry. A chart comes from a repository somebody runs, which is either an
// index.yaml next to .tgz files (a classic repository) or an OCI registry (helm_oci.go). So an admin
// names the sources Pratique may fetch from, and nothing else is ever contacted.
//
// A chart from a classic repository is named repo/chart, with the admin's short name for the
// repository. One from a registry is named with the registry's host: ghcr.io/org/chart. A private
// chart is namespace/chart, where the name matches PRATIQUE_RESERVED, and both protocols serve it.
//
// The index states each version's sha256 and when it was created. The repository's owner writes
// both, so the date is only as good as they are: firstSeen stops a new version from claiming to be
// old once Pratique has read an index that didn't have it.

const (
	maxChartYAML    = 1 << 20
	helmConfigType  = "application/vnd.cncf.helm.config.v1+json"
	helmLayerType   = "application/vnd.cncf.helm.chart.content.v1.tar+gzip"
	ociManifestType = "application/vnd.oci.image.manifest.v1+json"
)

var (
	helmRepoRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	helmChartRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
	// Helm only takes semantic versions, with an optional v.
	helmVersionRe = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]{1,64})?(?:\+[0-9A-Za-z.-]{1,64})?$`)
	helmDigestRe  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// helmRepos reads the admin's list: one name=https://address a line.
func helmRepos(lines []string) map[string]string {
	out := map[string]string{}
	for _, l := range lines {
		name, u, ok := strings.Cut(strings.TrimSpace(l), "=")
		if ok && helmRepoRe.MatchString(name) {
			out[name] = strings.TrimRight(strings.TrimSpace(u), "/")
		}
	}
	return out
}

// helmName reports whether a name is a chart's: repo/chart, namespace/chart or registry/path/chart.
func helmName(name string) bool {
	if ociRegistryName(name) {
		return ociNameRe.MatchString(name)
	}
	repo, chart, ok := strings.Cut(name, "/")
	return ok && helmRepoRe.MatchString(repo) && helmChartRe.MatchString(chart)
}

type helmEntry struct {
	Version string
	Created time.Time
	Digest  string
	URL     string
	Raw     map[string]any // as the repository wrote it, for the index Pratique serves
}

type helmIndex struct {
	sum    [32]byte
	charts map[string][]helmEntry
	files  map[string][2]string // file name -> chart, version
}

func helmTime(v any) time.Time {
	switch t := v.(type) {
	case time.Time:
		return t
	case string:
		at, _ := time.Parse(time.RFC3339Nano, t)
		return at
	}
	return time.Time{}
}

func parseHelmIndex(body []byte) (*helmIndex, error) {
	var doc struct {
		Entries map[string][]map[string]any `yaml:"entries"`
	}
	if err := yaml.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	idx := &helmIndex{sum: sha256.Sum256(body), charts: map[string][]helmEntry{}, files: map[string][2]string{}}
	for chart, versions := range doc.Entries {
		if !helmChartRe.MatchString(chart) {
			continue
		}
		for _, raw := range versions {
			e := helmEntry{Created: helmTime(raw["created"]), Raw: raw}
			e.Version, _ = raw["version"].(string)
			e.Digest, _ = raw["digest"].(string)
			if urls, _ := raw["urls"].([]any); len(urls) > 0 {
				e.URL, _ = urls[0].(string)
			}
			file := chart + "-" + e.Version + ".tgz"
			if _, dup := idx.files[file]; dup || !helmVersionRe.MatchString(e.Version) || e.URL == "" {
				continue
			}
			idx.files[file] = [2]string{chart, e.Version}
			idx.charts[chart] = append(idx.charts[chart], e)
		}
	}
	return idx, nil
}

// helmLoad reads a repository's index. Parsing a large one takes seconds, so the parsed form is kept
// until the index changes.
func (s *Server) helmLoad(ctx context.Context, repo string) (*helmIndex, error) {
	release, err := s.metaGate(ctx, "helm-index", repo)
	if err != nil {
		return nil, err
	}
	defer release()
	body, err := s.fetchMeta(ctx, "helm-index", repo)
	if err != nil {
		return nil, err
	}
	if v, ok := s.helmIndexes.Load(repo); ok && v.(*helmIndex).sum == sha256.Sum256(body) {
		return v.(*helmIndex), nil
	}
	idx, err := parseHelmIndex(body)
	if err != nil {
		return nil, fmt.Errorf("reading the index of %s: %w", repo, err)
	}
	s.helmIndexes.Store(repo, idx)
	return idx, nil
}

// helmChartVersions dates every version of one chart. A version with no date is left out, because
// its age can't be verified.
func (s *Server) helmChartVersions(ctx context.Context, repo, chart string, idx *helmIndex) (map[string]versionInfo, error) {
	dates := map[string]time.Time{}
	for _, e := range idx.charts[chart] {
		if !e.Created.IsZero() {
			dates[e.Version] = e.Created
		}
	}
	moved, err := s.firstSeenOf(ctx, "helm", repo+"/"+chart, dates, "helm-index", repo)
	if err != nil {
		return nil, err
	}
	for v, at := range moved {
		dates[v] = at
	}
	return goFacts(dates, s.now()), nil
}

// helmVersions is one chart's versions for the pages and reports, whichever kind of source it has.
func (s *Server) helmVersions(ctx context.Context, name string) (map[string]versionInfo, error) {
	if ociRegistryName(name) {
		return s.ociVersions(ctx, name)
	}
	repo, chart, _ := strings.Cut(name, "/")
	if _, ok := helmRepos(s.conf().HelmRepos)[repo]; !ok {
		return nil, errNotFound
	}
	idx, err := s.helmLoad(ctx, repo)
	if err != nil {
		return nil, err
	}
	if len(idx.charts[chart]) == 0 {
		return nil, errNotFound
	}
	return s.helmChartVersions(ctx, repo, chart, idx)
}

func (s *Server) handleHelm(w http.ResponseWriter, r *http.Request) {
	repo, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/helm/"), "/")
	if !helmRepoRe.MatchString(repo) {
		http.NotFound(w, r)
		return
	}
	if rest == "api/charts" && r.Method == http.MethodPost {
		s.helmUpload(w, r, repo)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "pratique: method not allowed", http.StatusMethodNotAllowed)
		return
	}
	file, isFile := strings.CutPrefix(rest, "charts/")
	if rest != "index.yaml" && (!isFile || strings.Contains(file, "/")) {
		http.NotFound(w, r)
		return
	}
	base, public := helmRepos(s.conf().HelmRepos)[repo]
	switch {
	case !public && isFile:
		s.helmPrivateFile(w, r, repo, file)
	case !public:
		s.helmPrivateIndex(w, r, repo)
	case isFile:
		s.helmFile(w, r, repo, base, file)
	default:
		s.helmIndex(w, r, repo)
	}
}

// helmIndex serves a repository's index with only the versions that are cleared. Every file address
// points back here.
// ponytail: each chart costs a policy lookup, so the index of a repository with hundreds of charts
// takes about a second on Postgres. Cache the answer for each team if that matters.
func (s *Server) helmIndex(w http.ResponseWriter, r *http.Request, repo string) {
	ctx := r.Context()
	idx, err := s.helmLoad(ctx, repo)
	if err != nil {
		s.metaError(w, err)
		return
	}
	entries := map[string][]map[string]any{}
	for chart, list := range idx.charts {
		name := repo + "/" + chart
		versions, err := s.helmChartVersions(ctx, repo, chart, idx)
		if err != nil {
			s.unavailable(w, err)
			return
		}
		pol, err := s.policyFor(ctx, "helm", name)
		if err != nil {
			s.unavailable(w, err)
			return
		}
		kept := s.listingFilter(r, "helm", name, versions, pol)
		for _, e := range list {
			if !slices.Contains(kept, e.Version) {
				continue
			}
			out := make(map[string]any, len(e.Raw))
			for k, v := range e.Raw {
				out[k] = v
			}
			out["urls"] = []string{"charts/" + chart + "-" + e.Version + ".tgz"}
			entries[chart] = append(entries[chart], out)
		}
	}
	writeHelmIndex(w, r, entries, s.now())
}

func writeHelmIndex(w http.ResponseWriter, r *http.Request, entries map[string][]map[string]any, now time.Time) {
	body, err := yaml.Marshal(map[string]any{"apiVersion": "v1", "entries": entries, "generated": now.UTC().Format(time.RFC3339)})
	if err != nil {
		http.Error(w, "pratique: could not write the index", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/x-yaml")
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodHead {
		w.Write(body)
	}
}

func (s *Server) helmFile(w http.ResponseWriter, r *http.Request, repo, base, file string) {
	ctx := r.Context()
	idx, err := s.helmLoad(ctx, repo)
	if err != nil {
		s.metaError(w, err)
		return
	}
	found, ok := idx.files[file]
	if !ok {
		http.Error(w, "pratique: "+repo+" has no file named "+file, http.StatusNotFound)
		return
	}
	a, err := s.helmArtifact(ctx, repo, base, found[0], found[1], idx)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	s.serveArtifact(w, r, a)
}

// helmArtifact is one version's file. A version with no date gets none here, and the policy refuses it.
func (s *Server) helmArtifact(ctx context.Context, repo, base, chart, version string, idx *helmIndex) (artifactReq, error) {
	versions, err := s.helmChartVersions(ctx, repo, chart, idx)
	if err != nil {
		return artifactReq{}, err
	}
	a := artifactReq{Eco: "helm", Name: repo + "/" + chart, Version: version, File: chart + "-" + version + ".tgz",
		Published: versions[version].Published, Facts: versions[version].Facts}
	for _, e := range idx.charts[chart] {
		if e.Version != version {
			continue
		}
		// An address in the index is often relative to the repository's own.
		at, err := url.Parse(base + "/")
		if err != nil {
			return a, err
		}
		ref, err := url.Parse(e.URL)
		if err != nil {
			return a, fmt.Errorf("the index of %s has an address that can't be read: %s", repo, e.URL)
		}
		a.UpstreamURL = at.ResolveReference(ref).String()
		d := strings.TrimPrefix(e.Digest, "sha256:")
		if helmDigestRe.MatchString(d) {
			a.Declared = "sha256-" + d
		}
		// Some repositories keep the index and put the files in a registry: oci://host/path:version.
		// The index's sha256 is that file's digest there, so the registry is asked for it by digest.
		if ref.Scheme == "oci" {
			path, _, _ := strings.Cut(ref.Path, ":")
			a.UpstreamURL = s.ociURL(ref.Host+path, "blobs/sha256:"+d)
		}
		return a, nil
	}
	return a, errNotFound
}

// --- Private charts

// helmMeta is what Pratique keeps with a private chart: its Chart.yaml for the index, and the OCI
// documents, so a chart pushed one way can be pulled the other with the same digests.
type helmMeta struct {
	Chart    map[string]any `json:"chart"`
	Config   []byte         `json:"config"`
	Manifest []byte         `json:"manifest"`
}

type helmPrivate struct {
	Name string
	privateFile
	helmMeta
}

// helmPrivateCharts lists the private charts of a namespace, or with a chart, that one's versions.
func (s *Server) helmPrivateCharts(ctx context.Context, ns, chart string) ([]helmPrivate, error) {
	// A namespace has no character that means something to LIKE.
	q, arg := `name LIKE ?`, ns+"/%"
	if chart != "" {
		q, arg = `name=?`, ns+"/"+chart
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT name, version, file, sha256, size, meta, published_at FROM private_files WHERE eco='helm' AND `+q+` ORDER BY published_at DESC`, arg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []helmPrivate
	for rows.Next() {
		var p helmPrivate
		var ts int64
		if err := rows.Scan(&p.Name, &p.Version, &p.File, &p.SHA256, &p.Size, &p.Meta, &ts); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(p.Meta, &p.helmMeta); err != nil {
			return nil, err
		}
		p.PublishedAt = time.Unix(ts, 0)
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Server) helmPrivateIndex(w http.ResponseWriter, r *http.Request, ns string) {
	charts, err := s.helmPrivateCharts(r.Context(), ns, "")
	if err != nil {
		s.unavailable(w, err)
		return
	}
	if len(charts) == 0 {
		http.Error(w, "pratique: no chart repository is named "+ns+". An admin adds one at "+s.cfg.PublicURL+"/settings", http.StatusNotFound)
		return
	}
	entries := map[string][]map[string]any{}
	for _, c := range charts {
		chart := strings.TrimPrefix(c.Name, ns+"/")
		out := make(map[string]any, len(c.Chart)+3)
		for k, v := range c.Chart {
			out[k] = v
		}
		out["urls"] = []string{"charts/" + c.File}
		out["digest"] = c.SHA256
		out["created"] = c.PublishedAt.UTC().Format(time.RFC3339)
		entries[chart] = append(entries[chart], out)
	}
	writeHelmIndex(w, r, entries, s.now())
}

func (s *Server) helmPrivateFile(w http.ResponseWriter, r *http.Request, ns, file string) {
	charts, err := s.helmPrivateCharts(r.Context(), ns, "")
	if err != nil {
		s.unavailable(w, err)
		return
	}
	for _, c := range charts {
		if c.File == file {
			s.privateFile(w, r, "helm", c.Name, file)
			return
		}
	}
	http.Error(w, "pratique: "+ns+" has no file named "+file, http.StatusNotFound)
}

// helmChartYAML reads Chart.yaml from a chart archive.
func helmChartYAML(src io.Reader) (map[string]any, error) {
	gz, err := gzip.NewReader(src)
	if err != nil {
		return nil, errors.New("the file isn't a gzipped chart archive")
	}
	tr := tar.NewReader(gz)
	for range 10000 {
		h, err := tr.Next()
		if err != nil {
			break
		}
		if dir, name, ok := strings.Cut(h.Name, "/"); !ok || dir == "" || name != "Chart.yaml" {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxChartYAML+1))
		if err != nil || len(b) > maxChartYAML {
			return nil, errors.New("the chart's Chart.yaml can't be read")
		}
		var chart map[string]any
		if err := yaml.Unmarshal(b, &chart); err != nil {
			return nil, errors.New("the chart's Chart.yaml isn't valid YAML")
		}
		return chart, nil
	}
	return nil, errors.New("the archive has no Chart.yaml")
}

// helmIdentity reads the name and version a chart states, and refuses what Helm itself would.
func helmIdentity(chart map[string]any) (name, version string, err error) {
	name, _ = chart["name"].(string)
	version, _ = chart["version"].(string)
	if !helmChartRe.MatchString(name) || !helmVersionRe.MatchString(version) {
		return "", "", fmt.Errorf("Chart.yaml needs a lowercase name and a semantic version, and has %q and %q", name, version)
	}
	return name, version, nil
}

// helmOCIDocs writes the OCI config and manifest of a chart that was uploaded as a plain archive, as
// helm push would have.
func helmOCIDocs(chart map[string]any, name, version, layer string, size int64, at time.Time) (config, manifest []byte, err error) {
	if config, err = json.Marshal(chart); err != nil {
		return nil, nil, err
	}
	sum := sha256.Sum256(config)
	manifest, err = json.Marshal(map[string]any{
		"schemaVersion": 2, "mediaType": ociManifestType,
		"config": map[string]any{"mediaType": helmConfigType, "digest": "sha256:" + hex.EncodeToString(sum[:]), "size": len(config)},
		"layers": []map[string]any{{"mediaType": helmLayerType, "digest": "sha256:" + layer, "size": size}},
		"annotations": map[string]string{"org.opencontainers.image.title": name, "org.opencontainers.image.version": version,
			"org.opencontainers.image.created": at.UTC().Format(time.RFC3339)},
	})
	return config, manifest, err
}

// helmPublishable checks a private chart's name before anything is read or kept.
func (s *Server) helmPublishable(w http.ResponseWriter, r *http.Request, ns, chart string) bool {
	if _, public := helmRepos(s.conf().HelmRepos)[ns]; public {
		http.Error(w, "pratique: "+ns+" is a public chart repository here, so nothing can be published under it", http.StatusForbidden)
		return false
	}
	return s.publishAllowed(w, r, ns+"/"+chart)
}

type helmRefusal struct {
	code int
	msg  string
}

func (e helmRefusal) Error() string { return e.msg }

// helmUpload takes a chart archive the way ChartMuseum does, which is what helm cm-push sends: the
// file as the body, or in a form field named chart.
func (s *Server) helmUpload(w http.ResponseWriter, r *http.Request, ns string) {
	// Before reading anything, or a read token could make the server spool a gigabyte per request.
	if !s.mayPublish(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxPublishBytes)
	var src io.Reader = r.Body
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		f, _, err := r.FormFile("chart")
		if err != nil {
			http.Error(w, "pratique: the upload has no file in a field named chart", http.StatusBadRequest)
			return
		}
		defer r.MultipartForm.RemoveAll()
		defer f.Close()
		src = f
	}
	ctx := r.Context()
	var chart map[string]any
	var name, version string
	allowed := true
	sum, size, err := s.storeBlob(ctx, src, func(path string) error {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		if chart, err = helmChartYAML(f); err != nil {
			return helmRefusal{http.StatusBadRequest, err.Error()}
		}
		if name, version, err = helmIdentity(chart); err != nil {
			return helmRefusal{http.StatusBadRequest, err.Error()}
		}
		if allowed = s.helmPublishable(w, r, ns, name); !allowed {
			return helmRefusal{}
		}
		return nil
	})
	var refused helmRefusal
	switch {
	case !allowed: // already answered
		return
	case errors.As(err, &refused):
		http.Error(w, "pratique: "+refused.msg, refused.code)
		return
	case err != nil:
		s.unavailable(w, err)
		return
	}
	config, manifest, err := helmOCIDocs(chart, name, version, sum, size, s.now())
	if err != nil {
		s.unavailable(w, err)
		return
	}
	if !s.helmPublish(w, r, ns+"/"+name, version, sum, size, helmMeta{chart, config, manifest}) {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	fmt.Fprintln(w, `{"saved":true}`)
}

// helmPublish records a private chart whose archive is already stored. It answers a refusal itself.
func (s *Server) helmPublish(w http.ResponseWriter, r *http.Request, name, version, sum string, size int64, m helmMeta) bool {
	ctx := r.Context()
	meta, err := json.Marshal(m)
	if err != nil {
		s.unavailable(w, err)
		return false
	}
	file := name[strings.LastIndex(name, "/")+1:] + "-" + version + ".tgz"
	inserted, err := s.insertPrivate(ctx, s.db, principalOf(r), "helm", name, version, file, sum, size, meta)
	if err != nil {
		s.publishFailed(w, r, err)
		return false
	}
	if !inserted {
		http.Error(w, fmt.Sprintf("pratique: %s %s is already published, and published charts can't change", name, version), http.StatusConflict)
		return false
	}
	s.recordPublish(ctx, r, "helm", name, version, file, sum)
	return true
}
