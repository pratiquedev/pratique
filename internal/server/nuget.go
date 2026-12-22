package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

// NuGet clients start from a V3 service index, which names the other resources. Pratique serves its
// own index with two of them: the flat container, which lists versions and holds the packages, and
// the registration, which is package metadata with publish dates. Both list only cleared versions.
// Search isn't offered: it lives on other hosts, lists every version, and would send internal names
// upstream. Clients restore without it.
//
// A version's date is the registration's published time. nuget.org sets that to 1900-01-01 for an
// unlisted version, so an unlisted version has no date and isn't served. The hash is the catalog's
// packageHash, a SHA-512 of the .nupkg.

const (
	nugetIndexTTL     = time.Hour
	maxNuGetSmallFile = 16 << 20 // a .nuspec, or a catalog leaf, which lists every file in the package
	maxNuGetID        = 100
)

var (
	nugetIDRe      = regexp.MustCompile(`^[a-z0-9_]+(?:[.-][a-z0-9_]+)*$`)
	nugetVersionRe = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+){1,3}(?:-[0-9a-z.-]+)?$`)
	// The registration types clients look for. All of them point at Pratique's one registration.
	nugetRegistrationTypes = []string{"RegistrationsBaseUrl/3.6.0", "RegistrationsBaseUrl/Versioned", "RegistrationsBaseUrl/3.4.0",
		"RegistrationsBaseUrl/3.0.0-rc", "RegistrationsBaseUrl/3.0.0-beta", "RegistrationsBaseUrl"}
)

// nugetService is where the upstream's flat container and registration are, read from its service index.
type nugetService struct {
	mu        sync.Mutex
	at        time.Time
	flat, reg string
}

func nugetVersion(v string) string {
	v, _, _ = strings.Cut(strings.ToLower(strings.TrimSpace(v)), "+") // build metadata isn't part of a version's identity
	return v
}

// nugetBases reads the upstream's service index, at most once an hour. The upstream registration is
// the SemVer 2.0.0 one where there is a choice, because the others leave those versions out.
func (s *Server) nugetBases(ctx context.Context) (string, string, error) {
	s.nuget.mu.Lock()
	defer s.nuget.mu.Unlock()
	if s.nuget.flat != "" && s.now().Sub(s.nuget.at) < nugetIndexTTL {
		return s.nuget.flat, s.nuget.reg, nil
	}
	flat, reg, err := s.readNuGetIndex(ctx)
	if err != nil {
		if s.nuget.flat != "" {
			slog.Warn("could not read the NuGet service index, using the last one", "err", err)
			return s.nuget.flat, s.nuget.reg, nil
		}
		return "", "", err
	}
	s.nuget.flat, s.nuget.reg, s.nuget.at = flat, reg, s.now()
	return flat, reg, nil
}

func (s *Server) readNuGetIndex(ctx context.Context) (string, string, error) {
	body, err := s.nugetSmallFile(ctx, s.conf().NuGetUpstream)
	if err != nil {
		return "", "", fmt.Errorf("reading the NuGet service index: %w", err)
	}
	var idx struct {
		Resources []struct {
			ID   string `json:"@id"`
			Type string `json:"@type"`
		} `json:"resources"`
	}
	if err := json.Unmarshal(body, &idx); err != nil {
		return "", "", fmt.Errorf("reading the NuGet service index: %w", err)
	}
	found := map[string]string{}
	for _, r := range idx.Resources {
		if _, ok := found[r.Type]; !ok {
			found[r.Type] = strings.TrimRight(r.ID, "/") + "/"
		}
	}
	flat := found["PackageBaseAddress/3.0.0"]
	var reg string
	for _, t := range nugetRegistrationTypes {
		if reg = found[t]; reg != "" {
			break
		}
	}
	// Metadata is untrusted, so the index can't send Pratique to another host.
	if flat == "" || reg == "" || !s.upstreamAllowed(flat) || !s.upstreamAllowed(reg) {
		return "", "", errors.New("the NuGet service index has no flat container and registration on its own host")
	}
	return flat, reg, nil
}

// nugetRegistration is for metaURL, which runs after nugetBases has found it.
func (s *Server) nugetRegistration() string {
	s.nuget.mu.Lock()
	defer s.nuget.mu.Unlock()
	return s.nuget.reg
}

// nugetSmallFile fetches a document from the NuGet upstream. A missing one is errNotFound.
func (s *Server) nugetSmallFile(ctx context.Context, u string) ([]byte, error) {
	if !s.upstreamAllowed(u) {
		return nil, fmt.Errorf("NuGet metadata points at an unexpected host: %s", u)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "pratique/0.1")
	resp, err := s.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
		return nil, errNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("upstream returned %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxNuGetSmallFile+1))
	if err == nil && len(b) > maxNuGetSmallFile {
		err = errors.New("the document is too large")
	}
	return b, err
}

// --- Registration

type nugetPage struct {
	ID    string            `json:"@id"`
	Lower string            `json:"lower,omitempty"`
	Upper string            `json:"upper,omitempty"`
	Items []json.RawMessage `json:"items"`
}

// nugetInline fetches the pages a registration index only links to, so the cached document holds
// every version. The pages are on the upstream's own host.
func (s *Server) nugetInline(ctx context.Context, body []byte) ([]byte, error) {
	var idx struct {
		Items []nugetPage `json:"items"`
	}
	if err := json.Unmarshal(body, &idx); err != nil {
		return nil, fmt.Errorf("reading a NuGet registration: %w", err)
	}
	for i, p := range idx.Items {
		if p.Items != nil {
			continue
		}
		b, err := s.nugetSmallFile(ctx, p.ID)
		if err != nil {
			return nil, fmt.Errorf("reading a NuGet registration page: %w", err)
		}
		var page nugetPage
		if err := json.Unmarshal(b, &page); err != nil {
			return nil, fmt.Errorf("reading a NuGet registration page: %w", err)
		}
		idx.Items[i].Items = page.Items
	}
	out, err := json.Marshal(idx)
	if err == nil && len(out) > maxMetaBytes {
		err = errors.New("the NuGet registration exceeds the size limit")
	}
	return out, err
}

// nugetEntry is one version in a registration.
type nugetEntry struct {
	Version     string    // canonical: lower case, without build metadata
	Display     string    // as the registration spells it
	Page        int       // which upstream page it was on
	Published   time.Time // zero for an unlisted version, or a date that can't be read
	Deprecated  string
	Catalog     string          // the catalog leaf, which has the package's hash
	CatalogJSON json.RawMessage // the registration's catalogEntry, passed on to clients
}

type nugetDoc struct {
	entries []nugetEntry
	byVer   map[string]int
	pages   []nugetPage // the upstream pages, for their bounds
}

func (s *Server) nugetListing(ctx context.Context, id string) (*nugetDoc, error) {
	if _, _, err := s.nugetBases(ctx); err != nil {
		return nil, err
	}
	release, err := s.metaGate(ctx, "nuget", id)
	if err != nil {
		return nil, err
	}
	defer release()
	body, err := s.fetchMeta(ctx, "nuget", id)
	if err != nil {
		return nil, err
	}
	return parseNuGetRegistration(body)
}

func parseNuGetRegistration(body []byte) (*nugetDoc, error) {
	var idx struct {
		Items []nugetPage `json:"items"`
	}
	if err := json.Unmarshal(body, &idx); err != nil {
		return nil, fmt.Errorf("reading a NuGet registration: %w", err)
	}
	doc := &nugetDoc{byVer: map[string]int{}, pages: idx.Items}
	for pi, p := range idx.Items {
		for _, raw := range p.Items {
			var leaf struct {
				Entry json.RawMessage `json:"catalogEntry"`
			}
			var e struct {
				ID          string `json:"@id"`
				Version     string `json:"version"`
				Published   string `json:"published"`
				Listed      *bool  `json:"listed"`
				Deprecation *struct {
					Reasons []string `json:"reasons"`
					Message string   `json:"message"`
				} `json:"deprecation"`
			}
			if json.Unmarshal(raw, &leaf) != nil || json.Unmarshal(leaf.Entry, &e) != nil {
				continue
			}
			v := nugetVersion(e.Version)
			if !nugetVersionRe.MatchString(v) {
				continue
			}
			if _, dup := doc.byVer[v]; dup {
				continue
			}
			ne := nugetEntry{Version: v, Display: e.Version, Page: pi, Catalog: e.ID, CatalogJSON: leaf.Entry}
			// nuget.org dates an unlisted version 1900-01-01, which isn't when it was published.
			if at, err := time.Parse(time.RFC3339Nano, e.Published); err == nil && at.Year() > 1900 && (e.Listed == nil || *e.Listed) {
				ne.Published = at
			}
			if d := e.Deprecation; d != nil {
				ne.Deprecated = strings.TrimSpace(d.Message)
				if ne.Deprecated == "" {
					ne.Deprecated = "deprecated: " + strings.Join(d.Reasons, ", ")
				}
			}
			doc.byVer[v] = len(doc.entries)
			doc.entries = append(doc.entries, ne)
		}
	}
	return doc, nil
}

// nugetLoad dates every version. A version with no date is listed with none, so policy refuses it.
func (s *Server) nugetLoad(ctx context.Context, id string, doc *nugetDoc) (map[string]versionInfo, error) {
	dates := map[string]time.Time{}
	for _, e := range doc.entries {
		if !e.Published.IsZero() {
			dates[e.Version] = e.Published
		}
	}
	moved, err := s.firstSeen(ctx, "nuget", id, dates)
	if err != nil {
		return nil, err
	}
	for v, at := range moved {
		dates[v] = at
	}
	versions := goFacts(dates, s.now())
	for _, e := range doc.entries {
		vi := versions[e.Version]
		vi.Facts.Deprecated = e.Deprecated
		versions[e.Version] = vi
	}
	return versions, nil
}

// nugetVersions gives the package pages and simulations the same view clients get.
func (s *Server) nugetVersions(ctx context.Context, id string) (map[string]versionInfo, error) {
	doc, err := s.nugetListing(ctx, id)
	if err != nil {
		return nil, err
	}
	return s.nugetLoad(ctx, id, doc)
}

// --- Serving

func (s *Server) handleNuGet(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "pratique: this registry is read-only", http.StatusMethodNotAllowed)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/nuget/")
	if rest == "v3/index.json" {
		s.nugetServiceIndex(w)
		return
	}
	var segs []string
	var registration bool
	if p, ok := strings.CutPrefix(rest, "v3-flatcontainer/"); ok {
		segs = strings.Split(p, "/")
	} else if p, ok := strings.CutPrefix(rest, "v3/registration/"); ok {
		segs, registration = strings.Split(p, "/"), true
	}
	// Clients send lower-case ids and versions; anything else is a different file on nuget.org too.
	if len(segs) < 2 || segs[0] != strings.ToLower(segs[0]) || len(segs[0]) > maxNuGetID || !nugetIDRe.MatchString(segs[0]) {
		http.NotFound(w, r)
		return
	}
	id := segs[0]
	private, err := s.isPrivate(r.Context(), "nuget", id)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	if private {
		http.Error(w, "pratique: "+id+" is a reserved internal name, and it's never fetched upstream", http.StatusNotFound)
		return
	}
	switch {
	case len(segs) == 2 && segs[1] == "index.json":
		s.nugetListingResponse(w, r, id, registration)
	case len(segs) == 3 && !registration && nugetVersionRe.MatchString(segs[1]) && segs[2] == id+"."+segs[1]+".nupkg":
		s.nugetPackage(w, r, id, segs[1])
	case len(segs) == 3 && !registration && nugetVersionRe.MatchString(segs[1]) && segs[2] == id+".nuspec":
		s.nugetNuspec(w, r, id, segs[1])
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) nugetServiceIndex(w http.ResponseWriter) {
	type resource struct {
		ID   string `json:"@id"`
		Type string `json:"@type"`
	}
	res := []resource{{s.cfg.PublicURL + "/nuget/v3-flatcontainer/", "PackageBaseAddress/3.0.0"}}
	for _, t := range nugetRegistrationTypes {
		res = append(res, resource{s.cfg.PublicURL + "/nuget/v3/registration/", t})
	}
	nugetJSON(w, map[string]any{"version": "3.0.0", "resources": res})
}

func nugetJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, v)
}

// nugetListingResponse serves a flat container version list or a registration index, each with only
// the cleared versions, so floating versions resolve to one a client can download.
func (s *Server) nugetListingResponse(w http.ResponseWriter, r *http.Request, id string, registration bool) {
	ctx := r.Context()
	doc, err := s.nugetListing(ctx, id)
	if err != nil {
		s.metaError(w, err)
		return
	}
	versions, err := s.nugetLoad(ctx, id, doc)
	if err != nil {
		s.metaError(w, err)
		return
	}
	pol, err := s.policyFor(ctx, "nuget", id)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	cleared := map[string]bool{}
	for _, v := range s.listingFilter(r, "nuget", id, versions, pol) {
		cleared[v] = true
	}
	if len(cleared) == 0 {
		http.Error(w, "pratique: no version of "+id+" is cleared. "+s.exceptionHint("nuget", id, ""), http.StatusForbidden)
		return
	}
	if !registration {
		list := []string{}
		for _, e := range doc.entries {
			if cleared[e.Version] {
				list = append(list, e.Version)
			}
		}
		nugetJSON(w, map[string]any{"versions": list})
		return
	}
	// The registration keeps upstream's pages, all inline, without held versions.
	index := s.cfg.PublicURL + "/nuget/v3/registration/" + id + "/index.json"
	type page struct {
		ID    string           `json:"@id"`
		Count int              `json:"count"`
		Lower string           `json:"lower"`
		Upper string           `json:"upper"`
		Items []map[string]any `json:"items"`
	}
	pages := make([]page, len(doc.pages))
	for _, e := range doc.entries {
		if !cleared[e.Version] {
			continue
		}
		var entry map[string]any
		if json.Unmarshal(e.CatalogJSON, &entry) != nil {
			continue
		}
		content := s.cfg.PublicURL + "/nuget/v3-flatcontainer/" + id + "/" + e.Version + "/" + id + "." + e.Version + ".nupkg"
		entry["packageContent"] = content
		p := &pages[e.Page]
		if p.Count == 0 {
			p.Lower = e.Display
		}
		p.Upper = e.Display
		p.Count++
		p.Items = append(p.Items, map[string]any{
			"@id": s.cfg.PublicURL + "/nuget/v3/registration/" + id + "/" + e.Version + ".json", "@type": "Package",
			"catalogEntry": entry, "packageContent": content, "registration": index,
		})
	}
	var out []page
	for _, p := range pages {
		if p.Count > 0 {
			p.ID = index + "#page/" + p.Lower + "/" + p.Upper
			out = append(out, p)
		}
	}
	nugetJSON(w, map[string]any{"@id": index, "count": len(out), "items": out})
}

// nugetArtifact resolves one version's .nupkg. The hash comes from the catalog, and only for a
// version that policy clears; once pinned, the pin is what the file must match.
func (s *Server) nugetArtifact(ctx context.Context, id, version string) (artifactReq, error) {
	flat, _, err := s.nugetBases(ctx)
	if err != nil {
		return artifactReq{}, err
	}
	doc, err := s.nugetListing(ctx, id)
	if err != nil {
		return artifactReq{}, err
	}
	i, ok := doc.byVer[version]
	if !ok {
		return artifactReq{}, errNotFound
	}
	versions, err := s.nugetLoad(ctx, id, doc)
	if err != nil {
		return artifactReq{}, err
	}
	file := id + "." + version + ".nupkg"
	a := artifactReq{Eco: "nuget", Name: id, Version: version, File: file, UpstreamURL: flat + id + "/" + version + "/" + file,
		Published: versions[version].Published, Facts: versions[version].Facts}
	pol, err := s.policyFor(ctx, "nuget", id)
	if err != nil {
		return artifactReq{}, err
	}
	if !pol.Check(a.Version, a.Published, a.Facts).OK {
		a.Declared = "nuget-unverified" // refused before it's used, so the catalog isn't asked
		return a, nil
	}
	var pinned string
	if s.db.QueryRowContext(ctx, `SELECT declared FROM artifacts WHERE eco='nuget' AND name=? AND file=?`, id, file).Scan(&pinned) == nil {
		a.Declared = pinned
		return a, nil
	}
	body, err := s.nugetSmallFile(ctx, doc.entries[i].Catalog)
	if errors.Is(err, errNotFound) {
		return a, nil // no hash, so it's refused
	}
	if err != nil {
		return artifactReq{}, err
	}
	var leaf struct {
		Hash      string `json:"packageHash"`
		Algorithm string `json:"packageHashAlgorithm"`
	}
	if json.Unmarshal(body, &leaf) == nil && strings.EqualFold(leaf.Algorithm, "SHA512") {
		if sum, err := base64.StdEncoding.DecodeString(leaf.Hash); err == nil && len(sum) == 64 {
			a.Declared = "sha512-" + base64.StdEncoding.EncodeToString(sum)
		}
	}
	return a, nil
}

func (s *Server) nugetPackage(w http.ResponseWriter, r *http.Request, id, version string) {
	a, err := s.nugetArtifact(r.Context(), id, version)
	if errors.Is(err, errNotFound) {
		http.Error(w, "pratique: "+id+" has no version "+version, http.StatusNotFound)
		return
	}
	if err != nil {
		slog.Warn("could not prepare a NuGet package", "name", id, "version", version, "err", err)
		http.Error(w, "pratique: could not reach the upstream registry", http.StatusBadGateway)
		return
	}
	s.serveArtifact(w, r, a)
}

// nugetNuspec passes a cleared version's .nuspec through. Upstream publishes no hash for it, and
// restore reads the one inside the verified .nupkg instead.
// ponytail: not checked against the .nupkg; extract it from the stored package if that matters.
func (s *Server) nugetNuspec(w http.ResponseWriter, r *http.Request, id, version string) {
	ctx := r.Context()
	a, err := s.nugetArtifact(ctx, id, version)
	if err != nil {
		s.metaError(w, err)
		return
	}
	pol, err := s.policyFor(ctx, "nuget", id)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	if v := pol.Check(a.Version, a.Published, a.Facts); !v.OK {
		http.Error(w, fmt.Sprintf("pratique: %s %s@%s: %s.%s %s", v.Status(), id, version, v.Reason, refusalAdvice(v.Rule), s.exceptionHint("nuget", id, version)), http.StatusForbidden)
		return
	}
	flat, _, err := s.nugetBases(ctx)
	if err != nil {
		s.metaError(w, err)
		return
	}
	body, err := s.nugetSmallFile(ctx, flat+id+"/"+version+"/"+id+".nuspec")
	if err != nil {
		s.metaError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/xml")
	w.Write(body)
}
