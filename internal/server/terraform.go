package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Terraform clients speak the registry protocol: a version list, then a small document that says
// where one version's file is. Pratique serves both with only the cleared versions, and the file
// links point back here, so the provider archive and the module archive pass the same hard stop as
// every other file. A provider is named namespace/type and a module namespace/name/provider, as
// Terraform writes them.
//
// The version list has no dates, so those come from the registry's v2 API, one document a package.
// A provider archive must match the sha256 the registry states. A module has no hash anywhere: the
// registry names a commit on GitHub, so its archive is pinned at first sight, like a Composer one.
// ponytail: one upstream registry, and its v2 API for dates. OpenTofu's registry has no such API (its
// dates are at api.opentofu.org), so a second date source is what OpenTofu's own registry needs.

const (
	maxTerraformSmall = 8 << 20
	// A client follows a download link straight after it gets one. The largest providers take minutes
	// to download, but the link is only checked when the download starts.
	terraformLinkTTL = 15 * time.Minute
)

var (
	terraformPartRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	terraformVersionRe = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]{1,64})?$`)
	terraformFileRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,200}\.zip$`)
	terraformSumRe     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// The public registry only lists modules from GitHub, each version at one commit.
	terraformGitRe = regexp.MustCompile(`^git::https://github\.com/([A-Za-z0-9][A-Za-z0-9-]{0,38})/([A-Za-z0-9._-]{1,100})\?ref=([0-9a-f]{40})$`)
)

// terraformName reports whether a name is a provider (two parts) or a module (three).
func terraformName(name string) bool {
	parts := strings.Split(name, "/")
	if len(parts) != 2 && len(parts) != 3 {
		return false
	}
	for _, p := range parts {
		if !terraformPartRe.MatchString(p) {
			return false
		}
	}
	return true
}

func terraformIsModule(name string) bool { return strings.Count(name, "/") == 2 }

// terraformSmall fetches a small document from the registry, or from a host a provider's files may
// come from. A missing one is errNotFound.
func (s *Server) terraformSmall(ctx context.Context, u string) ([]byte, http.Header, error) {
	if !s.upstreamAllowed(u) {
		return nil, nil, fmt.Errorf("Terraform metadata points at an unexpected host: %s", u)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("User-Agent", "pratique/0.1")
	resp, err := s.http.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
		return nil, nil, errNotFound
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNoContent {
		return nil, nil, fmt.Errorf("upstream returned %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxTerraformSmall+1))
	if err == nil && len(b) > maxTerraformSmall {
		err = errors.New("the file exceeds the size limit")
	}
	return b, resp.Header, err
}

// terraformVersions dates every version of a provider or a module. A version with no date is left
// out, because its age can't be verified.
func (s *Server) terraformVersions(ctx context.Context, name string) (map[string]versionInfo, error) {
	release, err := s.metaGate(ctx, "terraform", name)
	if err != nil {
		return nil, err
	}
	defer release()
	body, err := s.fetchMeta(ctx, "terraform", name)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Included []struct {
			Attributes struct {
				Version   string `json:"version"`
				Published string `json:"published-at"`
			} `json:"attributes"`
		} `json:"included"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("reading the Terraform registry's versions of %s: %w", name, err)
	}
	dates := map[string]time.Time{}
	for _, in := range doc.Included {
		at, err := time.Parse(time.RFC3339, in.Attributes.Published)
		if err == nil && terraformVersionRe.MatchString(in.Attributes.Version) {
			dates[in.Attributes.Version] = at
		}
	}
	if terraformIsModule(name) {
		// The registry dates every version of a module again when it reads the repository again, and a
		// tag can have moved by then. So a new date starts the wait again, except for an archive that
		// was already served: its pin proves it's still the commit it was.
		rows, err := s.db.QueryContext(ctx, `SELECT version, first_seen FROM artifacts WHERE eco='terraform' AND name=?`, name)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var v string
			var first int64
			if err := rows.Scan(&v, &first); err != nil {
				rows.Close()
				return nil, err
			}
			if at, ok := dates[v]; ok && time.Unix(first, 0).Before(at) {
				dates[v] = time.Unix(first, 0)
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	moved, err := s.firstSeen(ctx, "terraform", name, dates)
	if err != nil {
		return nil, err
	}
	for v, at := range moved {
		dates[v] = at
	}
	return goFacts(dates, s.now()), nil
}

// --- Download links

// terraformGrant is who a download link was made for, and until when it's good.
type terraformGrant struct {
	Actor, Team string
	Until       int64
}

// terraformLink is the address of one file, signed for the client that asked. Terraform and OpenTofu
// send no credentials when they follow a download link, so the link says who asked and until when.
func (s *Server) terraformLink(r *http.Request, path, query string) string {
	if s.secretsKey == nil {
		// Only Postgres without PRATIQUE_SECRETS_KEY. The file then needs a token of its own, which
		// Terraform takes from .netrc and OpenTofu doesn't send for a provider.
		if !s.cfg.AllowAnonymous {
			slog.Warn("Terraform download links aren't signed, so clients may be refused: set PRATIQUE_SECRETS_KEY")
		}
		return s.cfg.PublicURL + path + query
	}
	p := principalOf(r)
	who, _ := json.Marshal(terraformGrant{p.Actor, p.Team, s.now().Add(terraformLinkTTL).Unix()})
	grant := base64.RawURLEncoding.EncodeToString(who)
	sep := "?"
	if query != "" {
		sep = "&"
	}
	return s.cfg.PublicURL + path + query + sep + "grant=" + grant + "." + s.terraformMAC(path, grant)
}

func (s *Server) terraformMAC(path, grant string) string {
	m := hmac.New(sha256.New, s.secretsKey)
	m.Write([]byte("terraform download link\n" + path + "\n" + grant))
	return hex.EncodeToString(m.Sum(nil))
}

// terraformGranted reads a link's signature. It's good for the one path it was made for.
func (s *Server) terraformGranted(r *http.Request) (principal, bool) {
	grant, mac, ok := strings.Cut(r.URL.Query().Get("grant"), ".")
	if !ok || s.secretsKey == nil || !hmac.Equal([]byte(mac), []byte(s.terraformMAC(r.URL.Path, grant))) {
		return principal{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(grant)
	if err != nil {
		return principal{}, false
	}
	var g terraformGrant
	if err := json.Unmarshal(raw, &g); err != nil || s.now().Unix() > g.Until {
		return principal{}, false
	}
	return principal{Actor: g.Actor, Team: g.Team}, true
}

// --- Serving

func (s *Server) terraformDiscovery(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"providers.v1": s.cfg.PublicURL + "/terraform/v1/providers/",
		"modules.v1":   s.cfg.PublicURL + "/terraform/v1/modules/",
	})
}

// terraformRequest reads a name and what follows it from a path under a providers/ or modules/ prefix.
func terraformRequest(rest string) (name string, tail []string, ok bool) {
	segs := strings.Split(rest, "/")
	n := 2
	if segs[0] == "modules" {
		n = 3
	} else if segs[0] != "providers" {
		return "", nil, false
	}
	if len(segs) <= 1+n {
		return "", nil, false
	}
	// The registry ignores case, and module namespaces such as Azure are written with capitals.
	name = strings.ToLower(strings.Join(segs[1:1+n], "/"))
	return name, segs[1+n:], terraformName(name)
}

func (s *Server) terraformAllowed(w http.ResponseWriter, r *http.Request, name string) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "pratique: this registry is read-only", http.StatusMethodNotAllowed)
		return false
	}
	private, err := s.isPrivate(r.Context(), "terraform", name)
	if err != nil {
		s.unavailable(w, err)
		return false
	}
	if private {
		http.Error(w, "pratique: "+name+" is a reserved internal name, and it's never fetched upstream", http.StatusNotFound)
		return false
	}
	return true
}

func (s *Server) handleTerraform(w http.ResponseWriter, r *http.Request) {
	name, tail, ok := terraformRequest(strings.TrimPrefix(r.URL.Path, "/terraform/v1/"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	if !s.terraformAllowed(w, r, name) {
		return
	}
	module := terraformIsModule(name)
	switch {
	case len(tail) == 1 && tail[0] == "versions":
		s.terraformListing(w, r, name)
	case module && len(tail) == 2 && tail[1] == "download" && terraformVersionRe.MatchString(tail[0]):
		s.terraformModuleDownload(w, r, name, tail[0])
	case !module && len(tail) == 4 && tail[1] == "download" && terraformVersionRe.MatchString(tail[0]) &&
		terraformPartRe.MatchString(tail[2]) && terraformPartRe.MatchString(tail[3]):
		s.terraformProviderDownload(w, r, name, tail[0], tail[2], tail[3])
	default:
		http.NotFound(w, r)
	}
}

// terraformListing serves the version list with only the cleared versions, so a version constraint
// resolves to one the client can download.
func (s *Server) terraformListing(w http.ResponseWriter, r *http.Request, name string) {
	ctx := r.Context()
	versions, err := s.terraformVersions(ctx, name)
	if err != nil {
		s.metaError(w, err)
		return
	}
	pol, err := s.policyFor(ctx, "terraform", name)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	cleared := s.listingFilter(r, "terraform", name, versions, pol)
	if len(cleared) == 0 {
		http.Error(w, "pratique: no version of "+name+" is cleared. "+s.exceptionHint("terraform", name, ""), http.StatusForbidden)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if terraformIsModule(name) {
		sort.Strings(cleared)
		list := make([]map[string]string, len(cleared))
		for i, v := range cleared {
			list[i] = map[string]string{"version": v}
		}
		writeJSON(w, http.StatusOK, map[string]any{"modules": []any{map[string]any{"versions": list}}})
		return
	}
	// A provider's list also says which platforms and plugin protocols each version has, which the
	// client needs. Those come from the registry's own list, without the versions that are held.
	body, err := s.fetchMeta(ctx, "terraform-platforms", name)
	if err != nil {
		s.metaError(w, err)
		return
	}
	var doc struct {
		Versions []json.RawMessage `json:"versions"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		s.metaError(w, fmt.Errorf("reading the Terraform registry's list of %s: %w", name, err))
		return
	}
	ok := map[string]bool{}
	for _, v := range cleared {
		ok[v] = true
	}
	list := []json.RawMessage{}
	for _, raw := range doc.Versions {
		var v struct {
			Version string `json:"version"`
		}
		if json.Unmarshal(raw, &v) == nil && ok[v.Version] {
			list = append(list, raw)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"versions": list})
}

// terraformPackage is what the registry says about one provider package.
type terraformPackage struct {
	Filename     string `json:"filename"`
	DownloadURL  string `json:"download_url"`
	ShasumsURL   string `json:"shasums_url"`
	SignatureURL string `json:"shasums_signature_url"`
	Shasum       string `json:"shasum"`
	raw          []byte
}

func (s *Server) terraformProviderPackage(ctx context.Context, name, version, os, arch string) (terraformPackage, error) {
	body, _, err := s.terraformSmall(ctx, s.cfg.TerraformUpstream+"/v1/providers/"+name+"/"+version+"/download/"+os+"/"+arch)
	if err != nil {
		return terraformPackage{}, err
	}
	p := terraformPackage{raw: body}
	if err := json.Unmarshal(body, &p); err != nil {
		return terraformPackage{}, fmt.Errorf("reading the Terraform registry's package of %s: %w", name, err)
	}
	return p, nil
}

// terraformProviderDownload serves the registry's package document with its three links pointed here.
// The client checks the archive against the signed checksum file, as it does without Pratique.
func (s *Server) terraformProviderDownload(w http.ResponseWriter, r *http.Request, name, version, os, arch string) {
	p, err := s.terraformProviderPackage(r.Context(), name, version, os, arch)
	if err != nil {
		s.metaError(w, err)
		return
	}
	var doc map[string]any
	if json.Unmarshal(p.raw, &doc) != nil || !terraformFileRe.MatchString(p.Filename) {
		s.metaError(w, errors.New("the Terraform registry's package of "+name+" can't be read"))
		return
	}
	base := "/terraform/files/providers/" + name + "/" + version + "/" + os + "_" + arch + "/"
	doc["download_url"] = s.terraformLink(r, base+p.Filename, "")
	doc["shasums_url"] = s.terraformLink(r, base+"SHA256SUMS", "")
	doc["shasums_signature_url"] = s.terraformLink(r, base+"SHA256SUMS.sig", "")
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, doc)
}

// terraformModuleSource asks the registry which commit a module version is.
func (s *Server) terraformModuleSource(ctx context.Context, name, version string) (owner, repo, commit string, err error) {
	_, hdr, err := s.terraformSmall(ctx, s.cfg.TerraformUpstream+"/v1/modules/"+name+"/"+version+"/download")
	if err != nil {
		return "", "", "", err
	}
	m := terraformGitRe.FindStringSubmatch(hdr.Get("X-Terraform-Get"))
	if m == nil {
		// ponytail: GitHub at a commit is all the public registry lists. A private registry that names
		// another host or a tag needs its own archive address here.
		return "", "", "", fmt.Errorf("the registry's source of %s %s isn't a commit on GitHub: %q", name, version, hdr.Get("X-Terraform-Get"))
	}
	return m[1], m[2], m[3], nil
}

// terraformModuleDownload answers with where the module's archive is: here. GitHub's archive holds
// one folder, named after the repository and the commit, and the module is what's inside it.
// ponytail: a repository renamed on GitHub has a folder with its new name, so the module isn't found.
// Reading the folder's name from the archive would fix that.
func (s *Server) terraformModuleDownload(w http.ResponseWriter, r *http.Request, name, version string) {
	_, repo, commit, err := s.terraformModuleSource(r.Context(), name, version)
	if err != nil {
		s.metaError(w, err)
		return
	}
	path := "/terraform/files/modules/" + name + "/" + version + "/module.tar.gz"
	link := s.terraformLink(r, path, "?archive=tar.gz")
	w.Header().Set("X-Terraform-Get", strings.Replace(link, path, path+"//"+repo+"-"+commit, 1))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

// terraformArtifact resolves one version's file: a provider's archive for a platform, or a module's
// archive. What the registry says about the file is only asked for a version that policy clears.
func (s *Server) terraformArtifact(ctx context.Context, name, version, os, arch string) (artifactReq, terraformPackage, error) {
	versions, err := s.terraformVersions(ctx, name)
	if err != nil {
		return artifactReq{}, terraformPackage{}, err
	}
	info, ok := versions[version]
	if !ok {
		return artifactReq{}, terraformPackage{}, errNotFound
	}
	a := artifactReq{Eco: "terraform", Name: name, Version: version, Published: info.Published, Facts: info.Facts, Declared: "terraform-unverified"}
	if terraformIsModule(name) {
		a.File = "module-" + version + ".tar.gz"
	} else {
		a.File = "terraform-provider-" + name[strings.Index(name, "/")+1:] + "_" + version + "_" + os + "_" + arch + ".zip"
	}
	pol, err := s.policyFor(ctx, "terraform", name)
	if err != nil {
		return artifactReq{}, terraformPackage{}, err
	}
	if !pol.Check(a.Version, a.Published, a.Facts).OK {
		return a, terraformPackage{}, nil // refused before the placeholder hash is used
	}
	if terraformIsModule(name) {
		owner, repo, commit, err := s.terraformModuleSource(ctx, name, version)
		if err != nil {
			return artifactReq{}, terraformPackage{}, err
		}
		a.UpstreamURL, a.Declared = s.githubArchives+"/"+owner+"/"+repo+"/tar.gz/"+commit, "ref-"+commit
		return a, terraformPackage{}, nil
	}
	p, err := s.terraformProviderPackage(ctx, name, version, os, arch)
	if err != nil {
		return artifactReq{}, terraformPackage{}, err
	}
	a.UpstreamURL, a.Declared = p.DownloadURL, ""
	if sum := strings.ToLower(p.Shasum); terraformSumRe.MatchString(sum) {
		a.Declared = "sha256-" + sum
	}
	return a, p, nil
}

// handleTerraformFile serves what a download link points at. The link's signature says who asked;
// without one, the client needs a token like anywhere else.
func (s *Server) handleTerraformFile(w http.ResponseWriter, r *http.Request) {
	if p, ok := s.terraformGranted(r); ok {
		s.terraformFile(w, withPrincipal(r, p))
		return
	}
	s.clientAuth(http.HandlerFunc(s.terraformFile)).ServeHTTP(w, r)
}

func (s *Server) terraformFile(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	name, tail, ok := terraformRequest(strings.TrimPrefix(r.URL.Path, "/terraform/files/"))
	if !ok || len(tail) < 2 || !terraformVersionRe.MatchString(tail[0]) {
		http.NotFound(w, r)
		return
	}
	if !s.terraformAllowed(w, r, name) {
		return
	}
	version, file := tail[0], tail[len(tail)-1]
	var os, arch string
	if terraformIsModule(name) {
		if len(tail) != 2 || file != "module.tar.gz" {
			http.NotFound(w, r)
			return
		}
	} else if os, arch, ok = strings.Cut(tail[1], "_"); len(tail) != 3 || !ok || !terraformPartRe.MatchString(os) || !terraformPartRe.MatchString(arch) {
		http.NotFound(w, r)
		return
	}
	a, p, err := s.terraformArtifact(ctx, name, version, os, arch)
	if errors.Is(err, errNotFound) {
		http.Error(w, "pratique: "+name+" has no version "+version+" for this platform", http.StatusNotFound)
		return
	}
	if err != nil {
		slog.Warn("could not prepare a Terraform file", "name", name, "version", version, "err", err)
		http.Error(w, "pratique: could not reach the upstream registry", http.StatusBadGateway)
		return
	}
	sums := file == "SHA256SUMS" || file == "SHA256SUMS.sig"
	if !terraformIsModule(name) && !sums && (!terraformFileRe.MatchString(file) || p.Filename != "" && file != p.Filename) {
		http.NotFound(w, r)
		return
	}
	if !sums {
		s.serveArtifact(w, r, a)
		return
	}
	// The checksum file and its signature are passed through for a cleared version. The client
	// verifies the signature itself, against the keys the registry names.
	pol, err := s.policyFor(ctx, "terraform", name)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	if v := pol.Check(a.Version, a.Published, a.Facts); !v.OK {
		http.Error(w, fmt.Sprintf("pratique: %s %s@%s: %s.%s %s", v.Status(), name, version, v.Reason, refusalAdvice(v.Rule), s.exceptionHint("terraform", name, version)), http.StatusForbidden)
		return
	}
	u := p.ShasumsURL
	if file == "SHA256SUMS.sig" {
		u = p.SignatureURL
	}
	body, _, err := s.terraformSmall(ctx, u)
	if err != nil {
		s.metaError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Write(body)
}
