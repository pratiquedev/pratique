package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pratiquedev/pratique/internal/policy"
)

// Helm also pulls charts from OCI registries, the ones that hold container images. The registry
// protocol lives at /v2/ on a host and nowhere else, so that's where Pratique answers, with every
// chart under /v2/helm/: oci://pratique.example.com/helm/ghcr.io/org/chart.
//
// A registry states no dates. The only one is an annotation the publisher writes, and many charts
// don't have it. So a tag that already existed when Pratique first listed the chart is believed: it
// has the date it claims, or with none it counts as old. A tag that appears later is as old as the
// day Pratique first saw it, whatever it claims. The first pull of a chart is therefore the one time
// a version published yesterday can pass.
//
// A tag can be moved to other content, so the manifest of a tag is kept at first sight and served
// from here after that. Only Helm charts pass: a manifest whose config isn't a chart's is refused,
// so this isn't a way to pull container images around the firewall.

const maxOCIManifest = 1 << 20

var (
	// registry/path/chart, with the registry's host first. A port only appears in tests.
	ociNameRe = regexp.MustCompile(`^[a-z0-9.-]+(?::[0-9]+)?(?:/[a-z0-9]+(?:[._-]+[a-z0-9]+)*){1,8}$`)
	// A chart's tag is its version, with _ where the version has +. Signatures and other things a
	// registry keeps next to a chart have other tags, and aren't served.
	ociTagRe    = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]{1,64})?(?:_[0-9A-Za-z.-]{1,64})?$`)
	ociDigestRe = regexp.MustCompile(`^sha256:([0-9a-f]{64})$`)
)

// ociRegistryName reports whether a chart's name starts with a registry's host, not a repository's
// or a namespace's short name, which can't have a dot.
func ociRegistryName(name string) bool {
	host, _, _ := strings.Cut(name, "/")
	return strings.ContainsAny(host, ".:")
}

func ociTag(version string) string { return strings.ReplaceAll(version, "+", "_") }

// listedHost returns the entry of an admin's list that a host name equals. Requests are built from
// the list's own entry, so what a client or a registry wrote never chooses where Pratique connects.
func listedHost(list []string, host string) (string, bool) {
	for _, h := range list {
		if h == host {
			return h, true
		}
	}
	return "", false
}

// ociURL is the address of something in the registry a chart's name starts with, or nothing when
// that registry isn't one an admin listed.
func (s *Server) ociURL(name, rest string) string {
	host, repo, _ := strings.Cut(name, "/")
	registry, ok := listedHost(s.conf().HelmRegistries, host)
	if !ok {
		return ""
	}
	return s.ociScheme + "://" + registry + "/v2/" + repo + "/" + rest
}

func (s *Server) ociRegistry(host string) bool {
	_, ok := listedHost(s.conf().HelmRegistries, host)
	return ok
}

// ociBlobName is the name the file store has for a digest. It's written again from the sixteen
// characters a name can have, so nothing a client sent is ever part of a file's path.
func ociBlobName(digest string) (string, bool) {
	const hexDigits = "0123456789abcdef"
	sum, ok := strings.CutPrefix(digest, "sha256:")
	if !ok || len(sum) != 64 {
		return "", false
	}
	name := make([]byte, len(sum))
	for i := range name {
		at := strings.IndexByte(hexDigits, sum[i])
		if at < 0 {
			return "", false
		}
		name[i] = hexDigits[at]
	}
	return string(name), true
}

// --- Signing in to a registry

// ociTransport gets the anonymous token most registries want even for public content, and sends it
// only to that registry. A redirect to a storage host goes without it.
type ociTransport struct {
	s      *Server
	base   http.RoundTripper
	tokens sync.Map // registry and repository -> ociToken
}

type ociToken struct {
	value string
	until time.Time
}

func (t *ociTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	repo, ok := strings.CutPrefix(req.URL.Path, "/v2/")
	if !ok || req.Body != nil || !t.s.ociRegistry(req.URL.Host) {
		return t.base.RoundTrip(req)
	}
	for _, part := range []string{"/manifests/", "/blobs/", "/tags/"} {
		if i := strings.LastIndex(repo, part); i >= 0 {
			repo = repo[:i]
		}
	}
	key := req.URL.Host + "\x00" + repo
	send := func(token string) (*http.Response, error) {
		out := req.Clone(req.Context())
		if token != "" {
			out.Header.Set("Authorization", "Bearer "+token)
		}
		return t.base.RoundTrip(out)
	}
	token := ""
	if v, ok := t.tokens.Load(key); ok && v.(ociToken).until.After(t.s.now()) {
		token = v.(ociToken).value
	}
	resp, err := send(token)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		return resp, err
	}
	challenge := resp.Header.Get("WWW-Authenticate")
	resp.Body.Close()
	fresh, err := t.token(req.Context(), challenge, repo)
	if err != nil {
		return nil, fmt.Errorf("signing in to %s: %w", req.URL.Host, err)
	}
	t.tokens.Store(key, fresh)
	return send(fresh.value)
}

var ociChallengeRe = regexp.MustCompile(`(realm|service|scope)="([^"]*)"`)

// token asks the address a registry names for an anonymous token. The registry chooses that
// address, so it has to be one of the hosts an admin listed.
func (t *ociTransport) token(ctx context.Context, challenge, repo string) (ociToken, error) {
	rest, ok := strings.CutPrefix(challenge, "Bearer ")
	if !ok {
		return ociToken{}, errors.New("the registry wants a login Pratique doesn't have")
	}
	params := map[string]string{"scope": "repository:" + repo + ":pull"}
	for _, m := range ociChallengeRe.FindAllStringSubmatch(rest, -1) {
		params[m[1]] = m[2]
	}
	realm, err := url.Parse(params["realm"])
	if err != nil {
		return ociToken{}, fmt.Errorf("its token address %q can't be read", params["realm"])
	}
	c := t.s.conf()
	host, registry := listedHost(c.HelmRegistries, realm.Host)
	scheme := t.s.ociScheme
	if !registry {
		host, registry = listedHost(c.HelmDownloadHosts, realm.Host)
		scheme = "https"
	}
	if !registry || realm.Scheme != scheme || realm.User != nil {
		return ociToken{}, fmt.Errorf("its token address %q isn't a host in the settings", params["realm"])
	}
	u := &url.URL{Scheme: scheme, Host: host, Path: realm.Path}
	q := realm.Query()
	q.Set("scope", params["scope"])
	if params["service"] != "" {
		q.Set("service", params["service"])
	}
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return ociToken{}, err
	}
	req.Header.Set("User-Agent", "pratique/0.1")
	resp, err := t.s.plain.Do(req)
	if err != nil {
		return ociToken{}, err
	}
	defer resp.Body.Close()
	var doc struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc) != nil || doc.Token+doc.AccessToken == "" {
		return ociToken{}, fmt.Errorf("the token address answered %d with no token", resp.StatusCode)
	}
	if doc.Token == "" {
		doc.Token = doc.AccessToken
	}
	// The protocol's default life of a token is a minute.
	return ociToken{doc.Token, t.s.now().Add(time.Duration(max(doc.ExpiresIn, 60)-10) * time.Second)}, nil
}

// --- What a registry has

// ociTagPages follows a tag list's next pages and returns one document with every tag.
func (s *Server) ociTagPages(ctx context.Context, first string, body []byte, link string) ([]byte, error) {
	var all struct {
		Tags []string `json:"tags"`
	}
	if err := json.Unmarshal(body, &all); err != nil {
		return nil, err
	}
	at, err := url.Parse(first)
	if err != nil {
		return nil, err
	}
	for range 200 {
		next, _, _ := strings.Cut(strings.TrimPrefix(strings.TrimSpace(link), "<"), ">")
		if next == "" || !strings.Contains(link, `rel="next"`) {
			break
		}
		ref, err := url.Parse(next)
		if err != nil {
			return nil, err
		}
		at = at.ResolveReference(ref)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, at.String(), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "pratique/0.1")
		resp, err := s.http.Do(req)
		if err != nil {
			return nil, err
		}
		var page struct {
			Tags []string `json:"tags"`
		}
		err = json.NewDecoder(io.LimitReader(resp.Body, maxMetaBytes)).Decode(&page)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || err != nil {
			return nil, fmt.Errorf("a page of the tag list answered %d", resp.StatusCode)
		}
		all.Tags = append(all.Tags, page.Tags...)
		link = resp.Header.Get("Link")
	}
	return json.Marshal(all)
}

// ociSeen is what Pratique knows of a tag from the listings it has read.
type ociSeen struct {
	First time.Time
	Pre   bool // it was there the first time Pratique listed the chart, so its own date is believed
}

// ociTags lists a chart's tags and records the ones that are new.
func (s *Server) ociTags(ctx context.Context, name string) (map[string]ociSeen, error) {
	body, err := s.fetchMeta(ctx, "helm-tags", name)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Tags []string `json:"tags"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("reading the tags of %s: %w", name, err)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT version, ref, first_seen FROM seen_versions WHERE eco='helm' AND name=?`, name)
	if err != nil {
		return nil, err
	}
	known := map[string]ociSeen{}
	for rows.Next() {
		var tag, ref string
		var first int64
		if err := rows.Scan(&tag, &ref, &first); err != nil {
			rows.Close()
			return nil, err
		}
		known[tag] = ociSeen{time.Unix(first, 0), ref == "pre"}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	_, tracked := known[""]
	ref := ""
	if !tracked {
		ref = "pre"
	}
	now := s.now()
	out := map[string]ociSeen{}
	var fresh []string
	for _, tag := range doc.Tags {
		if !ociTagRe.MatchString(tag) {
			continue
		}
		seen, ok := known[tag]
		if !ok {
			seen = ociSeen{now, !tracked}
			fresh = append(fresh, tag)
		}
		out[tag] = seen
	}
	if tracked && len(fresh) == 0 {
		return out, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	for _, tag := range append(fresh, "") {
		if _, err := tx.ExecContext(ctx, `INSERT INTO seen_versions (eco, name, version, ref, first_seen) VALUES ('helm',?,?,?,?) ON CONFLICT DO NOTHING`, name, tag, ref, now.Unix()); err != nil {
			return nil, err
		}
	}
	return out, tx.Commit()
}

type ociDescriptor struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
}

type ociManifest struct {
	MediaType   string            `json:"mediaType"`
	Config      ociDescriptor     `json:"config"`
	Layers      []ociDescriptor   `json:"layers"`
	Annotations map[string]string `json:"annotations"`
}

// ociPin is the manifest Pratique keeps for a tag.
type ociPin struct {
	Tag, Digest string
	Body        []byte
	ociManifest
}

func (p ociPin) created() time.Time {
	at, _ := time.Parse(time.RFC3339, p.Annotations["org.opencontainers.image.created"])
	return at
}

var errNotHelm = errors.New("this isn't a Helm chart, and Pratique only passes charts from a registry")

func helmManifest(body []byte) (ociManifest, error) {
	var m ociManifest
	if err := json.Unmarshal(body, &m); err != nil || m.Config.MediaType != helmConfigType || !ociDigestRe.MatchString(m.Config.Digest) {
		return m, errNotHelm
	}
	for _, l := range m.Layers {
		if !ociDigestRe.MatchString(l.Digest) {
			return m, errNotHelm
		}
	}
	return m, nil
}

// ociPins reads the manifests kept for a chart: all of them, or the one of a tag.
func (s *Server) ociPins(ctx context.Context, name, tag string) ([]ociPin, error) {
	q, args := `SELECT tag, digest, body FROM helm_manifests WHERE name=?`, []any{name}
	if tag != "" {
		q, args = q+` AND tag=?`, append(args, tag)
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ociPin
	for rows.Next() {
		var p ociPin
		if err := rows.Scan(&p.Tag, &p.Digest, &p.Body); err != nil {
			return nil, err
		}
		if p.ociManifest, err = helmManifest(p.Body); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ociPin returns the manifest of a tag, fetching and keeping it the first time. Whichever request
// stores it first decides, so everyone gets the same one.
func (s *Server) ociPin(ctx context.Context, name, tag string) (ociPin, error) {
	for range 2 {
		pins, err := s.ociPins(ctx, name, tag)
		if err != nil || len(pins) > 0 {
			return append(pins, ociPin{})[0], err
		}
		// An internal name never goes upstream.
		if private, err := s.isPrivate(ctx, "helm", name); err != nil || private {
			return ociPin{}, cmpErr(err, errNotFound)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.ociURL(name, "manifests/"+tag), nil)
		if err != nil {
			return ociPin{}, err
		}
		req.Header.Set("Accept", ociManifestType+", application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.index.v1+json")
		req.Header.Set("User-Agent", "pratique/0.1")
		resp, err := s.http.Do(req)
		if err != nil {
			return ociPin{}, err
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxOCIManifest+1))
		resp.Body.Close()
		switch {
		case resp.StatusCode == http.StatusNotFound:
			return ociPin{}, errNotFound
		case resp.StatusCode != http.StatusOK:
			return ociPin{}, fmt.Errorf("upstream returned %d", resp.StatusCode)
		case err != nil:
			return ociPin{}, err
		case len(body) > maxOCIManifest:
			return ociPin{}, errNotHelm
		}
		if _, err := helmManifest(body); err != nil {
			return ociPin{}, err
		}
		sum := sha256.Sum256(body)
		if _, err := s.db.ExecContext(ctx, `INSERT INTO helm_manifests (name, tag, digest, body, first_seen) VALUES (?,?,?,?,?) ON CONFLICT DO NOTHING`,
			name, tag, "sha256:"+hex.EncodeToString(sum[:]), body, s.now().Unix()); err != nil {
			return ociPin{}, err
		}
	}
	return ociPin{}, errors.New("the manifest wasn't kept")
}

func cmpErr(err, otherwise error) error {
	if err != nil {
		return err
	}
	return otherwise
}

// ociPublished is the date the policy uses for a tag.
func ociPublished(seen ociSeen, known bool, claimed, now time.Time) time.Time {
	switch {
	case !known:
		return now // not in the listing Pratique has, so nothing says it's older than now
	case seen.Pre && !claimed.IsZero():
		return claimed
	case seen.Pre:
		return seen.First.Add(-2 * maxQuarantine) // no date at all: older than any quarantine
	case claimed.After(seen.First):
		return claimed
	}
	return seen.First
}

// ociVersions dates the tags whose date is known: the ones Pratique has the manifest of, and the
// ones that appeared after it first listed the chart.
func (s *Server) ociVersions(ctx context.Context, name string) (map[string]versionInfo, error) {
	tags, err := s.ociTags(ctx, name)
	if err != nil {
		return nil, err
	}
	pins, err := s.ociPins(ctx, name, "")
	if err != nil {
		return nil, err
	}
	now := s.now()
	out := map[string]versionInfo{}
	for _, p := range pins {
		seen, known := tags[p.Tag]
		out[p.Tag] = versionInfo{Published: ociPublished(seen, known, p.created(), now)}
	}
	for tag, seen := range tags {
		if _, ok := out[tag]; !ok && !seen.Pre {
			out[tag] = versionInfo{Published: seen.First}
		}
	}
	return out, nil
}

// --- Serving

func ociError(w http.ResponseWriter, r *http.Request, code int, msg string) {
	w.Header().Set("Docker-Distribution-API-Version", "registry/2.0")
	clientRefusal(w, r, code, msg)
}

func (s *Server) handleOCI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Docker-Distribution-API-Version", "registry/2.0")
	path := strings.TrimPrefix(r.URL.Path, "/v2")
	if path == "" || path == "/" {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, "{}")
		return
	}
	rest, ok := strings.CutPrefix(path, "/helm/")
	if !ok {
		ociError(w, r, http.StatusNotFound, "pratique: only Helm charts are served here, under /helm/. Container images aren't")
		return
	}
	var name, kind, ref string
	for _, k := range []string{"manifests", "blobs", "tags"} {
		if i := strings.LastIndex(rest, "/"+k+"/"); i > 0 {
			name, kind, ref = rest[:i], k, rest[i+len(k)+2:]
			break
		}
	}
	read := r.Method == http.MethodGet || r.Method == http.MethodHead
	private := !ociRegistryName(name)
	switch {
	case kind == "" || !helmName(name):
		ociError(w, r, http.StatusNotFound, "pratique: not a chart's address")
	case !private && !s.ociRegistry(name[:strings.Index(name, "/")]):
		ociError(w, r, http.StatusNotFound, "pratique: "+name[:strings.Index(name, "/")]+" isn't a registry charts may come from. An admin adds one at "+s.cfg.PublicURL+"/settings")
	case private && kind == "blobs" && strings.HasPrefix(ref, "uploads/") && (r.Method == http.MethodPost || r.Method == http.MethodPut):
		s.ociUpload(w, r, name)
	case private && kind == "manifests" && r.Method == http.MethodPut && (ociTagRe.MatchString(ref) || ociDigestRe.MatchString(ref)):
		s.ociPush(w, r, name, ref)
	case !read:
		ociError(w, r, http.StatusMethodNotAllowed, "pratique: this can't be changed here. A blob is uploaded in one PUT, and only a private chart can be pushed")
	case kind == "tags" && ref == "list" && private:
		s.ociPrivateTags(w, r, name)
	case kind == "tags" && ref == "list":
		s.ociTagList(w, r, name)
	case kind == "manifests" && private:
		s.ociPrivateManifest(w, r, name, ref)
	case kind == "manifests" && (ociTagRe.MatchString(ref) || ociDigestRe.MatchString(ref)):
		s.ociServeManifest(w, r, name, ref)
	case kind == "blobs" && ociDigestRe.MatchString(ref) && private:
		s.ociPrivateBlob(w, r, name, ref)
	case kind == "blobs" && ociDigestRe.MatchString(ref):
		s.ociBlob(w, r, name, ref)
	default:
		ociError(w, r, http.StatusNotFound, "pratique: not a chart's address")
	}
}

func writeOCIManifest(w http.ResponseWriter, r *http.Request, mediaType, digest string, body []byte) {
	w.Header().Set("Content-Type", cmpOr(mediaType, ociManifestType))
	w.Header().Set("Docker-Content-Digest", digest)
	w.Header().Set("Content-Length", fmt.Sprint(len(body)))
	if r.Method != http.MethodHead {
		w.Write(body)
	}
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// ociCleared runs the policy for one tag and answers a refusal itself.
func (s *Server) ociCleared(w http.ResponseWriter, r *http.Request, name string, pin ociPin) bool {
	ctx := r.Context()
	tags, err := s.ociTags(ctx, name)
	if err != nil {
		s.metaError(w, err)
		return false
	}
	pol, err := s.policyFor(ctx, "helm", name)
	if err != nil {
		s.unavailable(w, err)
		return false
	}
	seen, known := tags[pin.Tag]
	published := ociPublished(seen, known, pin.created(), s.now())
	if v := pol.Check(pin.Tag, published, policy.Facts{}); !v.OK {
		s.logEventOnce(ctx, event{Actor: actorOf(r), IP: s.clientIP(r), Eco: "helm", Name: name, Version: pin.Tag, Action: v.Status(), Rule: v.Rule, Detail: v.Reason})
		ociError(w, r, http.StatusForbidden, fmt.Sprintf("pratique: %s %s@%s: %s.%s %s", v.Status(), name, pin.Tag, v.Reason, refusalAdvice(v.Rule), s.exceptionHint("helm", name, pin.Tag)))
		return false
	}
	return true
}

func (s *Server) ociServeManifest(w http.ResponseWriter, r *http.Request, name, ref string) {
	ctx := r.Context()
	var pin ociPin
	if ociDigestRe.MatchString(ref) {
		// Only a manifest Pratique already has: a digest alone says nothing about which version it is.
		pins, err := s.ociPins(ctx, name, "")
		if err != nil {
			s.unavailable(w, err)
			return
		}
		i := slices.IndexFunc(pins, func(p ociPin) bool { return p.Digest == ref })
		if i < 0 {
			ociError(w, r, http.StatusNotFound, "pratique: pull "+name+" by its version first. Pratique doesn't know which version "+ref+" is")
			return
		}
		pin = pins[i]
	} else {
		var err error
		if pin, err = s.ociPin(ctx, name, ref); errors.Is(err, errNotHelm) {
			ociError(w, r, http.StatusForbidden, "pratique: "+name+":"+ref+": "+err.Error())
			return
		} else if err != nil {
			s.metaError(w, err)
			return
		}
	}
	if s.ociCleared(w, r, name, pin) {
		writeOCIManifest(w, r, pin.MediaType, pin.Digest, pin.Body)
	}
}

// ociBlob serves a chart's archive or its config. The version comes from the manifest that names the
// blob, so the policy runs for the right one, and serveArtifact checks the bytes against the digest.
func (s *Server) ociBlob(w http.ResponseWriter, r *http.Request, name, digest string) {
	ctx := r.Context()
	pins, err := s.ociPins(ctx, name, "")
	if err != nil {
		s.unavailable(w, err)
		return
	}
	base := name[strings.LastIndex(name, "/")+1:]
	for _, pin := range pins {
		a := artifactReq{Eco: "helm", Name: name, Version: pin.Tag, UpstreamURL: s.ociURL(name, "blobs/"+digest), Declared: "sha256-" + strings.TrimPrefix(digest, "sha256:")}
		switch {
		case pin.Config.Digest == digest:
			a.File, a.Size, a.Sidecar = base+"-"+pin.Tag+".config.json", pin.Config.Size, true
		case slices.ContainsFunc(pin.Layers, func(l ociDescriptor) bool { return l.Digest == digest }):
			a.File = base + "-" + pin.Tag + ".tgz"
			if pin.Layers[0].Digest != digest {
				a.File = base + "-" + pin.Tag + "." + digest[7:19] // a provenance file, or another layer
			}
		default:
			continue
		}
		tags, err := s.ociTags(ctx, name)
		if err != nil {
			s.metaError(w, err)
			return
		}
		seen, known := tags[pin.Tag]
		a.Published = ociPublished(seen, known, pin.created(), s.now())
		w.Header().Set("Docker-Content-Digest", digest)
		s.serveArtifact(w, r, a)
		return
	}
	ociError(w, r, http.StatusNotFound, "pratique: no version of "+name+" that was pulled here has "+digest)
}

// ociTagList lists the tags a client may use. A tag whose date isn't known yet is listed, and its
// manifest is still checked when it's asked for.
func (s *Server) ociTagList(w http.ResponseWriter, r *http.Request, name string) {
	ctx := r.Context()
	tags, err := s.ociTags(ctx, name)
	if err != nil {
		s.metaError(w, err)
		return
	}
	pins, err := s.ociPins(ctx, name, "")
	if err != nil {
		s.unavailable(w, err)
		return
	}
	pol, err := s.policyFor(ctx, "helm", name)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	now := s.now()
	versions := map[string]versionInfo{}
	for tag, seen := range tags {
		// Until its manifest is read, a tag from the first listing has no date.
		versions[tag] = versionInfo{Published: ociPublished(seen, true, time.Time{}, now)}
	}
	for _, p := range pins {
		if seen, known := tags[p.Tag]; known {
			versions[p.Tag] = versionInfo{Published: ociPublished(seen, known, p.created(), now)}
		}
	}
	kept := s.listingFilter(r, "helm", name, versions, pol)
	sort.Strings(kept)
	writeOCITags(w, name, kept)
}

func writeOCITags(w http.ResponseWriter, name string, tags []string) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"name": "helm/" + name, "tags": append([]string{}, tags...)})
}

// --- Private charts

func (s *Server) ociPrivateChart(ctx context.Context, name string) ([]helmPrivate, error) {
	ns, chart := ociChart(name)
	return s.helmPrivateCharts(ctx, ns, chart)
}

func (s *Server) ociPrivateTags(w http.ResponseWriter, r *http.Request, name string) {
	charts, err := s.ociPrivateChart(r.Context(), name)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	if len(charts) == 0 {
		ociError(w, r, http.StatusNotFound, "pratique: no chart named "+name+" is published here")
		return
	}
	var tags []string
	for _, c := range charts {
		tags = append(tags, ociTag(c.Version))
	}
	sort.Strings(tags)
	writeOCITags(w, name, tags)
}

func (s *Server) ociPrivateManifest(w http.ResponseWriter, r *http.Request, name, ref string) {
	charts, err := s.ociPrivateChart(r.Context(), name)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	for _, c := range charts {
		sum := sha256.Sum256(c.Manifest)
		if digest := "sha256:" + hex.EncodeToString(sum[:]); ref == ociTag(c.Version) || ref == digest {
			writeOCIManifest(w, r, ociManifestType, digest, c.Manifest)
			return
		}
	}
	ociError(w, r, http.StatusNotFound, "pratique: "+name+" has no published version "+ref)
}

func (s *Server) ociPrivateBlob(w http.ResponseWriter, r *http.Request, name, digest string) {
	charts, err := s.ociPrivateChart(r.Context(), name)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	for _, c := range charts {
		if "sha256:"+c.SHA256 == digest {
			w.Header().Set("Docker-Content-Digest", digest)
			s.privateFile(w, r, "helm", name, c.File)
			return
		}
		if sum := sha256.Sum256(c.Config); "sha256:"+hex.EncodeToString(sum[:]) == digest {
			w.Header().Set("Docker-Content-Digest", digest)
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", fmt.Sprint(len(c.Config)))
			if r.Method != http.MethodHead {
				w.Write(c.Config)
			}
			return
		}
	}
	// Also the answer to the check helm push makes before it uploads a blob.
	ociError(w, r, http.StatusNotFound, "pratique: "+name+" has no published file "+digest)
}

func ociChart(name string) (ns, chart string) {
	ns, chart, _ = strings.Cut(name, "/")
	return ns, chart
}

// ociUpload takes one blob of a chart being pushed. A POST opens the upload and a PUT sends all of
// it, which is what Helm does. The blob is only kept if a manifest that names it follows within the
// hour: after that the storage sweep removes it.
// ponytail: no upload in parts (PATCH). Helm doesn't send one, and docker push isn't served here.
func (s *Server) ociUpload(w http.ResponseWriter, r *http.Request, name string) {
	ns, chart := ociChart(name)
	if !s.mayPublish(w, r) || !s.helmPublishable(w, r, ns, chart) {
		return
	}
	digest := r.URL.Query().Get("digest")
	if r.Method == http.MethodPost && digest == "" {
		id, err := randomHex(16)
		if err != nil {
			s.unavailable(w, err)
			return
		}
		w.Header().Set("Location", "/v2/helm/"+name+"/blobs/uploads/"+id)
		w.Header().Set("Docker-Upload-UUID", id)
		w.Header().Set("Range", "0-0")
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if !ociDigestRe.MatchString(digest) {
		ociError(w, r, http.StatusBadRequest, "pratique: the upload needs the blob's sha256 digest")
		return
	}
	sum, _, err := s.storeBlob(r.Context(), http.MaxBytesReader(w, r.Body, maxPublishBytes), nil)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	if "sha256:"+sum != digest {
		ociError(w, r, http.StatusBadRequest, "pratique: the blob doesn't match its digest")
		return
	}
	w.Header().Set("Location", "/v2/helm/"+name+"/blobs/"+digest)
	w.Header().Set("Docker-Content-Digest", digest)
	w.WriteHeader(http.StatusCreated)
}

// ociStored reads a blob that was just uploaded.
func (s *Server) ociStored(ctx context.Context, digest string, limit int64) ([]byte, error) {
	sum, ok := ociBlobName(digest)
	if !ok {
		return nil, errNotHelm
	}
	rc, _, err := s.store.Open(ctx, sum)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(io.LimitReader(rc, limit))
}

// ociPush publishes a private chart from the manifest helm push sends last. The chart's own
// Chart.yaml decides its name and version, and the address and the tag must agree with it. Helm sends
// the manifest under its digest and then again under the tag, so the same manifest twice is fine.
func (s *Server) ociPush(w http.ResponseWriter, r *http.Request, name, ref string) {
	ns, chart := ociChart(name)
	if !s.mayPublish(w, r) || !s.helmPublishable(w, r, ns, chart) {
		return
	}
	ctx := r.Context()
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxOCIManifest))
	if err != nil {
		ociError(w, r, http.StatusBadRequest, "pratique: the manifest can't be read")
		return
	}
	m, err := helmManifest(body)
	if err != nil || len(m.Layers) != 1 || m.Layers[0].MediaType != helmLayerType {
		ociError(w, r, http.StatusBadRequest, "pratique: only a Helm chart can be pushed, as one archive. A provenance file isn't kept yet")
		return
	}
	config, err := s.ociStored(ctx, m.Config.Digest, maxChartYAML)
	if err != nil {
		ociError(w, r, http.StatusBadRequest, "pratique: upload the chart's config before its manifest")
		return
	}
	layer, ok := ociBlobName(m.Layers[0].Digest)
	if !ok {
		ociError(w, r, http.StatusBadRequest, "pratique: the manifest names its archive with a digest that can't be read")
		return
	}
	rc, size, err := s.store.Open(ctx, layer)
	if err != nil {
		ociError(w, r, http.StatusBadRequest, "pratique: upload the chart's archive before its manifest")
		return
	}
	meta, err := helmChartYAML(rc)
	rc.Close()
	if err != nil {
		ociError(w, r, http.StatusBadRequest, "pratique: "+err.Error())
		return
	}
	got, version, err := helmIdentity(meta)
	if err != nil {
		ociError(w, r, http.StatusBadRequest, "pratique: "+err.Error())
		return
	}
	sum := sha256.Sum256(body)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	if got != chart || (ref != ociTag(version) && ref != digest) {
		ociError(w, r, http.StatusBadRequest, fmt.Sprintf("pratique: the archive is %s %s, which doesn't match %s:%s", got, version, name, ref))
		return
	}
	published, err := s.ociPrivateChart(ctx, name)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	again := slices.ContainsFunc(published, func(c helmPrivate) bool { return c.Version == version && string(c.Manifest) == string(body) })
	if !again && !s.helmPublish(w, r, name, version, layer, size, helmMeta{meta, config, body}) {
		return
	}
	w.Header().Set("Location", "/v2/helm/"+name+"/manifests/"+digest)
	w.Header().Set("Docker-Content-Digest", digest)
	w.WriteHeader(http.StatusCreated)
}
