package server

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"
)

// Maven and Gradle read a plain file layout: group/artifact/version/files, with a maven-metadata.xml
// per artifact that lists its versions. Nothing in it says when a version was published, so the time
// is the Last-Modified of the version's .pom on the upstream, which the registry sets when the file is
// stored and which a publisher can't choose. It's kept at first sight, because it never changes.
//
// One route serves both upstreams. A version comes from Maven Central, or from the Gradle Plugin Portal
// when Central doesn't list it, so a portal upload can't shadow anything Central has. Some plugins have
// their old versions on Central and their new ones only on the portal.

const (
	mavenDateFetches  = 8
	maxMavenVersions  = 5000
	maxMavenSmallFile = 64 << 10 // checksum and signature files
	mavenPortalKey    = "maven-plugins"
)

var (
	mavenSegment = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.+~-]*$`)
	mavenNameRe  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*:[A-Za-z0-9_][A-Za-z0-9_.-]*$`)
)

// mavenPath is one request, split into its coordinates. File is empty for maven-metadata.xml.
type mavenPath struct {
	Group, Artifact, Version, File string
	Checksum                       string // sha1, sha256, sha512 or md5, when a checksum file is asked for
	Snapshot                       bool
}

func (p mavenPath) name() string { return p.Group + ":" + p.Artifact }

// mavenDir is where an artifact's files live on a Maven repository.
func mavenDir(name string) string {
	g, a, _ := strings.Cut(name, ":")
	return strings.ReplaceAll(g, ".", "/") + "/" + a
}

func parseMavenPath(rest string) (mavenPath, bool) {
	segs := strings.Split(rest, "/")
	for _, s := range segs {
		if !mavenSegment.MatchString(s) || strings.Contains(s, "..") {
			return mavenPath{}, false
		}
	}
	var p mavenPath
	last := segs[len(segs)-1]
	for _, algo := range []string{"sha1", "sha256", "sha512", "md5"} {
		if trimmed, ok := strings.CutSuffix(last, "."+algo); ok {
			p.Checksum, last = algo, trimmed
			break
		}
	}
	if last == "maven-metadata.xml" {
		if len(segs) < 3 {
			return mavenPath{}, false
		}
		// Version-level metadata exists only for snapshots.
		p.Snapshot = strings.HasSuffix(segs[len(segs)-2], "-SNAPSHOT")
		p.Group, p.Artifact = strings.Join(segs[:len(segs)-2], "."), segs[len(segs)-2]
		return p, true
	}
	if len(segs) < 4 {
		return mavenPath{}, false
	}
	p.Group, p.Artifact, p.Version, p.File = strings.Join(segs[:len(segs)-3], "."), segs[len(segs)-3], segs[len(segs)-2], last
	p.Snapshot = strings.HasSuffix(p.Version, "-SNAPSHOT")
	// Every file of a version is named after it: artifact-version[-classifier].extension.
	tail, ok := strings.CutPrefix(p.File, p.Artifact+"-"+p.Version)
	if !ok || (tail == "" || (tail[0] != '.' && tail[0] != '-')) {
		return mavenPath{}, false
	}
	return p, true
}

func (s *Server) handleMaven(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "pratique: this registry is read-only", http.StatusMethodNotAllowed)
		return
	}
	p, ok := parseMavenPath(strings.TrimPrefix(r.URL.Path, "/maven/"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	if p.Snapshot {
		// A snapshot is rebuilt under the same version, so there's nothing stable to pin or quarantine.
		http.Error(w, "pratique: snapshot versions aren't served. Depend on a release, or fetch snapshots from your own repository", http.StatusNotFound)
		return
	}
	private, err := s.isPrivate(r.Context(), "maven", p.name())
	if err != nil {
		s.unavailable(w, err)
		return
	}
	if private {
		http.Error(w, "pratique: "+p.name()+" is a reserved internal name, and it's never fetched upstream", http.StatusNotFound)
		return
	}
	switch {
	case p.File == "":
		s.mavenMetadata(w, r, p)
	case strings.HasSuffix(p.File, ".asc"):
		s.mavenSignature(w, r, p)
	default:
		s.mavenFile(w, r, p)
	}
}

// --- Metadata and dates

type mavenMetadataDoc struct {
	XMLName    xml.Name `xml:"metadata"`
	GroupID    string   `xml:"groupId"`
	ArtifactID string   `xml:"artifactId"`
	Versioning struct {
		Latest      string   `xml:"latest,omitempty"`
		Release     string   `xml:"release,omitempty"`
		Versions    []string `xml:"versions>version"`
		LastUpdated string   `xml:"lastUpdated,omitempty"`
	} `xml:"versioning"`
}

// mavenListing is an artifact's versions across both upstreams, each with the upstream that has it.
type mavenListing struct {
	key      string // the metadata source that release history is recorded against
	versions []string
	base     map[string]string
	doc      mavenMetadataDoc
	raw      []byte
}

// mavenListing reads Central's metadata, then the portal's for versions Central lacks. Central being
// unreachable is an error, not a reason to ask the portal instead.
func (s *Server) mavenListing(ctx context.Context, name string) (*mavenListing, error) {
	l := &mavenListing{base: map[string]string{}}
	for _, src := range [][2]string{{"maven", s.conf().MavenUpstream}, {mavenPortalKey, s.conf().GradlePluginsUpstream}} {
		if src[1] == "" {
			continue
		}
		body, err := s.fetchMeta(ctx, src[0], name)
		if errors.Is(err, errNotFound) {
			continue
		}
		var listed []string
		var doc mavenMetadataDoc
		if err == nil {
			listed, doc, err = mavenListed(body)
		}
		if err != nil && l.key == "" {
			return nil, err
		}
		if err != nil {
			// Central's versions are still served; the portal's wait until it answers.
			slog.Warn("could not read the Gradle Plugin Portal's metadata", "name", name, "err", err)
			break
		}
		if l.key == "" {
			l.key, l.doc, l.raw = src[0], doc, body
		}
		for _, v := range listed {
			if _, ok := l.base[v]; !ok {
				l.base[v] = src[1]
				l.versions = append(l.versions, v)
			}
		}
	}
	if l.key == "" {
		return nil, errNotFound
	}
	return l, nil
}

// mavenListed returns the versions an artifact's metadata lists, in its order, without snapshots.
func mavenListed(body []byte) ([]string, mavenMetadataDoc, error) {
	var doc mavenMetadataDoc
	dec := xml.NewDecoder(bytes.NewReader(body))
	// The plugin portal declares US-ASCII, which is a subset of UTF-8.
	dec.CharsetReader = func(charset string, r io.Reader) (io.Reader, error) {
		if strings.EqualFold(charset, "us-ascii") || strings.EqualFold(charset, "ascii") {
			return r, nil
		}
		return nil, fmt.Errorf("unsupported encoding %s", charset)
	}
	if err := dec.Decode(&doc); err != nil {
		return nil, doc, fmt.Errorf("reading maven-metadata.xml: %w", err)
	}
	var out []string
	for _, v := range doc.Versioning.Versions {
		v = strings.TrimSpace(v)
		if mavenSegment.MatchString(v) && !strings.HasSuffix(v, "-SNAPSHOT") && len(out) < maxMavenVersions {
			out = append(out, v)
		}
	}
	return out, doc, nil
}

// mavenPublished returns when a version's .pom was stored upstream. It reports false when there's no
// date to find, and such a version isn't served.
func (s *Server) mavenPublished(ctx context.Context, base, name, version string) (time.Time, bool, error) {
	var at int64
	err := s.db.QueryRowContext(ctx, `SELECT published FROM maven_versions WHERE name=? AND version=?`, name, version).Scan(&at)
	if err == nil {
		return time.Unix(at, 0), true, nil
	}
	_, a, _ := strings.Cut(name, ":")
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, base+"/"+mavenDir(name)+"/"+version+"/"+a+"-"+version+".pom", nil)
	if err != nil {
		return time.Time{}, false, err
	}
	req.Header.Set("User-Agent", "pratique/0.1")
	resp, err := s.http.Do(req)
	if err != nil {
		return time.Time{}, false, err
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
		return time.Time{}, false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return time.Time{}, false, fmt.Errorf("upstream returned %d", resp.StatusCode)
	}
	published, err := http.ParseTime(resp.Header.Get("Last-Modified"))
	if err != nil {
		return time.Time{}, false, nil
	}
	_, err = s.db.ExecContext(ctx, `INSERT INTO maven_versions (name, version, published) VALUES (?,?,?) ON CONFLICT DO NOTHING`, name, version, published.Unix())
	return published, true, err
}

// mavenLoad dates every listed version. A version whose date can't be read has none, so it's withheld.
func (s *Server) mavenLoad(ctx context.Context, name string, l *mavenListing) (map[string]versionInfo, error) {
	dates := make(map[string]time.Time, len(l.versions))
	var mu sync.Mutex
	var g errgroup.Group
	g.SetLimit(mavenDateFetches)
	for _, v := range l.versions {
		g.Go(func() error {
			at, ok, err := s.mavenPublished(ctx, l.base[v], name, v)
			if err != nil {
				slog.Warn("could not read a Maven version's date", "name", name, "version", v, "err", err)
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
	moved, err := s.firstSeen(ctx, l.key, name, dates)
	if err != nil {
		return nil, err
	}
	for v, at := range moved {
		dates[v] = at
	}
	versions := goFacts(dates, s.now())
	for _, v := range l.versions {
		if _, ok := versions[v]; !ok {
			versions[v] = versionInfo{} // no date, so policy refuses it
		}
	}
	return versions, nil
}

// mavenVersions gives the package pages and simulations the same view clients get.
func (s *Server) mavenVersions(ctx context.Context, name string) (map[string]versionInfo, error) {
	l, err := s.mavenListing(ctx, name)
	if err != nil {
		return nil, err
	}
	return s.mavenLoad(ctx, name, l)
}

// mavenMetadata offers only what's cleared, so Maven ranges and Gradle dynamic versions pick the newest
// version a client can download.
func (s *Server) mavenMetadata(w http.ResponseWriter, r *http.Request, p mavenPath) {
	ctx := r.Context()
	l, err := s.mavenListing(ctx, p.name())
	if err != nil {
		s.metaError(w, err)
		return
	}
	if len(l.versions) == 0 {
		// A group's plugin-prefix index has the same path as an artifact's metadata, and lists plugins,
		// not versions. It isn't a package, so it isn't kept as one.
		_, _ = s.db.ExecContext(ctx, `DELETE FROM meta WHERE eco IN ('maven', ?) AND name=?`, mavenPortalKey, p.name())
		s.mavenWriteMetadata(w, r, p, l.raw)
		return
	}
	versions, err := s.mavenLoad(ctx, p.name(), l)
	if err != nil {
		s.metaError(w, err)
		return
	}
	pol, err := s.policyFor(ctx, "maven", p.name())
	if err != nil {
		s.unavailable(w, err)
		return
	}
	cleared := map[string]bool{}
	for _, v := range s.listingFilter(r, "maven", p.name(), versions, pol) {
		cleared[v] = true
	}
	out := l.doc
	out.Versioning.Versions = nil
	var newest string
	for _, v := range l.versions {
		if cleared[v] {
			out.Versioning.Versions = append(out.Versioning.Versions, v)
			if newest == "" || versions[v].Published.After(versions[newest].Published) {
				newest = v
			}
		}
	}
	if newest == "" {
		http.Error(w, "pratique: no version of "+p.name()+" is cleared. "+s.exceptionHint("maven", p.name(), ""), http.StatusForbidden)
		return
	}
	// ponytail: the newest cleared version by publish date, not by Maven's version order, which matters
	// only for the deprecated LATEST and RELEASE keywords. Ranges and Gradle read the list.
	out.Versioning.Latest, out.Versioning.Release = newest, newest
	b, err := xml.MarshalIndent(out, "", "  ")
	if err != nil {
		s.unavailable(w, err)
		return
	}
	s.mavenWriteMetadata(w, r, p, append([]byte(xml.Header), b...))
}

func (s *Server) mavenWriteMetadata(w http.ResponseWriter, r *http.Request, p mavenPath, body []byte) {
	w.Header().Set("Cache-Control", "no-store")
	if p.Checksum != "" {
		// Computed over what's sent, so it matches the rewritten file.
		h := mavenHash(p.Checksum)
		h.Write(body)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, hex.EncodeToString(h.Sum(nil)))
		return
	}
	w.Header().Set("Content-Type", "application/xml")
	w.Write(body)
}

func mavenHash(algo string) hash.Hash {
	switch algo {
	case "sha256":
		return sha256.New()
	case "sha512":
		return sha512.New()
	case "md5":
		return md5.New()
	}
	return sha1.New()
}

// --- Files

// mavenArtifact resolves a file of one version. Only that version is dated, because a build fetches
// hundreds of files and dating every version of each would mean thousands of requests upstream.
// ponytail: so dates alone decide here, and release-history rules apply when the metadata is read.
func (s *Server) mavenArtifact(ctx context.Context, p mavenPath) (artifactReq, error) {
	name := p.name()
	l, err := s.mavenListing(ctx, name)
	if err != nil {
		return artifactReq{}, err
	}
	base, listed := l.base[p.Version]
	if !listed {
		base = s.conf().MavenUpstream
	}
	a := artifactReq{Eco: "maven", Name: name, Version: p.Version, File: p.File,
		UpstreamURL: base + "/" + mavenDir(name) + "/" + p.Version + "/" + p.File}
	if !listed {
		// Newer than the listing, so its clock starts now, until a listing records when it was first seen.
		a.Published = s.now()
	} else {
		at, _, err := s.mavenPublished(ctx, base, name, p.Version)
		if err != nil {
			return artifactReq{}, err
		}
		a.Published = at // zero when no date was found, which policy refuses
		var first int64
		if s.db.QueryRowContext(ctx, `SELECT first_seen FROM seen_versions WHERE eco=? AND name=? AND version=?`, l.key, name, p.Version).Scan(&first) == nil && time.Unix(first, 0).After(at) {
			a.Published = time.Unix(first, 0)
		}
	}
	// A held version isn't looked up any further: it won't be served, so there's nothing to verify.
	pol, err := s.policyFor(ctx, "maven", name)
	if err != nil {
		return artifactReq{}, err
	}
	if !pol.Check(a.Version, a.Published, a.Facts).OK {
		a.Declared = "maven-unverified"
		return a, nil
	}
	a.Declared, err = s.mavenDeclared(ctx, a)
	return a, err
}

// mavenDeclared is the hash upstream publishes next to a file, the strongest it offers. Once a file is
// pinned, the pin is what it must match, so a checksum added upstream later isn't a change.
func (s *Server) mavenDeclared(ctx context.Context, a artifactReq) (string, error) {
	var pinned string
	// Only a pin of this same version counts, so a file can't be asked for through another version's directory.
	if s.db.QueryRowContext(ctx, `SELECT declared FROM artifacts WHERE eco='maven' AND name=? AND file=? AND version=?`, a.Name, a.File, a.Version).Scan(&pinned) == nil {
		return pinned, nil
	}
	for _, algo := range []string{"sha512", "sha256", "sha1"} {
		body, ok, err := s.mavenSmallFile(ctx, a.UpstreamURL+"."+algo)
		if err != nil {
			return "", err
		}
		if !ok {
			continue
		}
		// Some files hold "hash  filename"; the hash comes first.
		fields := strings.Fields(string(body))
		if len(fields) == 0 {
			return "", nil
		}
		sum, err := hex.DecodeString(strings.ToLower(fields[0]))
		if err != nil || len(sum) != mavenHash(algo).Size() {
			return "", nil // not a checksum, so the file has no hash to check, and is refused
		}
		if algo == "sha512" {
			return "sha512-" + base64.StdEncoding.EncodeToString(sum), nil
		}
		return algo + "-" + hex.EncodeToString(sum), nil
	}
	return "", nil
}

// mavenSmallFile fetches a checksum or signature. A missing file reports false.
func (s *Server) mavenSmallFile(ctx context.Context, u string) ([]byte, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("User-Agent", "pratique/0.1")
	resp, err := s.http.Do(req)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
		return nil, false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("upstream returned %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxMavenSmallFile))
	return b, err == nil, err
}

func (s *Server) mavenFile(w http.ResponseWriter, r *http.Request, p mavenPath) {
	a, err := s.mavenArtifact(r.Context(), p)
	if err != nil {
		if errors.Is(err, errNotFound) {
			http.Error(w, "pratique: "+p.name()+" has no version "+p.Version, http.StatusNotFound)
			return
		}
		slog.Warn("could not prepare a Maven file", "name", p.name(), "file", p.File, "err", err)
		http.Error(w, "pratique: could not reach the upstream registry", http.StatusBadGateway)
		return
	}
	// Builds read the .pom and .module of every version they consider, so only other files count as downloads.
	a.Sidecar = strings.HasSuffix(p.File, ".pom") || strings.HasSuffix(p.File, ".module")
	if p.Checksum == "" {
		s.serveArtifact(w, r, a)
		return
	}
	// A checksum is worked out from the file Pratique serves, so the two always agree. The file goes
	// through the same checks, and is fetched and pinned first if it hasn't been yet.
	a.Sidecar = true
	inner := r.Clone(r.Context())
	inner.Method = http.MethodGet
	for _, h := range []string{"Range", "If-Range", "If-Match", "If-None-Match", "If-Modified-Since", "If-Unmodified-Since"} {
		inner.Header.Del(h)
	}
	hw := &hashingWriter{h: mavenHash(p.Checksum), header: http.Header{}}
	s.serveArtifact(hw, inner, a)
	if hw.code != http.StatusOK {
		for k, v := range hw.header {
			w.Header()[k] = v
		}
		w.WriteHeader(hw.code)
		w.Write(hw.body.Bytes())
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	io.WriteString(w, hex.EncodeToString(hw.h.Sum(nil)))
}

// hashingWriter takes a response and keeps only its hash, or the body of an error to pass on.
type hashingWriter struct {
	h      hash.Hash
	header http.Header
	code   int
	body   bytes.Buffer
}

func (hw *hashingWriter) Header() http.Header { return hw.header }

func (hw *hashingWriter) WriteHeader(code int) {
	if hw.code == 0 {
		hw.code = code
	}
}

func (hw *hashingWriter) Write(b []byte) (int, error) {
	hw.WriteHeader(http.StatusOK)
	if hw.code == http.StatusOK {
		return hw.h.Write(b)
	}
	if hw.body.Len() < maxMavenSmallFile {
		hw.body.Write(b)
	}
	return len(b), nil
}

// mavenSignature passes a signature through. It proves nothing to Pratique, but a client that checks
// signatures needs it, and it can't harm one that doesn't. A held version's signature isn't fetched.
func (s *Server) mavenSignature(w http.ResponseWriter, r *http.Request, p mavenPath) {
	ctx := r.Context()
	p.File = strings.TrimSuffix(p.File, ".asc")
	a, err := s.mavenArtifact(ctx, p)
	if err != nil {
		s.metaError(w, err)
		return
	}
	pol, err := s.policyFor(ctx, "maven", a.Name)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	if v := pol.Check(a.Version, a.Published, a.Facts); !v.OK {
		http.Error(w, fmt.Sprintf("pratique: %s %s@%s: %s.%s %s", v.Status(), a.Name, a.Version, v.Reason, refusalAdvice(v.Rule), s.exceptionHint("maven", a.Name, a.Version)), http.StatusForbidden)
		return
	}
	u := a.UpstreamURL + ".asc"
	if p.Checksum != "" {
		u += "." + p.Checksum
	}
	body, ok, err := s.mavenSmallFile(ctx, u)
	if err != nil {
		s.metaError(w, err)
		return
	}
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write(body)
}

// mavenPortalRedirect allows the redirects the Gradle Plugin Portal makes: to its own file host, and to
// Maven Central for what it doesn't host itself. Only a redirect straight from the portal is allowed.
// ponytail: the hosts are hard-coded, so plugins fail with a 502 if Gradle moves its files.
func (s *Server) mavenPortalRedirect(to, from *url.URL) bool {
	p, err := url.Parse(s.conf().GradlePluginsUpstream)
	if err != nil || s.conf().GradlePluginsUpstream == "" || from.Scheme != p.Scheme || from.Host != p.Host {
		return false
	}
	return to.Scheme == "https" && to.User == nil && (to.Host == "plugins-artifacts.gradle.org" || to.Host == "repo.maven.apache.org")
}
