package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/pratiquedev/pratique/internal/policy"
)

const pypiJSON = "application/vnd.pypi.simple.v1+json"

var (
	pypiNameRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`)
)

type pypiFile struct {
	Filename     string            `json:"filename"`
	URL          string            `json:"url"`
	Hashes       map[string]string `json:"hashes"`
	RequiresPy   string            `json:"requires-python,omitempty"`
	Size         *int64            `json:"size,omitempty"`
	UploadTime   string            `json:"upload-time,omitempty"`
	Yanked       any               `json:"yanked,omitempty"`
	CoreMetadata any               `json:"core-metadata,omitempty"`
	DistInfo     any               `json:"dist-info-metadata,omitempty"`
	Provenance   any               `json:"provenance,omitempty"`
}

type pypiDoc struct {
	Name     string     `json:"name"`
	Files    []pypiFile `json:"files"`
	Versions []string   `json:"versions"`
}

func parsePyPI(body []byte) (*pypiDoc, error) {
	var d pypiDoc
	if err := json.Unmarshal(body, &d); err != nil {
		return nil, fmt.Errorf("parsing PyPI metadata: %w", err)
	}
	return &d, nil
}

func (f pypiFile) uploaded() time.Time {
	t, err := time.Parse(time.RFC3339, f.UploadTime)
	if err != nil {
		return time.Time{}
	}
	return t
}

// pypiVersion reads the version out of a filename, or returns "" when it can't, which policy
// treats as a refusal.
func pypiVersion(file string) string {
	if strings.HasSuffix(file, ".whl") || strings.HasSuffix(file, ".egg") {
		parts := strings.Split(file, "-")
		if len(parts) >= 3 {
			return strings.ToLower(parts[1])
		}
		return ""
	}
	for _, ext := range []string{".tar.gz", ".zip", ".tar.bz2", ".tgz", ".tar.xz"} {
		if base, ok := strings.CutSuffix(file, ext); ok {
			if i := strings.LastIndex(base, "-"); i > 0 {
				return strings.ToLower(base[i+1:])
			}
		}
	}
	return ""
}

// pypiInstallable leaves out old Windows and Linux installers, such as numpy-1.3.0.win32-py2.5.exe.
// pip and uv can't use them, so withholding one isn't a decision anyone needs to hear about.
func pypiInstallable(file string) bool {
	lower := strings.ToLower(file)
	for _, ext := range []string{".exe", ".msi", ".rpm", ".deb", ".dmg"} {
		if strings.HasSuffix(lower, ext) {
			return false
		}
	}
	return true
}

func (s *Server) handlePyPI(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/pypi/")
	if r.Method == http.MethodPost && strings.TrimSuffix(rest, "/") == "legacy" {
		s.pypiUpload(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "pratique: this method is not supported here", http.StatusMethodNotAllowed)
		return
	}
	if sub, ok := strings.CutPrefix(rest, "simple/"); ok {
		s.pypiProject(w, r, strings.TrimSuffix(sub, "/"))
		return
	}
	// Held files are listed under blocked/, so the address pip and uv print in their error says what
	// happened. It's served the same way, so a file cleared since the listing still downloads.
	if sub, ok := strings.CutPrefix(rest, "blocked/"); ok {
		rest = "files/" + sub
	}
	if sub, ok := strings.CutPrefix(rest, "files/"); ok {
		if name, file, ok := strings.Cut(sub, "/"); ok {
			s.pypiFileGet(w, r, name, file)
			return
		}
	}
	// files.pythonhosted.org/packages/<a>/<b>/<hash>/<file> is the address lockfiles record. It arrives here
	// when the network edge redirects that host to /pypi/. The project is in the file name, and the project's
	// listing then decides as usual, so a made-up path can't fetch anything the listing doesn't name.
	if sub, ok := strings.CutPrefix(rest, "packages/"); ok {
		file := sub[strings.LastIndex(sub, "/")+1:]
		if name := pypiFileName(strings.TrimSuffix(file, ".metadata")); name != "" {
			s.pypiFileGet(w, r, name, file)
			return
		}
	}
	http.NotFound(w, r)
}

// pypiPrivate reports whether a request was answered from private packages.
func (s *Server) pypiPrivate(w http.ResponseWriter, r *http.Request, rawName string, serve func(name string)) bool {
	if !pypiNameRe.MatchString(rawName) {
		return false // pypiLoad reports the invalid name
	}
	name := policy.NormalizePyPI(rawName)
	private, err := s.isPrivate(r.Context(), "pypi", name)
	if err != nil {
		s.unavailable(w, err)
		return true
	}
	if private {
		serve(name)
	}
	return private
}

func (s *Server) pypiLoad(w http.ResponseWriter, r *http.Request, rawName string) (string, *pypiDoc, bool) {
	if !pypiNameRe.MatchString(rawName) {
		http.Error(w, "pratique: invalid package name", http.StatusBadRequest)
		return "", nil, false
	}
	name := policy.NormalizePyPI(rawName)
	if s.reserved(name) {
		http.Error(w, "pratique: "+name+" is a reserved internal name and is never fetched upstream", http.StatusNotFound)
		return "", nil, false
	}
	release, err := s.metaGate(r.Context(), "pypi", name)
	if err != nil {
		s.metaError(w, err)
		return "", nil, false
	}
	defer release()
	doc, err := s.pypiLoadDoc(r.Context(), name)
	if err != nil {
		s.metaError(w, err)
		return "", nil, false
	}
	return name, doc, true
}

// pypiLoadDoc returns a project's metadata, with any file that appeared backdated moved to when it
// was first seen. It's per file, because a new wheel can be added to an old release.
func (s *Server) pypiLoadDoc(ctx context.Context, name string) (*pypiDoc, error) {
	body, err := s.fetchMeta(ctx, "pypi", name)
	if err != nil {
		return nil, err
	}
	doc, err := parsePyPI(body)
	if err != nil {
		return nil, err
	}
	dates := make(map[string]time.Time, len(doc.Files))
	for _, f := range doc.Files {
		if pypiInstallable(f.Filename) {
			dates[f.Filename] = f.uploaded()
		}
	}
	moved, err := s.firstSeen(ctx, "pypi", name, dates)
	if err != nil {
		return nil, err
	}
	for i := range doc.Files {
		if t, ok := moved[doc.Files[i].Filename]; ok {
			doc.Files[i].UploadTime = t.UTC().Format(time.RFC3339)
		}
	}
	return doc, nil
}

func (s *Server) pypiProject(w http.ResponseWriter, r *http.Request, rawName string) {
	ctx := r.Context()
	if s.pypiPrivate(w, r, rawName, func(name string) { s.pypiPrivateProject(w, r, name) }) {
		return
	}
	name, doc, ok := s.pypiLoad(w, r, rawName)
	if !ok {
		return
	}
	pol, err := s.policyFor(ctx, "pypi", name)
	if err != nil {
		s.unavailable(w, err)
		return
	}

	facts := pypiFacts(doc, s.pypiLicense(ctx, name, pol.Rules["license"].Param), s.now())
	kept := []pypiFile{}
	versions := map[string]bool{}
	withheld := 0
	var held []pypiFile
	published := map[string]time.Time{}
	var newest string
	var newestAt time.Time
	var newestVerdict policy.Verdict
	var newestOffered time.Time
	for _, f := range doc.Files {
		if !pypiInstallable(f.Filename) {
			continue
		}
		ver := pypiVersion(f.Filename)
		// Evaluated per file: a new wheel added to an old release gets its own quarantine.
		v := pol.Check(ver, f.uploaded(), facts[ver])
		if ver != "" && f.uploaded().After(published[ver]) {
			published[ver] = f.uploaded()
		}
		if !v.OK || f.Hashes["sha256"] == "" {
			if v.OK {
				v = policy.Verdict{Rule: "no-hash", Reason: "the registry declares no sha256 for this file"}
			}
			withheld++
			if newest == "" || f.uploaded().After(newestAt) {
				newest, newestAt, newestVerdict = ver, f.uploaded(), v
			}
			// Listed as yanked rather than left out, so pip and uv explain an exact pin instead of saying
			// the version doesn't exist. Neither installs a yanked file unless it's pinned exactly, and the
			// download is refused anyway. Without metadata links, they fetch the file and see that refusal.
			if f.Hashes["sha256"] != "" {
				f.URL = s.cfg.PublicURL + "/pypi/blocked/" + name + "/" + url.PathEscape(f.Filename)
				f.Yanked, f.CoreMetadata, f.DistInfo = s.listingNote(v, "pypi", name, ver), nil, nil
				held = append(held, f)
				versions[ver] = true
			}
			continue
		}
		f.URL = s.cfg.PublicURL + "/pypi/files/" + name + "/" + url.PathEscape(f.Filename)
		kept = append(kept, f)
		versions[ver] = true
		if f.uploaded().After(newestOffered) {
			newestOffered = f.uploaded()
		}
	}

	s.queueProvenance(ctx, "pypi", name, published)
	if withheld > 0 && policy.WorthLogging(newestVerdict, newestAt, newestOffered) {
		s.logEventOnce(ctx, event{
			Actor: actorOf(r), IP: s.clientIP(r), Eco: "pypi", Name: name, Version: newest,
			Action: newestVerdict.Status(), Rule: newestVerdict.Rule,
			Detail: fmt.Sprintf("%d of %s withheld from metadata. Newest: %s", withheld, plural(len(doc.Files), "file"), newestVerdict.Reason),
		})
	}
	if len(kept) == 0 && withheld > 0 {
		http.Error(w, fmt.Sprintf("pratique: no file of %s is cleared. %s. %s", name, newestVerdict.Reason, s.exceptionHint("pypi", name, "")), http.StatusForbidden)
		return
	}

	kept = append(kept, held...)
	vers := []string{}
	for _, v := range doc.Versions {
		if versions[strings.ToLower(v)] {
			vers = append(vers, v)
		}
	}
	s.pypiRespond(w, r, name, kept, vers)
}

func (s *Server) pypiRespond(w http.ResponseWriter, r *http.Request, name string, files []pypiFile, versions []string) {
	if strings.Contains(r.Header.Get("Accept"), pypiJSON) {
		serveBytes(w, r, map[string]any{
			"meta": map[string]string{"api-version": "1.1"},
			"name": name, "files": files, "versions": versions,
		}, pypiJSON)
		return
	}
	var buf bytes.Buffer
	if err := pypiHTML.Execute(&buf, map[string]any{"Name": name, "Files": files}); err != nil {
		s.unavailable(w, err)
		return
	}
	serveRaw(w, r, buf.Bytes(), "text/html; charset=utf-8")
}

func metadataSHA(v any) string {
	if m, ok := v.(map[string]any); ok {
		if h, ok := m["sha256"].(string); ok {
			return h
		}
	}
	return ""
}

func yankedReason(v any) (string, bool) {
	switch t := v.(type) {
	case bool:
		return "", t
	case string:
		return t, true
	}
	return "", false
}

var pypiHTML = template.Must(template.New("simple").Funcs(template.FuncMap{
	"metasha": func(f pypiFile) string {
		if h := metadataSHA(f.CoreMetadata); h != "" {
			return h
		}
		return metadataSHA(f.DistInfo)
	},
	"yanked":       func(f pypiFile) bool { _, y := yankedReason(f.Yanked); return y },
	"yankedReason": func(f pypiFile) string { r, _ := yankedReason(f.Yanked); return r },
}).Parse(`<!DOCTYPE html>
<html><head><meta name="pypi:repository-version" content="1.1"><title>{{.Name}}</title></head><body>
{{range .Files}}<a href="{{.URL}}#sha256={{index .Hashes "sha256"}}"{{with .RequiresPy}} data-requires-python="{{.}}"{{end}}{{with metasha .}} data-core-metadata="sha256={{.}}" data-dist-info-metadata="sha256={{.}}"{{end}}{{if yanked .}} data-yanked="{{yankedReason .}}"{{end}}>{{.Filename}}</a><br>
{{end}}</body></html>
`))

// pypiFileGet serves a distribution, or its PEP 658 metadata when the path ends in ".metadata".
// Both use the parent file's policy result, so metadata can't reveal a withheld release.
func (s *Server) pypiFileGet(w http.ResponseWriter, r *http.Request, rawName, file string) {
	if s.pypiPrivate(w, r, rawName, func(name string) { s.privateFile(w, r, "pypi", name, file) }) {
		return
	}
	name, doc, ok := s.pypiLoad(w, r, rawName)
	if !ok {
		return
	}
	dist, sidecar := strings.CutSuffix(file, ".metadata")
	pol, err := s.policyFor(r.Context(), "pypi", name)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	facts := pypiFacts(doc, s.pypiLicense(r.Context(), name, pol.Rules["license"].Param), s.now())
	for _, f := range doc.Files {
		if f.Filename != dist {
			continue
		}
		a := artifactReq{
			Eco: "pypi", Name: name, Version: pypiVersion(f.Filename), File: file,
			UpstreamURL: f.URL, Published: f.uploaded(), Sidecar: sidecar, Facts: facts[pypiVersion(f.Filename)],
		}
		if sidecar {
			h := metadataSHA(f.CoreMetadata)
			if h == "" {
				h = metadataSHA(f.DistInfo)
			}
			if h == "" {
				http.NotFound(w, r) // clients fall back to the full file
				return
			}
			a.UpstreamURL += ".metadata"
			a.Declared = "sha256-" + h
		} else if h := f.Hashes["sha256"]; h != "" {
			a.Declared = "sha256-" + h
		}
		s.serveArtifact(w, r, a)
		return
	}
	http.Error(w, "pratique: "+name+" has no published file named "+file, http.StatusNotFound)
}
