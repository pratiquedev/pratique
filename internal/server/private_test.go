package server

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestReservedNeverReachesUpstream(t *testing.T) {
	w := newWorld(t)
	for _, p := range []string{"/npm/@acme%2Fsecret", "/npm/@acme/secret/-/secret-1.0.0.tgz", "/npm/acme-core", "/pypi/simple/acme-core/", "/pypi/simple/Acme_Core/"} {
		if code, _ := w.get(p); code != 404 {
			t.Fatalf("%s: %d", p, code)
		}
	}
	if n := w.upstream.Load(); n != 0 {
		t.Fatalf("reserved names reached upstream %d times", n)
	}
}

func TestPrivateNPM(t *testing.T) {
	w := newWorld(t)
	w.s.cfg.AllowAnonymous = false
	w.s.cfg.ClientTokens = map[string]string{"reader": "reader-token-0123456789"}
	publisher := w.mintToken(w.adminBrowser(), url.Values{"name": {"ci"}, "publish": {"on"}, "expires_days": {"30"}})

	put := func(name, version, tok string, tarball []byte, integrity string) int {
		t.Helper()
		dist := map[string]string{}
		if integrity != "" {
			dist["integrity"] = integrity
		}
		b, _ := json.Marshal(map[string]any{
			"name": name, "dist-tags": map[string]string{"latest": version},
			"versions":     map[string]any{version: map[string]any{"name": name, "version": version, "dist": dist}},
			"_attachments": map[string]any{"x.tgz": map[string]string{"data": base64.StdEncoding.EncodeToString(tarball)}},
		})
		req, _ := http.NewRequest("PUT", w.front.URL+"/npm/"+strings.ReplaceAll(name, "/", "%2f"), bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	body := []byte("private tarball")
	if code := put("@acme/lib", "1.0.0", "reader-token-0123456789", body, ""); code != 403 {
		t.Fatalf("read token published: %d", code)
	}
	if code := put("lodash", "99.0.0", publisher, body, ""); code != 403 {
		t.Fatalf("shadowed a public name: %d", code)
	}
	if code := put("@acme/lib", "1.0.0", publisher, body, sri([]byte("other"))); code != 400 {
		t.Fatalf("wrong integrity accepted: %d", code)
	}
	if code := put("@acme/lib", "1.0.0", publisher, body, sri(body)); code != 201 {
		t.Fatalf("publish: %d", code)
	}
	if code := put("@acme/lib", "1.0.0", publisher, []byte("changed"), ""); code != 409 {
		t.Fatalf("republish: %d", code)
	}
	before := w.upstream.Load()
	auth := []string{"Authorization", "Bearer reader-token-0123456789"}
	code, doc := w.get("/npm/@acme%2Flib", auth...)
	if code != 200 || !strings.Contains(doc, sri(body)) || !strings.Contains(doc, "/npm/@acme/lib/-/lib-1.0.0.tgz") {
		t.Fatalf("private metadata: %d %s", code, doc)
	}
	if code, got := w.get("/npm/@acme/lib/-/lib-1.0.0.tgz", auth...); code != 200 || got != string(body) {
		t.Fatalf("private tarball: %d %q", code, got)
	}
	if n := w.upstream.Load(); n != before {
		t.Fatalf("private package reached upstream %d times", n-before)
	}
	// A name stays private if its pattern is later removed, so it can't fall through to upstream.
	w.s.cfg.Reserved = nil
	if code, _ := w.get("/npm/@acme%2Flib", auth...); code != 200 {
		t.Fatalf("name fell out of private: %d", code)
	}
	if n := w.upstream.Load(); n != before {
		t.Fatal("published name reached upstream after its pattern was removed")
	}
	if code, page := w.page(w.adminBrowser(), "/packages"); code != 200 || !strings.Contains(page, "@acme/lib") {
		t.Fatalf("private package missing from the list: %d", code)
	}
	if code, page := w.page(w.adminBrowser(), "/packages/npm/@acme/lib"); code != 200 || !strings.Contains(page, "Private package published by") {
		t.Fatalf("private package page: %d", code)
	}
}

func TestPrivatePyPI(t *testing.T) {
	w := newWorld(t)
	publisher := w.mintToken(w.adminBrowser(), url.Values{"name": {"ci"}, "publish": {"on"}, "expires_days": {"30"}})
	reader := w.mintToken(w.adminBrowser(), url.Values{"name": {"dev"}, "expires_days": {"30"}})
	upload := w.pypiUpload
	wheel := []byte("wheel bytes")
	file := "acme_core-1.0.0-py3-none-any.whl"
	if code := upload(reader, "acme-core", "1.0.0", file, wheel, hexsum(wheel)); code != 403 {
		t.Fatalf("read token uploaded: %d", code)
	}
	if code := upload(publisher, "requests", "9.0.0", "requests-9.0.0-py3-none-any.whl", wheel, hexsum(wheel)); code != 403 {
		t.Fatalf("shadowed a public name: %d", code)
	}
	if code := upload(publisher, "acme-core", "1.0.0", "evil-1.0.0-py3-none-any.whl", wheel, hexsum(wheel)); code != 400 {
		t.Fatalf("filename for another project: %d", code)
	}
	if code := upload(publisher, "acme-core", "1.0.0", file, wheel, "deadbeef"); code != 400 {
		t.Fatalf("wrong digest: %d", code)
	}
	if code := upload(publisher, "Acme_Core", "1.0.0", file, wheel, hexsum(wheel)); code != 200 {
		t.Fatalf("upload: %d", code)
	}
	if code := upload(publisher, "acme-core", "1.0.0", file, []byte("changed"), ""); code != 409 {
		t.Fatalf("re-upload: %d", code)
	}
	code, body := w.get("/pypi/simple/acme-core/", "Accept", pypiJSON)
	var doc pypiDoc
	json.Unmarshal([]byte(body), &doc)
	if code != 200 || len(doc.Files) != 1 || doc.Files[0].Hashes["sha256"] != hexsum(wheel) || doc.Files[0].RequiresPy != ">=3.9" {
		t.Fatalf("private index: %d %s", code, body)
	}
	if code, got := w.get("/pypi/files/acme-core/" + file); code != 200 || got != string(wheel) {
		t.Fatalf("private file: %d", code)
	}
	if code, html := w.get("/pypi/simple/acme-core/", "Accept", "text/html"); code != 200 || !strings.Contains(html, file) {
		t.Fatalf("private html index: %d", code)
	}
	if n := w.upstream.Load(); n != 0 {
		t.Fatalf("private package reached upstream %d times", n)
	}
}

func TestAuditRemovesPrivateNames(t *testing.T) {
	w := newWorld(t)
	var got string
	up := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = string(b)
		io.WriteString(rw, `{"lodash":[{"id":1}]}`)
	}))
	defer up.Close()
	w.s.cfg.NPMUpstream = up.URL
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	io.WriteString(zw, `{"lodash":["4.17.15"],"@acme/secret":["1.0.0"],"acme-core":["2.0.0"]}`)
	zw.Close()
	req, _ := http.NewRequest("POST", w.front.URL+"/npm/-/npm/v1/security/advisories/bulk", &gz)
	req.Header.Set("Content-Encoding", "gzip")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(body), "lodash") {
		t.Fatalf("audit: %d %s", resp.StatusCode, body)
	}
	if strings.Contains(got, "acme") || !strings.Contains(got, "lodash") {
		t.Fatalf("forwarded body: %s", got)
	}
}

func TestReservedNameNeverLeavesThroughARequest(t *testing.T) {
	w := newWorld(t)
	w.s.cfg.Allowed = []string{"@example.com"}
	viewer := w.sessionFor("dev@example.com")
	if code, _, _ := w.form(viewer, "/requests", url.Values{"eco": {"npm"}, "name": {"acme-secret"}, "version": {"1.0.0"}, "reason": {"project Falcon"}}); code != 400 {
		t.Fatalf("request: %d", code)
	}
	var rows int
	w.s.db.QueryRow(`SELECT count(*) FROM requests`).Scan(&rows)
	if rows != 0 {
		t.Fatalf("%d requests stored", rows)
	}

	// Rows from before this fix, or from a name reserved later, don't leak either.
	for _, q := range []string{
		`INSERT INTO requests (eco, name, version, reason, requester, created_at, status) VALUES ('npm','acme-secret','1.0.0','project Falcon','dev@example.com',1,'pending')`,
		`INSERT INTO incidents (ts, kind, eco, name, version, detail) VALUES (1,'hash-changed','npm','acme-secret','1.0.0','x')`,
	} {
		if _, err := w.s.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if code, _ := w.page(w.adminBrowser(), "/requests"); code != 200 {
		t.Fatal(code)
	}
	if err := w.s.recheckPackage(t.Context(), "npm", "acme-secret"); err != nil {
		t.Fatal(err)
	}
	if n := w.upstream.Load(); n != 0 {
		t.Errorf("%d upstream requests", n)
	}
	var intel int
	w.s.db.QueryRow(`SELECT count(*) FROM intel`).Scan(&intel)
	if intel != 0 {
		t.Error("the name was sent to OSV")
	}
	if q := callOK(t, w.agent(w.agentToken(nil)), "list_triage_queue", map[string]any{}); strings.Contains(q, "acme-secret") || strings.Contains(q, "Falcon") {
		t.Errorf("queue: %s", q)
	}
}

func TestReservedPatternsDontFailOpen(t *testing.T) {
	for _, pat := range []string{"acme_*", "acme.*", "ACME-*"} {
		w := newWorld(t)
		w.s.cfg.Reserved = []string{pat}
		if code, _ := w.get("/pypi/simple/acme_core/"); code != 404 || w.upstream.Load() != 0 {
			t.Errorf("%q: %d, upstream %d", pat, code, w.upstream.Load())
		}
	}
	cleanConfigEnv(t)
	t.Setenv("PRATIQUE_LISTEN", "127.0.0.1:8484")
	t.Setenv("PRATIQUE_RESERVED", "[acme-*")
	if _, err := configFromEnv(); err == nil || !strings.Contains(err.Error(), "valid pattern") {
		t.Fatalf("got %v", err)
	}
}

func TestUploadPermissionIsCheckedBeforeReading(t *testing.T) {
	w := newWorld(t)
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	mw.WriteField(":action", "file_upload")
	mw.WriteField("name", "acme-x")
	part, _ := mw.CreateFormFile("content", "acme_x-1.0.tar.gz")
	part.Write(make([]byte, 64<<20))
	mw.Close()
	total := int64(buf.Len())
	body := &countingReader{r: &buf}
	req, _ := http.NewRequest("POST", w.front.URL+"/pypi/legacy/", body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.ContentLength = total
	resp, err := http.DefaultClient.Do(req)
	if err == nil {
		resp.Body.Close()
		if resp.StatusCode != 403 {
			t.Fatal(resp.StatusCode)
		}
	}
	if n := body.n.Load(); n >= total {
		t.Fatalf("read all %d bytes without permission", n)
	}
}

// Go reserved names cover the paths below them, as GOPRIVATE does.
func TestGoReservedCoversSubpaths(t *testing.T) {
	w := newWorld(t)
	w.s.cfg.Reserved = []string{"github.com/acme/*"}
	for path, want := range map[string]bool{
		"github.com/acme/repo":         true,
		"github.com/acme/repo/v2":      true,
		"github.com/acme/repo/sub/pkg": true,
		"github.com/acmecorp/repo":     false,
		"github.com/other/acme/repo":   false,
	} {
		got, err := w.s.isPrivate(t.Context(), "go", path)
		if err != nil || got != want {
			t.Errorf("%s: got %v, %v; want %v", path, got, err, want)
		}
	}
}

func (w *world) pypiUpload(tok, name, version, file string, content []byte, digest string) int {
	w.t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range map[string]string{":action": "file_upload", "name": name, "version": version, "sha256_digest": digest, "requires_python": ">=3.9"} {
		mw.WriteField(k, v)
	}
	fw, _ := mw.CreateFormFile("content", file)
	fw.Write(content)
	mw.Close()
	req, _ := http.NewRequest("POST", w.front.URL+"/pypi/legacy/", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.SetBasicAuth("__token__", tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		w.t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// A private name belongs to whoever published it first, an equivalent version spelling can't sit beside
// a published one, and a person's block applies to private packages too.
func TestPrivatePackageOwnershipVersionsAndBlocks(t *testing.T) {
	w := newWorld(t)
	first := w.mintToken(w.adminBrowser(), url.Values{"name": {"ci-a"}, "kind": {"bot"}, "publish": {"on"}, "expires_days": {"30"}})
	other := w.mintToken(w.adminBrowser(), url.Values{"name": {"ci-b"}, "kind": {"bot"}, "publish": {"on"}, "expires_days": {"30"}})
	wheel := []byte("wheel bytes")
	if code := w.pypiUpload(first, "acme-core", "1.0.0", "acme_core-1.0.0-py3-none-any.whl", wheel, hexsum(wheel)); code != 200 {
		t.Fatalf("first publish: %d", code)
	}
	if code := w.pypiUpload(other, "acme-core", "1.1.0", "acme_core-1.1.0-py3-none-any.whl", wheel, hexsum(wheel)); code != 403 {
		t.Fatalf("another owner's token published: %d", code)
	}
	if code := w.pypiUpload(first, "acme-core", "1.0", "acme_core-1.0-py3-none-any.whl", wheel, hexsum(wheel)); code != 409 {
		t.Fatalf("an equivalent version was published: %d", code)
	}
	if code := w.pypiUpload(first, "acme-core", "1.0.0", "acme_core-1.0.0.tar.gz", wheel, hexsum(wheel)); code != 200 {
		t.Fatalf("a second file for the same version: %d", code)
	}
	if code, _ := w.get("/pypi/files/acme-core/acme_core-1.0.0-py3-none-any.whl"); code != 200 {
		t.Fatalf("before the block: %d", code)
	}
	w.s.db.Exec(`INSERT INTO overrides (eco, name, version, action, reason, actor, created_at) VALUES ('pypi','acme-core','1.0.0','block','bad build','admin',0)`)
	if code, _ := w.get("/pypi/files/acme-core/acme_core-1.0.0-py3-none-any.whl"); code != 403 {
		t.Fatalf("a blocked private version was served: %d", code)
	}
}

// An admin can hand a private name on from its page, even with no project or build of that name.
func TestPrivatePackageOwnerCanBeChanged(t *testing.T) {
	w := newWorld(t)
	first := w.mintToken(w.adminBrowser(), url.Values{"name": {"ci-a"}, "kind": {"bot"}, "publish": {"on"}, "expires_days": {"30"}})
	other := w.mintToken(w.adminBrowser(), url.Values{"name": {"ci-b"}, "kind": {"bot"}, "publish": {"on"}, "expires_days": {"30"}})
	wheel := []byte("wheel bytes")
	if code := w.pypiUpload(first, "acme-core", "1.0.0", "acme_core-1.0.0-py3-none-any.whl", wheel, hexsum(wheel)); code != 200 {
		t.Fatalf("first publish: %d", code)
	}
	admin := w.adminBrowser()
	if _, page := w.page(admin, "/packages/pypi/acme-core?tab=policy"); !strings.Contains(page, "Only its owner can publish new versions") {
		t.Fatal("the private package page should show its owner")
	}
	code, _, resp := w.form(admin, "/ownership", url.Values{"name": {"acme-core"}, "eco": {"pypi"}, "team": {""}})
	if loc := resp.Header.Get("Location"); code != 303 || !strings.HasPrefix(loc, "/packages/pypi/acme-core?tab=policy") {
		t.Fatalf("change owner: %d to %q", code, loc)
	}
	if code := w.pypiUpload(other, "acme-core", "1.1.0", "acme_core-1.1.0-py3-none-any.whl", wheel, hexsum(wheel)); code != 200 {
		t.Fatalf("a freed name should be claimable: %d", code)
	}
}
