package server

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var (
	clock   = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	oldTime = clock.Add(-60 * 24 * time.Hour).Format(time.RFC3339)
	newTime = clock.Add(-24 * time.Hour).Format(time.RFC3339)
)

// world is a fake npm, PyPI and OSV behind a real Pratique server.
type world struct {
	t        *testing.T
	s        *Server
	front    *httptest.Server
	up       *httptest.Server
	files    map[string][]byte
	docs     map[string]string
	osv      map[string]string
	osvDown  atomic.Bool
	upstream atomic.Int64
}

func sri(b []byte) string {
	h := sha512.Sum512(b)
	return "sha512-" + base64.StdEncoding.EncodeToString(h[:])
}

func hexsum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func newWorld(t *testing.T) *world {
	w := &world{t: t, files: map[string][]byte{}, docs: map[string]string{}, osv: map[string]string{}}
	w.up = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/query" {
			if w.osvDown.Load() {
				http.Error(rw, "down", 500)
				return
			}
			var q struct {
				Package struct{ Name string } `json:"package"`
			}
			json.NewDecoder(r.Body).Decode(&q)
			b, ok := w.osv[q.Package.Name]
			if !ok {
				b = `{}`
			}
			io.WriteString(rw, b)
			return
		}
		w.upstream.Add(1)
		if d, ok := w.docs[r.URL.EscapedPath()]; ok {
			io.WriteString(rw, d)
			return
		}
		if f, ok := w.files[r.URL.Path]; ok {
			rw.Write(f)
			return
		}
		http.NotFound(rw, r)
	}))
	t.Cleanup(w.up.Close)
	cfg := Config{
		DataDir: t.TempDir(), Quarantine: 7 * 24 * time.Hour, Reserved: []string{"@acme/*", "acme-*"},
		AdminToken: "admin-token-0123456789", ClientTokens: map[string]string{}, AllowAnonymous: true,
		GoProxy: w.up.URL, GoSumDB: w.up.URL, NPMUpstream: w.up.URL, PyPIUpstream: w.up.URL, PyPIFiles: w.up.URL, OSVURL: w.up.URL,
		OSVFeedURL: w.up.URL, PackagistURL: w.up.URL, PackagistAPI: w.up.URL,
	}
	applyTestBackends(t, &cfg)
	s, err := newServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s.blockedMaxAge = 0 // tests change things and look straight away
	t.Cleanup(func() { s.db.Close() })
	s.now = func() time.Time { return clock }
	w.s = s
	w.front = httptest.NewServer(s.routes())
	s.cfg.PublicURL = w.front.URL
	t.Cleanup(w.front.Close)
	return w
}

// addNPM publishes versions as "version=rfc3339". Scoped names are stored the way clients ask.
func (w *world) addNPM(name string, latest string, versions map[string]string) {
	vs, times := map[string]any{}, map[string]string{"created": oldTime, "modified": newTime}
	base := name[strings.LastIndex(name, "/")+1:]
	for v, ts := range versions {
		file := fmt.Sprintf("/%s/-/%s-%s.tgz", name, base, v)
		body := []byte("tarball " + name + v)
		w.files[file] = body
		vs[v] = map[string]any{"name": name, "version": v, "readme": "drop me",
			"dependencies": map[string]string{"x": "1"},
			"dist":         map[string]string{"tarball": w.up.URL + file, "integrity": sri(body)}}
		times[v] = ts
	}
	b, _ := json.Marshal(map[string]any{"name": name, "dist-tags": map[string]string{"latest": latest}, "versions": vs, "time": times, "readme": "big"})
	w.docs["/"+strings.ReplaceAll(name, "/", "%2F")] = string(b)
}

func (w *world) get(path string, hdr ...string) (int, string) {
	w.t.Helper()
	req, _ := http.NewRequest("GET", w.front.URL+path, nil)
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		w.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func (w *world) packument(name string) map[string]any {
	w.t.Helper()
	code, body := w.get("/npm/"+url.PathEscape(name), "Accept", "application/vnd.npm.install-v1+json")
	if code != 200 {
		w.t.Fatalf("packument %s: %d %s", name, code, body)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		w.t.Fatal(err)
	}
	return out
}

func (w *world) events(action string) int {
	var n int
	w.s.db.QueryRow(`SELECT count(*) FROM events WHERE action=?`, action).Scan(&n)
	return n
}

func (w *world) incidents(kind string) int {
	var n int
	w.s.db.QueryRow(`SELECT count(*) FROM incidents WHERE kind=?`, kind).Scan(&n)
	return n
}

func TestNPMQuarantineRepointsLatestAndHardStops(t *testing.T) {
	w := newWorld(t)
	w.addNPM("demo", "2.0.0", map[string]string{"1.0.0": oldTime, "1.1.0": oldTime, "2.0.0": newTime})

	doc := w.packument("demo")
	if got := doc["dist-tags"].(map[string]any)["latest"]; got != "1.1.0" {
		t.Fatalf("latest = %v, want 1.1.0", got)
	}
	vs := doc["versions"].(map[string]any)
	if _, ok := vs["2.0.0"]; ok {
		t.Fatal("held version leaked into metadata")
	}
	v := vs["1.1.0"].(map[string]any)
	if _, ok := v["readme"]; ok {
		t.Fatal("abbreviated metadata kept readme")
	}
	tarball := v["dist"].(map[string]any)["tarball"].(string)
	if !strings.HasPrefix(tarball, w.front.URL+"/npm/demo/-/") {
		t.Fatalf("tarball not rewritten: %s", tarball)
	}

	if code, body := w.get("/npm/demo/-/demo-1.1.0.tgz"); code != 200 || body != "tarball demo1.1.0" {
		t.Fatalf("cleared download: %d %q", code, body)
	}
	// A lockfile pointing straight at the held version must still be refused.
	code, body := w.get("/npm/demo/-/demo-2.0.0.tgz")
	if code != 403 || !strings.Contains(body, "quarantine") {
		t.Fatalf("held download: %d %q", code, body)
	}
	if w.events("cleared") != 1 || w.events("held") != 2 {
		t.Fatalf("audit: cleared=%d held=%d", w.events("cleared"), w.events("held"))
	}
	// Once the window passes the version clears, without any new upstream data.
	w.s.now = func() time.Time { return clock.Add(8 * 24 * time.Hour) }
	if code, _ := w.get("/npm/demo/-/demo-2.0.0.tgz"); code != 200 {
		t.Fatalf("after quarantine: %d", code)
	}
}

func TestNPMScopedAndAllBlocked(t *testing.T) {
	w := newWorld(t)
	w.addNPM("@scope/pkg", "1.0.0", map[string]string{"1.0.0": oldTime})
	w.addNPM("fresh", "1.0.0", map[string]string{"1.0.0": newTime})
	if doc := w.packument("@scope/pkg"); doc["name"] != "@scope/pkg" {
		t.Fatalf("scoped: %v", doc["name"])
	}
	if code, _ := w.get("/npm/@scope/pkg/-/pkg-1.0.0.tgz"); code != 200 {
		t.Fatalf("scoped tarball: %d", code)
	}
	code, body := w.get("/npm/fresh")
	if code != 403 || !strings.Contains(body, "no version of fresh is cleared") {
		t.Fatalf("all blocked: %d %s", code, body)
	}
}

func TestMalwareAndOverrideOrder(t *testing.T) {
	w := newWorld(t)
	w.addNPM("hijacked", "5.6.1", map[string]string{"5.6.0": oldTime, "5.6.1": oldTime})
	w.osv["hijacked"] = `{"vulns":[{"id":"MAL-1","affected":[{"package":{"name":"hijacked","ecosystem":"npm"},"versions":["5.6.1"]}]}]}`

	if got := w.packument("hijacked")["dist-tags"].(map[string]any)["latest"]; got != "5.6.0" {
		t.Fatalf("latest = %v", got)
	}
	if code, body := w.get("/npm/hijacked/-/hijacked-5.6.1.tgz"); code != 403 || !strings.Contains(body, "MAL-1") {
		t.Fatalf("malware download: %d %s", code, body)
	}
	set := func(version, action string) {
		_, err := w.s.db.Exec(`INSERT INTO overrides (eco, name, version, action, reason, actor, created_at) VALUES ('npm','hijacked',?,?,'test','admin',0)
			 ON CONFLICT (eco, name, version) DO UPDATE SET action=excluded.action`, version, action)
		if err != nil {
			t.Fatal(err)
		}
	}
	set("*", "allow")
	if code, _ := w.get("/npm/hijacked/-/hijacked-5.6.1.tgz"); code != 403 {
		t.Fatalf("wildcard allow bypassed malware: %d", code)
	}
	set("5.6.1", "allow")
	if code, _ := w.get("/npm/hijacked/-/hijacked-5.6.1.tgz"); code != 200 {
		t.Fatalf("exact allow: %d", code)
	}
	set("*", "block")
	if code, _ := w.get("/npm/hijacked/-/hijacked-5.6.0.tgz"); code != 403 {
		t.Fatalf("package block: %d", code)
	}
}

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

func TestFailClosedCases(t *testing.T) {
	w := newWorld(t)
	w.addNPM("nodate", "1.0.0", map[string]string{"1.0.0": "garbage"})
	if code, _ := w.get("/npm/nodate"); code != 403 {
		t.Fatalf("no publish time: %d", code)
	}
	w.addNPM("thing", "1.0.0", map[string]string{"1.0.0": oldTime})
	w.osvDown.Store(true)
	if code, _ := w.get("/npm/thing"); code != 503 {
		t.Fatalf("OSV down with no cached data: %d", code)
	}
	w.osvDown.Store(false)
	w.packument("thing") // caches threat data
	w.osvDown.Store(true)
	w.s.now = func() time.Time { return clock.Add(2 * time.Hour) }
	if code, _ := w.get("/npm/thing"); code != 200 {
		t.Fatalf("OSV down with stale data: %d", code)
	}
}

func TestHashProtections(t *testing.T) {
	w := newWorld(t)
	w.addNPM("tampered", "1.0.0", map[string]string{"1.0.0": oldTime})
	w.files["/tampered/-/tampered-1.0.0.tgz"] = []byte("swapped in transit")
	if code, _ := w.get("/npm/tampered/-/tampered-1.0.0.tgz"); code != 403 {
		t.Fatalf("hash mismatch: %d", code)
	}
	if w.incidents("hash-mismatch") != 1 {
		t.Fatal("no hash-mismatch incident")
	}

	w.addNPM("repub", "1.0.0", map[string]string{"1.0.0": oldTime})
	if code, _ := w.get("/npm/repub/-/repub-1.0.0.tgz"); code != 200 {
		t.Fatalf("first pull: %d", code)
	}
	// Upstream republishes different bytes under the same version, with a matching hash.
	doc := strings.ReplaceAll(w.docs["/repub"], sri([]byte("tarball repub1.0.0")), sri([]byte("evil")))
	w.docs["/repub"] = doc
	w.files["/repub/-/repub-1.0.0.tgz"] = []byte("evil")
	w.s.now = func() time.Time { return clock.Add(time.Hour) }
	if code, _ := w.get("/npm/repub/-/repub-1.0.0.tgz"); code != 403 {
		t.Fatalf("hash changed: %d", code)
	}
	if w.incidents("hash-changed") != 1 {
		t.Fatal("no hash-changed incident")
	}
}

func TestMetadataCannotChooseHost(t *testing.T) {
	w := newWorld(t)
	var hits atomic.Int64
	evil := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer evil.Close()
	body := []byte("x")
	w.docs["/ssrf"] = fmt.Sprintf(`{"name":"ssrf","dist-tags":{"latest":"1.0.0"},"time":{"1.0.0":%q},"versions":{"1.0.0":{"name":"ssrf","version":"1.0.0","dist":{"tarball":%q,"integrity":%q}}}}`,
		oldTime, evil.URL+"/ssrf-1.0.0.tgz", sri(body))
	if code, _ := w.get("/npm/ssrf/-/ssrf-1.0.0.tgz"); code != 403 {
		t.Fatalf("foreign host: %d", code)
	}
	if hits.Load() != 0 {
		t.Fatal("Pratique contacted a host chosen by metadata")
	}
}

func TestPyPI(t *testing.T) {
	w := newWorld(t)
	oldWheel, newWheel, addedLate := []byte("old wheel"), []byte("new wheel"), []byte("late wheel")
	sidecar := []byte("Metadata-Version: 2.1")
	w.files["/f/my_pkg-1.0.0-py3-none-any.whl"] = oldWheel
	w.files["/f/my_pkg-1.0.0-py3-none-any.whl.metadata"] = sidecar
	w.files["/f/my_pkg-2.0.0-py3-none-any.whl"] = newWheel
	w.files["/f/my_pkg-1.0.0-cp313-none-any.whl"] = addedLate
	f := func(name, up string, body []byte, extra string) string {
		return fmt.Sprintf(`{"filename":%q,"url":%q,"hashes":{"sha256":%q},"upload-time":%q%s}`, name, w.up.URL+"/f/"+name, hexsum(body), up, extra)
	}
	w.docs["/simple/my-pkg/"] = `{"name":"my-pkg","versions":["1.0.0","2.0.0"],"files":[` +
		f("my_pkg-1.0.0-py3-none-any.whl", oldTime, oldWheel, fmt.Sprintf(`,"core-metadata":{"sha256":%q},"requires-python":">=3.9"`, hexsum(sidecar))) + "," +
		f("my_pkg-2.0.0-py3-none-any.whl", newTime, newWheel, "") + "," +
		f("my_pkg-1.0.0-cp313-none-any.whl", newTime, addedLate, "") + `]}`

	code, body := w.get("/pypi/simple/My_Pkg/", "Accept", pypiJSON)
	if code != 200 {
		t.Fatalf("json: %d %s", code, body)
	}
	var doc pypiDoc
	json.Unmarshal([]byte(body), &doc)
	if len(doc.Files) != 1 || doc.Files[0].Filename != "my_pkg-1.0.0-py3-none-any.whl" {
		t.Fatalf("a held file leaked, including the wheel added late to an old release: %+v", doc.Files)
	}
	if !strings.HasPrefix(doc.Files[0].URL, w.front.URL+"/pypi/files/my-pkg/") {
		t.Fatalf("url not rewritten: %s", doc.Files[0].URL)
	}

	code, html := w.get("/pypi/simple/my-pkg/", "Accept", "text/html")
	for _, want := range []string{"#sha256=" + hexsum(oldWheel), `data-requires-python="&gt;=3.9"`, `data-core-metadata="sha256=` + hexsum(sidecar)} {
		if code != 200 || !strings.Contains(html, want) {
			t.Fatalf("html missing %q: %d\n%s", want, code, html)
		}
	}
	if code, b := w.get("/pypi/files/my-pkg/my_pkg-1.0.0-py3-none-any.whl.metadata"); code != 200 || b != string(sidecar) {
		t.Fatalf("sidecar: %d %q", code, b)
	}
	if code, _ := w.get("/pypi/files/my-pkg/my_pkg-1.0.0-py3-none-any.whl"); code != 200 {
		t.Fatalf("wheel: %d", code)
	}
	if code, _ := w.get("/pypi/files/my-pkg/my_pkg-2.0.0-py3-none-any.whl"); code != 403 {
		t.Fatalf("held wheel: %d", code)
	}
	if code, _ := w.get("/pypi/files/my-pkg/my_pkg-1.0.0-cp313-none-any.whl"); code != 403 {
		t.Fatalf("late wheel: %d", code)
	}
}

func TestRecheckOpensIncidentForPulledPackage(t *testing.T) {
	w := newWorld(t)
	w.addNPM("sleeper", "1.0.0", map[string]string{"1.0.0": oldTime})
	if code, _ := w.get("/npm/sleeper/-/sleeper-1.0.0.tgz"); code != 200 {
		t.Fatalf("pull: %d", code)
	}
	w.osv["sleeper"] = `{"vulns":[{"id":"MAL-9","affected":[{"package":{"name":"sleeper","ecosystem":"npm"},"versions":["1.0.0"]}]}]}`
	if err := w.s.recheck(t.Context()); err != nil {
		t.Fatal(err)
	}
	if w.incidents("malware-after-pull") != 1 {
		t.Fatal("no incident")
	}
	if code, _ := w.get("/npm/sleeper/-/sleeper-1.0.0.tgz"); code != 403 {
		t.Fatalf("cached copy still served: %d", code)
	}
}

func TestAuthAndUI(t *testing.T) {
	w := newWorld(t)
	w.addNPM("demo", "2.0.0", map[string]string{"1.0.0": oldTime, "2.0.0": newTime})
	w.packument("demo")
	w.get("/npm/demo/-/demo-1.0.0.tgz")

	admin := func(method, path string, form url.Values, hdr ...string) (int, string) {
		req, _ := http.NewRequest(method, w.front.URL+path, strings.NewReader(form.Encode()))
		req.SetBasicAuth("x", w.s.cfg.AdminToken)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	for _, p := range []string{"/", "/packages", "/packages/npm/demo", "/activity", "/activity?status=held", "/activity?status=admin", "/incidents", "/requests", "/tokens", "/settings", "/connect"} {
		if code, body := admin("GET", p, nil); code != 200 {
			t.Fatalf("%s: %d\n%s", p, code, body)
		}
	}
	if code, _ := w.get("/assets/style.css"); code != 200 {
		t.Fatalf("login page styles must load before sign-in: %d", code)
	}
	if code, _ := w.get("/login"); code != 200 {
		t.Fatalf("login page: %d", code)
	}
	form := url.Values{"eco": {"npm"}, "name": {"demo"}, "version": {"2.0.0"}, "action": {"allow"}, "reason": {"urgent fix"}}
	if code, _ := admin("POST", "/overrides", form, "Sec-Fetch-Site", "cross-site"); code != 403 {
		t.Fatalf("cross-site POST: %d", code)
	}
	form.Del("reason")
	if code, _ := admin("POST", "/overrides", form); code != 400 {
		t.Fatalf("missing reason: %d", code)
	}
	form.Set("reason", "urgent fix")
	if code, _ := admin("POST", "/overrides", form); code != 303 {
		t.Fatalf("set override: %d", code)
	}
	if code, _ := w.get("/npm/demo/-/demo-2.0.0.tgz"); code != 200 {
		t.Fatalf("override not applied: %d", code)
	}

	w.s.cfg.AllowAnonymous = false
	w.s.cfg.ClientTokens = map[string]string{"ci": "ci-token-0123456789"}
	if code, _ := w.get("/npm/demo"); code != 401 {
		t.Fatalf("no client token: %d", code)
	}
	if code, _ := w.get("/npm/demo", "Authorization", "Bearer ci-token-0123456789"); code != 200 {
		t.Fatalf("client token: %d", code)
	}
}

func TestConfigFromEnv(t *testing.T) {
	clear := func() {
		for _, k := range []string{"PRATIQUE_LISTEN", "PRATIQUE_PUBLIC_URL", "PRATIQUE_CLIENT_TOKENS", "PRATIQUE_ADMIN_TOKEN", "PRATIQUE_OIDC_ISSUER", "PRATIQUE_OIDC_CLIENT_ID", "PRATIQUE_OIDC_CLIENT_SECRET", "PRATIQUE_OIDC_ALLOWED", "PRATIQUE_QUARANTINE"} {
			t.Setenv(k, "")
		}
	}
	clear()
	c, err := configFromEnv()
	if err != nil || !c.AllowAnonymous || c.PublicURL != "http://127.0.0.1:8484" {
		t.Fatalf("loopback defaults: %+v %v", c, err)
	}
	t.Setenv("PRATIQUE_LISTEN", "0.0.0.0:8484")
	if _, err := configFromEnv(); err == nil {
		t.Fatal("non-loopback without a public URL must fail")
	}
	t.Setenv("PRATIQUE_PUBLIC_URL", "https://pratique.example.com/")
	c, err = configFromEnv()
	if err != nil || c.AllowAnonymous || c.PublicURL != "https://pratique.example.com" {
		t.Fatalf("non-loopback must require tokens: %+v %v", c, err)
	}
	clear()
	t.Setenv("PRATIQUE_CLIENT_TOKENS", "ci:ci-token-0123456789")
	if c, err := configFromEnv(); err != nil || c.AllowAnonymous {
		t.Fatalf("configured tokens must disable anonymous access: %v", err)
	}
	clear()
	t.Setenv("PRATIQUE_ADMIN_TOKEN", "short")
	if _, err := configFromEnv(); err == nil {
		t.Fatal("short admin token accepted")
	}
	clear()
	t.Setenv("PRATIQUE_OIDC_ISSUER", "https://idp.example.com")
	t.Setenv("PRATIQUE_OIDC_CLIENT_ID", "x")
	t.Setenv("PRATIQUE_OIDC_CLIENT_SECRET", "y")
	if _, err := configFromEnv(); err == nil {
		t.Fatal("SSO without an allow list would admit anyone at the provider")
	}
	clear()
	t.Setenv("PRATIQUE_QUARANTINE", "9000h")
	if _, err := configFromEnv(); err == nil {
		t.Fatal("quarantine over a year accepted")
	}
}

// These records mirror real OSV data, including the shapes that caused wrong answers.
func TestMalwareEntryFromRealShapes(t *testing.T) {
	cases := []struct {
		name, record string
		yes, no      []string
		notMalware   bool
	}{
		{name: "chalk: exact versions only",
			record: `{"id":"MAL-2025-46969","affected":[{"package":{"name":"p","ecosystem":"npm"},"versions":["5.6.1"]}]}`,
			yes:    []string{"5.6.1"}, no: []string{"5.6.0", "5.6.2"}},
		{name: "num2words: a block with only a closed range must not cover the package",
			record: `{"id":"GHSA-x","aliases":["MAL-2025-6794"],"affected":[
				{"package":{"name":"p","ecosystem":"npm"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0.5.15"},{"last_affected":"0.5.16"}]}]},
				{"package":{"name":"p","ecosystem":"npm"},"versions":["0.5.15"]}]}`,
			yes: []string{"0.5.15", "0.5.16"}, no: []string{"0.5.14", "0.5.17", "0.1.0"}},
		{name: "crossenv: only marked by CWE-506, no version list",
			record: `{"id":"GHSA-c2m4","summary":"crossenv is malware","database_specific":{"cwe_ids":["CWE-506"]},"affected":[{"package":{"name":"p","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"last_affected":"1.0.1"}]}]}]}`,
			yes:    []string{"1.0.0", "1.0.1"}, no: []string{"1.0.2"}},
		{name: "ua-parser-js: fixed bound excludes the fix",
			record: `{"id":"GHSA-pjwm","summary":"Embedded malware in ua-parser-js","affected":[{"package":{"name":"p","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0.7.29"},{"fixed":"0.7.30"}]}]}]}`,
			yes:    []string{"0.7.29"}, no: []string{"0.7.28", "0.7.30", "1.0.0"}},
		{name: "ctx: range open at the top covers later versions",
			record: `{"id":"GHSA-67r3","summary":"Embedded Malicious Code in ctx","affected":[{"package":{"name":"p","ecosystem":"npm"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0.1.2-1"}]}]}]}`,
			yes:    []string{"0.1.3", "9.0.0"}, no: []string{"0.1.1"}},
		{name: "nothing enumerated covers the whole package",
			record: `{"id":"MAL-3","affected":[{"package":{"name":"p","ecosystem":"npm"}}]}`,
			yes:    []string{"1.0.0"}},
		{name: "unreadable version fails closed",
			record: `{"id":"MAL-4","affected":[{"package":{"name":"p","ecosystem":"npm"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1.0"},{"fixed":"2.0"}]}]}]}`,
			yes:    []string{"1!1.5"}},
		{name: "an ordinary CVE mentioning malicious input is not malware",
			record:     `{"id":"GHSA-y","summary":"Crafted malicious input causes ReDoS","affected":[{"package":{"name":"p","ecosystem":"npm"},"versions":["1.0.0"]}]}`,
			notMalware: true},
		{name: "ultralytics: the summary makes the claim",
			record: `{"id":"PYSEC-2024-154","summary":"A number of releases of ultralytics contained malicious crypto miner software.","affected":[{"package":{"name":"p","ecosystem":"npm"},"versions":["8.3.41"]}]}`,
			yes:    []string{"8.3.41"}, no: []string{"8.3.40"}},
		{name: "next: a denial of service mentioning malicious images in details is not malware",
			record:     `{"id":"GHSA-q8wf","summary":"Denial of Service in the Image Optimization API","details":"If those images contain malicious content, they can cause CPU exhaustion.","database_specific":{"cwe_ids":["CWE-407"]},"affected":[{"package":{"name":"p","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"15.5.0"},{"fixed":"15.5.21"}]}]}]}`,
			notMalware: true},
		{name: "a CVE in a malware scanner is not malware",
			record:     `{"id":"GHSA-z","summary":"Buffer overflow in scanner","details":"This library scans uploaded files for malware.","affected":[{"package":{"name":"p","ecosystem":"npm"},"versions":["1.0.0"]}]}`,
			notMalware: true},
		{name: "withdrawn records are ignored",
			record:     `{"id":"MAL-5","withdrawn":"2025-01-01T00:00:00Z","affected":[{"package":{"name":"p","ecosystem":"npm"},"versions":["1.0.0"]}]}`,
			notMalware: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var v osvVuln
			if err := json.Unmarshal([]byte(c.record), &v); err != nil {
				t.Fatal(err)
			}
			e, ok := malwareEntry(v, "p", "npm")
			if ok == c.notMalware {
				t.Fatalf("malware = %v", ok)
			}
			for _, ver := range c.yes {
				if !e.matches(ver) {
					t.Errorf("%s should match", ver)
				}
			}
			for _, ver := range c.no {
				if e.matches(ver) {
					t.Errorf("%s should not match", ver)
				}
			}
		})
	}
}
