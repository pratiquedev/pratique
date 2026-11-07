package server

import (
	"archive/zip"
	"bytes"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// composerEntry describes a release. addComposer minifies the list the way Packagist does.
type composerEntry struct {
	Version, Time, Ref, Type string
	License                  []string
	NoDist                   bool
	DistURL                  string
	Shasum                   string
}

func (w *world) addComposer(name string, entries []composerEntry) {
	w.t.Helper()
	var list []map[string]any
	for i, e := range entries {
		ref := e.Ref
		if ref == "" {
			ref = "ref" + e.Version
		}
		body := []byte("zip " + name + e.Version + ref)
		path := "/dl/" + name + "/" + ref + ".zip"
		w.files[path] = body
		distURL := e.DistURL
		if distURL == "" {
			distURL = w.up.URL + path
		}
		m := map[string]any{
			"version": e.Version, "version_normalized": strings.TrimPrefix(e.Version, "v") + ".0",
			"time": e.Time, "type": "library", "license": []string{"MIT"},
			"source": map[string]string{"type": "git", "url": "https://github.com/x/y.git", "reference": ref},
			"dist":   map[string]string{"type": "zip", "url": distURL, "reference": ref, "shasum": e.Shasum},
		}
		if e.Type != "" {
			m["type"] = e.Type
		}
		if e.License != nil {
			m["license"] = e.License
		}
		if e.NoDist {
			m["dist"] = "__unset"
		}
		if i == 0 {
			m["name"], m["description"], m["require"] = name, "kept when later entries omit it", map[string]string{"php": ">=8.1"}
		}
		list = append(list, m)
	}
	b, _ := json.Marshal(map[string]any{"packages": map[string]any{name: list}, "minified": "composer/2.0"})
	w.docs["/p2/"+name+".json"] = string(b)
}

func (w *world) composerVersions(name string) map[string]map[string]any {
	w.t.Helper()
	code, body := w.get("/composer/p2/" + name + ".json")
	if code != 200 {
		w.t.Fatalf("p2 %s: %d %s", name, code, body)
	}
	var doc struct {
		Packages map[string][]map[string]any `json:"packages"`
		Minified string                      `json:"minified"`
	}
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		w.t.Fatal(err)
	}
	if doc.Minified != "" {
		w.t.Fatal("output must be fully expanded, or removed versions would corrupt later ones")
	}
	out := map[string]map[string]any{}
	for _, v := range doc.Packages[name] {
		out[v["version"].(string)] = v
	}
	return out
}

func (w *world) advance(d time.Duration) {
	w.s.now = func() time.Time { return clock.Add(d) }
}

func TestComposerMetadataAndDownload(t *testing.T) {
	w := newWorld(t)
	w.addComposer("acmecorp/lib", []composerEntry{
		{Version: "2.0.0", Time: newTime},
		{Version: "1.1.0", Time: oldTime},
		{Version: "1.0.0", Time: oldTime, NoDist: true},
	})

	code, root := w.get("/composer/packages.json")
	if code != 200 || !strings.Contains(root, w.front.URL+"/composer/p2/%package%.json") {
		t.Fatalf("packages.json: %d %s", code, root)
	}
	vs := w.composerVersions("acmecorp/lib")
	if _, ok := vs["2.0.0"]; ok {
		t.Fatal("held version offered")
	}
	if _, ok := vs["1.0.0"]; ok {
		t.Fatal("a release with no archive could only install from Git")
	}
	v := vs["1.1.0"]
	if v == nil {
		t.Fatalf("cleared version missing: %v", vs)
	}
	if _, ok := v["source"]; ok {
		t.Fatal("source left in place, so Composer could clone from Git around the proxy")
	}
	if v["description"] != "kept when later entries omit it" || v["name"] != "acmecorp/lib" {
		t.Fatalf("minified fields not inherited: %v", v)
	}
	dist := v["dist"].(map[string]any)
	if dist["url"] != w.front.URL+"/composer/dists/acmecorp/lib/1.1.0.zip" || dist["shasum"] != "" {
		t.Fatalf("dist before download: %v", dist)
	}
	if code, body := w.get("/composer/dists/acmecorp/lib/2.0.0.zip"); code != 403 || !strings.Contains(body, "quarantine") {
		t.Fatalf("direct download of held version: %d %s", code, body)
	}
	code, body := w.get("/composer/dists/acmecorp/lib/1.1.0.zip")
	if code != 200 || body != "zip acmecorp/lib1.1.0ref1.1.0" {
		t.Fatalf("download: %d %q", code, body)
	}
	// After the first download, clients are told to verify the pinned hash.
	sum := sha1.Sum([]byte(body))
	dist = w.composerVersions("acmecorp/lib")["1.1.0"]["dist"].(map[string]any)
	if dist["shasum"] != hex.EncodeToString(sum[:]) {
		t.Fatalf("pinned hash not offered: %v", dist)
	}
	if code, _ := w.get("/composer/p2/acmecorp/lib~dev.json"); code != 404 {
		t.Fatalf("dev branches: %d", code)
	}
	for _, bad := range []string{"/composer/p2/UPPER/case.json", "/composer/p2/../etc.json", "/composer/dists/nope/1.0.zip"} {
		if code, _ := w.get(bad); code == 200 {
			t.Errorf("%s accepted", bad)
		}
	}
	// A reader's page shows the same decisions.
	if code, page := w.page(w.adminBrowser(), "/packages/composer/acmecorp/lib"); code != 200 || !strings.Contains(page, "In quarantine until") {
		t.Fatalf("package page: %d", code)
	}
}

// An author controls Git commit dates, so a malicious tag can claim to be years old.
func TestComposerBackdatedReleaseStillQuarantined(t *testing.T) {
	w := newWorld(t)
	w.addComposer("acmecorp/lib", []composerEntry{{Version: "1.0.0", Time: oldTime}})
	if _, ok := w.composerVersions("acmecorp/lib")["1.0.0"]; !ok {
		t.Fatal("first sight of a package accepts upstream dates, or every first install would be held")
	}
	w.addComposer("acmecorp/lib", []composerEntry{
		{Version: "1.0.1", Time: oldTime}, // appeared today, claims to be 60 days old
		{Version: "1.0.0", Time: oldTime},
	})
	w.advance(10 * time.Minute)
	vs := w.composerVersions("acmecorp/lib")
	if _, ok := vs["1.0.1"]; ok {
		t.Fatal("backdated release skipped quarantine")
	}
	if _, ok := vs["1.0.0"]; !ok {
		t.Fatal("older release lost")
	}
	if code, _ := w.get("/composer/dists/acmecorp/lib/1.0.1.zip"); code != 403 {
		t.Fatalf("direct download: %d", code)
	}
	w.advance(8 * 24 * time.Hour)
	if _, ok := w.composerVersions("acmecorp/lib")["1.0.1"]; !ok {
		t.Fatal("still held after the window")
	}
}

// Packagist publishes no file hash, so a moved Git tag is how a hijacked release shows up.
func TestComposerMovedTagIsRefused(t *testing.T) {
	w := newWorld(t)
	w.addComposer("acmecorp/lib", []composerEntry{{Version: "1.0.0", Time: oldTime, Ref: "goodcommit"}})
	if code, body := w.get("/composer/dists/acmecorp/lib/1.0.0.zip"); code != 200 || !strings.Contains(body, "goodcommit") {
		t.Fatalf("first pull: %d %s", code, body)
	}
	w.addComposer("acmecorp/lib", []composerEntry{{Version: "1.0.0", Time: oldTime, Ref: "evilcommit"}})
	w.advance(10 * time.Minute)
	if code, body := w.get("/composer/dists/acmecorp/lib/1.0.0.zip"); code != 403 || !strings.Contains(body, "evilcommit") {
		t.Fatalf("moved tag: %d %s", code, body)
	}
	if w.incidents("hash-changed") != 1 {
		t.Fatal("no incident for the moved tag")
	}
	code, body := w.get("/composer/p2/acmecorp/lib.json")
	if code != 403 || strings.Contains(body, "evilcommit\",") {
		t.Fatalf("metadata still offers it: %d %s", code, body)
	}
}

func TestComposerDownloadHosts(t *testing.T) {
	w := newWorld(t)
	var hits int
	evil := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
	defer evil.Close()
	w.addComposer("acmecorp/lib", []composerEntry{{Version: "1.0.0", Time: oldTime, DistURL: evil.URL + "/x.zip"}})
	if code, _ := w.get("/composer/dists/acmecorp/lib/1.0.0.zip"); code != 403 {
		t.Fatalf("foreign host: %d", code)
	}
	if hits != 0 {
		t.Fatal("contacted a host chosen by metadata")
	}
	got := composerFetchURL("https://api.github.com/repos/Seldaek/monolog/zipball/abc123")
	if got != "https://codeload.github.com/Seldaek/monolog/legacy.zip/abc123" {
		t.Fatalf("rewrite: %s", got)
	}
	if composerFetchURL("https://gitlab.com/a/b.zip") != "https://gitlab.com/a/b.zip" {
		t.Fatal("other hosts must be unchanged")
	}
	w.s.cfg.ComposerDistHosts = []string{"codeload.github.com"}
	if !w.s.upstreamAllowed("https://codeload.github.com/x") || w.s.upstreamAllowed("http://codeload.github.com/x") || w.s.upstreamAllowed("https://evil.example/x") {
		t.Fatal("the allow list must match exact hosts over HTTPS")
	}
}

func TestComposerMalwareAndVersionPrefix(t *testing.T) {
	w := newWorld(t)
	w.addComposer("acmecorp/lib", []composerEntry{{Version: "v1.0.1", Time: oldTime}, {Version: "v1.0.0", Time: oldTime}})
	// OSV lists Packagist versions with and without the v.
	w.osv["acmecorp/lib"] = `{"vulns":[{"id":"MAL-8","affected":[{"package":{"name":"acmecorp/lib","ecosystem":"Packagist"},"versions":["1.0.1"]}]}]}`
	vs := w.composerVersions("acmecorp/lib")
	if _, ok := vs["v1.0.1"]; ok {
		t.Fatal("v1.0.1 should match the report for 1.0.1")
	}
	if _, ok := vs["v1.0.0"]; !ok {
		t.Fatal("clean version lost")
	}
	if code, body := w.get("/composer/dists/acmecorp/lib/v1.0.1.zip"); code != 403 || !strings.Contains(body, "MAL-8") {
		t.Fatalf("malware download: %d %s", code, body)
	}
}

func makeZip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		f, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(f, content)
	}
	zw.Close()
	return buf.Bytes()
}

func TestComposerPrivatePackages(t *testing.T) {
	w := newWorld(t)
	w.s.cfg.Reserved = []string{"acmeco/*"}
	admin := w.adminBrowser()
	publisher := w.mintToken(admin, url.Values{"name": {"ci"}, "publish": {"on"}, "expires_days": {"30"}})
	reader := w.mintToken(admin, url.Values{"name": {"dev"}, "expires_days": {"30"}})
	upload := func(tok, version string, body []byte) int {
		t.Helper()
		req, _ := http.NewRequest("PUT", w.front.URL+"/composer/upload?version="+version, bytes.NewReader(body))
		req.SetBasicAuth("token", tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	good := makeZip(t, map[string]string{"pkg/composer.json": `{"name":"acmeco/core","require":{"php":">=8.1"}}`, "pkg/src/A.php": "<?php"})
	if code := upload(reader, "1.0.0", good); code != 403 {
		t.Fatalf("read token: %d", code)
	}
	if code := upload(publisher, "1.0.0", makeZip(t, map[string]string{"composer.json": `{"name":"monolog/monolog"}`})); code != 403 {
		t.Fatalf("shadowed a public package: %d", code)
	}
	if code := upload(publisher, "1.0.0", []byte("not a zip")); code != 400 {
		t.Fatalf("not a zip: %d", code)
	}
	if code := upload(publisher, "1.0.0", makeZip(t, map[string]string{"deep/er/composer.json": `{"name":"acmeco/core"}`})); code != 400 {
		t.Fatalf("no manifest at the root: %d", code)
	}
	if code := upload(publisher, "dev-main", good); code != 400 {
		t.Fatalf("branch version: %d", code)
	}
	if code := upload(publisher, "1.0.0", good); code != 201 {
		t.Fatalf("upload: %d", code)
	}
	if code := upload(publisher, "1.0.0", makeZip(t, map[string]string{"composer.json": `{"name":"acmeco/core"}`})); code != 409 {
		t.Fatalf("re-upload: %d", code)
	}
	before := w.upstream.Load()
	v := w.composerVersions("acmeco/core")["1.0.0"]
	if v == nil {
		t.Fatal("private version missing")
	}
	dist := v["dist"].(map[string]any)
	sum := sha1.Sum(good)
	if dist["shasum"] != hex.EncodeToString(sum[:]) {
		t.Fatalf("shasum: %v", dist)
	}
	if code, body := w.get("/composer/dists/acmeco/core/1.0.0.zip"); code != 200 || body != string(good) {
		t.Fatalf("private file: %d", code)
	}
	if code, _ := w.get("/composer/p2/acmeco/missing.json"); code != 404 {
		t.Fatalf("unpublished reserved name: %d", code)
	}
	if n := w.upstream.Load(); n != before {
		t.Fatalf("private name reached upstream %d times", n-before)
	}
	if code, page := w.page(admin, "/packages/composer/acmeco/core"); code != 200 || !strings.Contains(page, "Private package published by") {
		t.Fatalf("private page: %d", code)
	}
}

func TestComposerAdvisoriesRemovePrivateNames(t *testing.T) {
	w := newWorld(t)
	w.s.cfg.Reserved = []string{"acmeco/*"}
	var got string
	up := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		got = strings.Join(r.PostForm["packages[]"], ",")
		io.WriteString(rw, `{"advisories":{"monolog/monolog":[]}}`)
	}))
	defer up.Close()
	w.s.cfg.PackagistAPI = up.URL
	post := func(form string) (int, string) {
		resp, err := http.Post(w.front.URL+"/composer/api/security-advisories/", "application/x-www-form-urlencoded", strings.NewReader(form))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := post("packages[]=monolog/monolog&packages[]=acmeco/secret"); code != 200 || !strings.Contains(body, "monolog") {
		t.Fatalf("advisories: %d %s", code, body)
	}
	if got != "monolog/monolog" {
		t.Fatalf("forwarded %q", got)
	}
	got = "untouched"
	if code, body := post("packages[]=acmeco/secret"); code != 200 || !strings.Contains(body, "advisories") {
		t.Fatalf("only private names: %d %s", code, body)
	}
	if got != "untouched" {
		t.Fatal("an all-private request must not reach upstream")
	}
}

// npmSpec is one version, with the fields signals read.
type npmSpec struct {
	Version, Time, Publisher, License string
	Scripts, Attested                 bool
}

func (w *world) addNPMSpec(name string, specs []npmSpec) {
	w.t.Helper()
	vs, times := map[string]any{}, map[string]string{"created": oldTime, "modified": newTime}
	latest := ""
	for _, sp := range specs {
		file := fmt.Sprintf("/%s/-/%s-%s.tgz", name, name, sp.Version)
		body := []byte("tarball " + name + sp.Version)
		w.files[file] = body
		dist := map[string]any{"tarball": w.up.URL + file, "integrity": sri(body)}
		if sp.Attested {
			dist["attestations"] = map[string]any{"url": "https://x"}
		}
		v := map[string]any{"name": name, "version": sp.Version, "dist": dist, "_npmUser": map[string]string{"name": sp.Publisher}, "license": sp.License}
		if sp.Scripts {
			v["scripts"] = map[string]string{"postinstall": "node x.js"}
		}
		vs[sp.Version], times[sp.Version], latest = v, sp.Time, sp.Version
	}
	b, _ := json.Marshal(map[string]any{"name": name, "dist-tags": map[string]string{"latest": latest}, "versions": vs, "time": times})
	w.docs["/"+name] = string(b)
}

func days(n int) string { return clock.Add(-time.Duration(n) * 24 * time.Hour).Format(time.RFC3339) }

func (w *world) setRule(code, mode, param string) {
	w.t.Helper()
	if status, body, _ := w.form(w.adminBrowser(), "/settings/rules", url.Values{"code": {code}, "mode": {mode}, "param": {param}}); status != 303 {
		w.t.Fatalf("set rule %s: %d %s", code, status, body)
	}
}

func TestNPMHistorySignals(t *testing.T) {
	doc, err := parseNPM([]byte(fmt.Sprintf(`{"versions":{
		"1.0.0":{"_npmUser":{"name":"alice"},"dist":{"attestations":{"url":"x"}}},
		"1.1.0":{"_npmUser":{"name":"alice"},"dist":{"attestations":{"url":"x"}}},
		"1.2.0":{"_npmUser":{"name":"mallory"},"scripts":{"postinstall":"curl evil"},"dist":{}},
		"2.0.0":{"_npmUser":{"name":"mallory"},"scripts":{"postinstall":"x"},"dist":{}},
		"0.9.0":{"_npmUser":{"name":"old-maintainer"},"scripts":{"install":"x"},"dist":{}},
		"0.9.1":{"_npmUser":{"name":"older-handover"},"dist":{}}
	},"time":{"0.9.0":%q,"0.9.1":%q,"1.0.0":%q,"1.1.0":%q,"1.2.0":%q,"2.0.0":%q}}`,
		days(900), days(800), days(30), days(20), days(10), days(5))))
	if err != nil {
		t.Fatal(err)
	}
	facts := npmFacts(doc, clock)
	codes := func(v string) string {
		var out []string
		for _, s := range facts[v].Signals {
			out = append(out, s.Code)
		}
		return strings.Join(out, ",")
	}
	if got := codes("1.1.0"); got != "" {
		t.Errorf("clean version flagged: %s", got)
	}
	if got := codes("1.2.0"); got != "install-script,install-script-added,new-publisher,provenance-dropped" {
		t.Errorf("hijack-shaped version: %q", got)
	}
	if got := codes("2.0.0"); got != "install-script" {
		t.Errorf("the second version from a new publisher isn't new: %q", got)
	}
	if got := codes("0.9.1"); got != "" {
		t.Errorf("a handover two years ago isn't news: %q", got)
	}
	if got := codes("0.9.0"); got != "install-script" {
		t.Errorf("old version: %q", got)
	}
}

func TestRuleModes(t *testing.T) {
	w := newWorld(t)
	w.addNPMSpec("demopkg", []npmSpec{
		{Version: "1.0.0", Time: days(30), Publisher: "alice", License: "MIT"},
		{Version: "1.1.0", Time: days(20), Publisher: "alice", License: "MIT", Scripts: true},
	})
	latest := func() any { return w.packument("demopkg")["dist-tags"].(map[string]any)["latest"] }

	// Warn is the default: served, shown and logged.
	if got := latest(); got != "1.1.0" {
		t.Fatalf("warn must not block: %v", got)
	}
	if code, _ := w.get("/npm/demopkg/-/demopkg-1.1.0.tgz"); code != 200 {
		t.Fatalf("warn download: %d", code)
	}
	if w.events("flagged") != 1 {
		t.Fatalf("flagged events: %d", w.events("flagged"))
	}
	if code, page := w.page(w.adminBrowser(), "/packages/npm/demopkg"); code != 200 || !strings.Contains(page, "Install scripts:") {
		t.Fatalf("package page: %d", code)
	}

	// Block steers resolvers to a clean version and stops direct downloads.
	w.setRule("install-script", modeBlock, "")
	if got := latest(); got != "1.0.0" {
		t.Fatalf("block: %v", got)
	}
	if code, _ := w.get("/npm/demopkg/-/demopkg-1.1.0.tgz"); code != 403 {
		t.Fatalf("blocked download: %d", code)
	}

	// An exception beats a rule.
	admin := w.adminBrowser()
	if code, _, _ := w.form(admin, "/overrides", url.Values{"eco": {"npm"}, "name": {"demopkg"}, "version": {"1.1.0"}, "action": {"allow"}, "reason": {"reviewed"}, "expires_days": {"0"}}); code != 303 {
		t.Fatal("override")
	}
	if code, _ := w.get("/npm/demopkg/-/demopkg-1.1.0.tgz"); code != 200 {
		t.Fatalf("exception: %d", code)
	}
	if _, err := w.s.db.Exec(`DELETE FROM overrides`); err != nil {
		t.Fatal(err)
	}

	// Off removes the signal entirely.
	w.setRule("install-script", modeOff, "")
	w.setRule("install-script-added", modeOff, "")
	before := w.events("flagged")
	if code, _ := w.get("/npm/demopkg/-/demopkg-1.1.0.tgz"); code != 200 {
		t.Fatalf("off: %d", code)
	}
	if w.events("flagged") != before {
		t.Fatal("rule off still flags")
	}

	// Only admins change rules, and bad values are refused.
	w.s.cfg.Allowed = []string{"@example.com"}
	if code, _, _ := w.form(w.sessionFor("dev@example.com"), "/settings/rules", url.Values{"code": {"cve"}, "mode": {"off"}, "param": {"high"}}); code != 403 {
		t.Fatalf("viewer changed a rule: %d", code)
	}
	for _, bad := range []url.Values{
		{"code": {"nope"}, "mode": {"warn"}},
		{"code": {"cve"}, "mode": {"explode"}, "param": {"high"}},
		{"code": {"cve"}, "mode": {"warn"}, "param": {"catastrophic"}},
	} {
		if code, _, _ := w.form(admin, "/settings/rules", bad); code != 400 {
			t.Errorf("%v accepted: %d", bad, code)
		}
	}
}

func TestCVERule(t *testing.T) {
	w := newWorld(t)
	w.addNPMSpec("vulnpkg", []npmSpec{
		{Version: "1.0.0", Time: days(50), Publisher: "a", License: "MIT"},
		{Version: "1.0.1", Time: days(40), Publisher: "a", License: "MIT"},
		{Version: "1.0.2", Time: days(30), Publisher: "a", License: "MIT"},
	})
	w.osv["vulnpkg"] = `{"vulns":[
		{"id":"GHSA-high","summary":"Bad thing","database_specific":{"severity":"HIGH"},"affected":[{"package":{"name":"vulnpkg","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.0.1"}]}]}]},
		{"id":"GHSA-low","summary":"Small thing","database_specific":{"severity":"LOW"},"affected":[{"package":{"name":"vulnpkg","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.1"},{"fixed":"1.0.2"}]}]}]}
	]}`
	// A CVE never counts as malware: everything is still served under the default warn.
	if code, _ := w.get("/npm/vulnpkg/-/vulnpkg-1.0.0.tgz"); code != 200 {
		t.Fatalf("warn: %d", code)
	}
	w.setRule("cve", modeBlock, "high")
	if code, body := w.get("/npm/vulnpkg/-/vulnpkg-1.0.0.tgz"); code != 403 || !strings.Contains(body, "GHSA-high") {
		t.Fatalf("high severity: %d %s", code, body)
	}
	if code, _ := w.get("/npm/vulnpkg/-/vulnpkg-1.0.1.tgz"); code != 200 {
		t.Fatalf("a low severity CVE is below the high threshold: %d", code)
	}
	w.setRule("cve", modeBlock, "low")
	if code, _ := w.get("/npm/vulnpkg/-/vulnpkg-1.0.1.tgz"); code != 403 {
		t.Fatalf("low threshold: %d", code)
	}
	if code, _ := w.get("/npm/vulnpkg/-/vulnpkg-1.0.2.tgz"); code != 200 {
		t.Fatalf("the fixed version must stay available: %d", code)
	}
}

func TestLicenseDenied(t *testing.T) {
	cases := []struct {
		license, deny string
		want          bool
	}{
		{"GPL-3.0", "gpl-3.0", true},
		{"GPL-3.0-only", "GPL-3.0", true},
		{"AGPL-3.0", "GPL-3.0", false}, // a different license with a similar name
		{"MIT", "GPL-3.0", false},
		{"MIT OR GPL-3.0", "GPL-3.0", false}, // the user can choose MIT
		{"GPL-3.0 OR AGPL-3.0", "GPL-3.0,AGPL-3.0", true},
		{"MIT AND GPL-3.0", "GPL-3.0", true}, // both apply
		{"(MIT AND GPL-3.0)", "GPL-3.0", true},
		{"", "unknown", true},
		{"", "GPL-3.0", false},
		{"MIT", "", false},
	}
	for _, c := range cases {
		if got := licenseDenied(c.license, c.deny); got != c.want {
			t.Errorf("licenseDenied(%q, %q) = %v", c.license, c.deny, got)
		}
	}
}

func TestLicenseRuleAcrossEcosystems(t *testing.T) {
	w := newWorld(t)
	w.addNPMSpec("gplpkg", []npmSpec{{Version: "1.0.0", Time: days(30), Publisher: "a", License: "GPL-3.0"}})
	w.addComposer("acmecorp/gpl", []composerEntry{{Version: "1.0.0", Time: oldTime, License: []string{"GPL-3.0-only"}}})
	w.addComposer("acmecorp/dual", []composerEntry{{Version: "1.0.0", Time: oldTime, License: []string{"GPL-3.0-only", "MIT"}}})
	wheel := []byte("wheel")
	w.files["/f/gplpy-1.0.0-py3-none-any.whl"] = wheel
	w.docs["/simple/gplpy/"] = fmt.Sprintf(`{"name":"gplpy","versions":["1.0.0"],"files":[{"filename":"gplpy-1.0.0-py3-none-any.whl","url":%q,"hashes":{"sha256":%q},"upload-time":%q}]}`, w.up.URL+"/f/gplpy-1.0.0-py3-none-any.whl", hexsum(wheel), oldTime)
	w.docs["/pypi/gplpy/json"] = `{"info":{"license_expression":"GPL-3.0-or-later"}}`

	w.setRule("license", modeBlock, "GPL-3.0")
	if code, _ := w.get("/npm/gplpkg"); code != 403 {
		t.Fatalf("npm: %d", code)
	}
	if code, _ := w.get("/composer/p2/acmecorp/gpl.json"); code != 403 {
		t.Fatalf("composer: %d", code)
	}
	if _, ok := w.composerVersions("acmecorp/dual")["1.0.0"]; !ok {
		t.Fatal("a dual-licensed package can be used under MIT")
	}
	if code, _ := w.get("/pypi/simple/gplpy/", "Accept", pypiJSON); code != 403 {
		t.Fatalf("python: %d", code)
	}
	// The internal license lookup isn't a package a client requested.
	if code, page := w.page(w.adminBrowser(), "/packages"); code != 200 || strings.Contains(page, "pypi-json") {
		t.Fatalf("packages page: %d", code)
	}
}

func TestPythonProvenanceDropped(t *testing.T) {
	doc := &pypiDoc{Files: []pypiFile{
		{Filename: "p-1.0.0.tar.gz", UploadTime: days(30), Provenance: "https://x"},
		{Filename: "p-1.1.0.tar.gz", UploadTime: days(20)},
		{Filename: "p-1.2.0.tar.gz", UploadTime: days(10)},
	}}
	facts := pypiFacts(doc, "", clock)
	if len(facts["1.0.0"].Signals) != 0 || len(facts["1.2.0"].Signals) != 0 {
		t.Fatalf("only the first version without provenance is the change: %+v", facts)
	}
	if s := facts["1.1.0"].Signals; len(s) != 1 || s[0].Code != "provenance-dropped" {
		t.Fatalf("1.1.0: %+v", s)
	}
}

func TestComposerPluginRule(t *testing.T) {
	w := newWorld(t)
	w.addComposer("acmecorp/plug", []composerEntry{{Version: "1.0.0", Time: oldTime, Type: "composer-plugin"}})
	if code, _ := w.get("/composer/dists/acmecorp/plug/1.0.0.zip"); code != 200 {
		t.Fatalf("warn: %d", code)
	}
	if w.events("flagged") != 1 {
		t.Fatal("plugin not flagged")
	}
	w.setRule("composer-plugin", modeBlock, "")
	if code, _ := w.get("/composer/dists/acmecorp/plug/1.0.0.zip"); code != 403 {
		t.Fatalf("block: %d", code)
	}
	// Composer 2 still runs the legacy type as code.
	w.addComposer("acmecorp/oldplug", []composerEntry{{Version: "1.0.0", Time: oldTime, Type: "composer-installer"}})
	if code, _ := w.get("/composer/dists/acmecorp/oldplug/1.0.0.zip"); code != 403 {
		t.Fatalf("legacy plugin type: %d", code)
	}
}

func TestTyposquat(t *testing.T) {
	cases := []struct{ eco, name, want string }{
		{"npm", "lodahs", "lodash"},
		{"npm", "lodashh", "lodash"},
		{"npm", "expres", "express"},
		{"npm", "lodash", ""},
		{"npm", "my-own-unrelated-package-name", ""},
		{"pypi", "reqeusts", "requests"},
		{"pypi", "requests", ""},
		{"composer", "monolog/monologg", "monolog/monolog"},
	}
	for _, c := range cases {
		if got := typosquatTarget(c.eco, c.name); got != c.want {
			t.Errorf("typosquatTarget(%s, %s) = %q, want %q", c.eco, c.name, got, c.want)
		}
	}
	for _, c := range []struct {
		a, b string
		want bool
	}{{"abc", "abc", true}, {"abc", "acb", true}, {"abc", "abd", true}, {"abc", "abcd", true}, {"abc", "ab", true}, {"abc", "xyz", false}, {"abcd", "badc", false}, {"abc", "abcde", false}, {"", "a", true}} {
		if got := withinOneEdit(c.a, c.b); got != c.want {
			t.Errorf("withinOneEdit(%q, %q) = %v", c.a, c.b, got)
		}
	}
	w := newWorld(t)
	w.addNPMSpec("lodahs", []npmSpec{{Version: "1.0.0", Time: days(30), Publisher: "x", License: "MIT"}})
	w.setRule("typosquat", modeBlock, "")
	if code, body := w.get("/npm/lodahs"); code != 403 || !strings.Contains(body, "lodash") {
		t.Fatalf("blocked typosquat: %d %s", code, body)
	}
}

func TestThreatFeed(t *testing.T) {
	w := newWorld(t)
	w.addNPM("sleeper", "1.0.0", map[string]string{"1.0.0": oldTime})
	w.addNPM("clean", "1.0.0", map[string]string{"1.0.0": oldTime})
	if code, _ := w.get("/npm/sleeper/-/sleeper-1.0.0.tgz"); code != 200 {
		t.Fatalf("pull: %d", code)
	}
	if code, _ := w.get("/npm/clean/-/clean-1.0.0.tgz"); code != 200 {
		t.Fatalf("pull: %d", code)
	}
	w.docs["/npm/modified_id.csv"] = "2026-05-31T10:00:00.5Z,OLD-1\n2026-05-30T10:00:00Z,OLD-2\n"
	w.docs["/PyPI/modified_id.csv"] = "2026-05-31T10:00:00Z,OLD-3\n"
	w.docs["/Packagist/modified_id.csv"] = "2026-05-31T10:00:00Z,OLD-4\n"
	w.docs["/Go/modified_id.csv"] = "2026-05-31T10:00:00Z,OLD-5\n"

	// The first run starts from now, without replaying history.
	if err := w.s.syncFeed(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := w.incidents("malware-after-pull"); n != 0 {
		t.Fatalf("first run opened %d incidents", n)
	}

	const record = `{"id":"MAL-NEW","summary":"Malicious code","affected":[
		{"package":{"name":"sleeper","ecosystem":"npm"},"versions":["1.0.0"]},
		{"package":{"name":"never-seen-here","ecosystem":"npm"},"versions":["1.0.0"]}]}`
	w.osv["sleeper"] = `{"vulns":[` + record + `]}`
	w.docs["/npm/modified_id.csv"] = "2026-05-31T12:00:00Z,MAL-NEW\n2026-05-31T10:00:00.5Z,OLD-1\n2026-05-30T10:00:00Z,OLD-2\n"

	// A failed record must retry, not get skipped.
	if err := w.s.syncFeed(t.Context()); err == nil {
		t.Fatal("expected an error for the missing record")
	}
	if n := w.incidents("malware-after-pull"); n != 0 {
		t.Fatal("incident before the record was read")
	}
	w.docs["/npm/MAL-NEW.json"] = record
	if err := w.s.syncFeed(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := w.incidents("malware-after-pull"); n != 1 {
		t.Fatalf("incidents: %d", n)
	}
	// Clients are protected at once, without waiting for the cached report to expire.
	if code, _ := w.get("/npm/sleeper/-/sleeper-1.0.0.tgz"); code != 403 {
		t.Fatalf("cached copy still served: %d", code)
	}
	if code, _ := w.get("/npm/clean/-/clean-1.0.0.tgz"); code != 200 {
		t.Fatalf("an unrelated package was affected: %d", code)
	}
	var osvCalls int
	w.s.db.QueryRow(`SELECT count(*) FROM intel WHERE name='never-seen-here'`).Scan(&osvCalls)
	if osvCalls != 0 {
		t.Fatal("packages this server has never seen shouldn't be queried")
	}
	// A second pass with nothing new does nothing, including re-reading the deleted record.
	delete(w.docs, "/npm/MAL-NEW.json")
	if err := w.s.syncFeed(t.Context()); err != nil {
		t.Fatalf("nothing new should need no records: %v", err)
	}
}

func TestOldThreatDataShapeIsRefreshed(t *testing.T) {
	w := newWorld(t)
	w.addNPM("demo", "1.0.0", map[string]string{"1.0.0": oldTime})
	if _, err := w.s.db.Exec(`INSERT INTO intel (eco, name, body, fetched_at) VALUES ('npm','demo',?,?)`, `[{"ID":"MAL-OLD"}]`, clock.Unix()); err != nil {
		t.Fatal(err)
	}
	w.osv["demo"] = `{"vulns":[{"id":"MAL-NEW","affected":[{"package":{"name":"demo","ecosystem":"npm"},"versions":["1.0.0"]}]}]}`
	if code, body := w.get("/npm/demo/-/demo-1.0.0.tgz"); code != 403 || !strings.Contains(body, "MAL-NEW") {
		t.Fatalf("old cache: %d %s", code, body)
	}
}

func TestLockcheckComposer(t *testing.T) {
	lock := `{
  "packages": [
    {"name": "a/clean", "homepage": "https://github.com/a/clean",
     "dist": {"type": "zip", "url": "https://pratique.example.com/composer/dists/a/clean/1.0.0.zip"},
     "support": {"issues": "https://github.com/a/clean/issues"},
     "funding": [{"url": "https://github.com/sponsors/a", "type": "github"}]},
    {"name": "b/bypass",
     "source": {"type": "git", "url": "https://github.com/b/bypass.git"},
     "dist": {"type": "zip", "url": "https://pratique.example.com/composer/dists/b/bypass/1.0.0.zip"}}
  ],
  "packages-dev": [
    {"name": "c/dev", "dist": {"type": "zip", "url": "https://api.github.com/repos/c/dev/zipball/abc"}}
  ]
}`
	got, err := scanLockfile(strings.NewReader(lock), "composer.lock", "pratique.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || !strings.Contains(got[0].Source, "b/bypass.git") || !strings.Contains(got[1].Source, "api.github.com") {
		t.Fatalf("findings: %+v", got)
	}
	if got[0].Line != 8 {
		t.Errorf("line = %d", got[0].Line)
	}
	if _, err := scanLockfile(strings.NewReader("not json"), "composer.lock", "x"); err == nil {
		t.Fatal("an unreadable lockfile must fail, not pass")
	}
}

func TestTrustedPublishingIsNotANewPublisher(t *testing.T) {
	doc, err := parseNPM([]byte(fmt.Sprintf(`{"versions":{
		"1.0.0":{"_npmUser":{"name":"alice"},"dist":{}},
		"1.1.0":{"_npmUser":{"name":"GitHub Actions","trustedPublisher":{"id":"github"}},"dist":{}},
		"1.2.0":{"_npmUser":{"name":"mallory"},"dist":{}}
	},"time":{"1.0.0":%q,"1.1.0":%q,"1.2.0":%q}}`, days(30), days(20), days(10))))
	if err != nil {
		t.Fatal(err)
	}
	facts := npmFacts(doc, clock)
	if len(facts["1.1.0"].Signals) != 0 {
		t.Fatalf("moving to trusted publishing: %+v", facts["1.1.0"].Signals)
	}
	if s := facts["1.2.0"].Signals; len(s) != 1 || s[0].Code != "new-publisher" {
		t.Fatalf("a new person's token must still be flagged: %+v", s)
	}
}

func TestEstablishedPackagesAreNotTyposquats(t *testing.T) {
	w := newWorld(t)
	old := map[string]string{}
	for i := range establishedReleases {
		old[fmt.Sprintf("1.0.%d", i)] = days(800 - i)
	}
	w.addNPM("lodahs", "1.0.4", old)                                                                                                              // an old, busy package one edit from lodash
	w.addNPM("lodashh", "1.0.0", map[string]string{"1.0.0": days(800)})                                                                           // old, but with no history
	w.addNPM("expres", "1.0.4", map[string]string{"1.0.0": days(30), "1.0.1": days(29), "1.0.2": days(28), "1.0.3": days(27), "1.0.4": days(26)}) // new
	w.setRule("typosquat", modeBlock, "")
	if code, _ := w.get("/npm/lodahs"); code != 200 {
		t.Fatalf("established package: %d", code)
	}
	if code, _ := w.get("/npm/lodashh"); code != 403 {
		t.Fatalf("a single old release isn't a history: %d", code)
	}
	if code, _ := w.get("/npm/expres"); code != 403 {
		t.Fatalf("a new package with many releases: %d", code)
	}
}

// Leaving an ancient version out isn't news, so it mustn't look like someone was refused.
func TestOnlyMeaningfulWithholdingIsLogged(t *testing.T) {
	cases := []struct {
		name, want string
		versions   []npmSpec
		osv        string
	}{
		{name: "oldversiononly", want: "", versions: []npmSpec{
			{Version: "0.1.0", Time: days(900), Publisher: "a", Scripts: false},
			{Version: "1.0.0", Time: days(30), Publisher: "a"},
		}, osv: `{}`},
		{name: "malwareinold", want: "refused", versions: []npmSpec{
			{Version: "0.1.0", Time: days(900), Publisher: "a"},
			{Version: "1.0.0", Time: days(30), Publisher: "a"},
		}, osv: `{"vulns":[{"id":"MAL-1","affected":[{"package":{"name":"malwareinold","ecosystem":"npm"},"versions":["0.1.0"]}]}]}`},
		{name: "newestheld", want: "held", versions: []npmSpec{
			{Version: "1.0.0", Time: days(30), Publisher: "a"},
			{Version: "1.0.1", Time: days(1), Publisher: "a"},
		}, osv: `{}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			w.addNPMSpec(c.name, c.versions)
			w.osv[c.name] = c.osv
			if c.name == "oldversiononly" {
				if _, err := w.s.db.Exec(`INSERT INTO overrides (eco, name, version, action, reason, actor, created_at) VALUES ('npm',?,'0.1.0','block','old','admin',0)`, c.name); err != nil {
					t.Fatal(err)
				}
			}
			w.packument(c.name)
			var action string
			w.s.db.QueryRow(`SELECT action FROM events WHERE name=? AND action IN ('held','refused')`, c.name).Scan(&action)
			if action != c.want {
				t.Fatalf("logged %q, want %q", action, c.want)
			}
		})
	}
	// A direct attempt at a withheld version is always recorded, however old it is.
	w := newWorld(t)
	w.addNPMSpec("direct", []npmSpec{{Version: "0.1.0", Time: days(900), Publisher: "a"}, {Version: "1.0.0", Time: days(30), Publisher: "a"}})
	w.s.db.Exec(`INSERT INTO overrides (eco, name, version, action, reason, actor, created_at) VALUES ('npm','direct','0.1.0','block','old','admin',0)`)
	if code, _ := w.get("/npm/direct/-/direct-0.1.0.tgz"); code != 403 {
		t.Fatalf("direct: %d", code)
	}
	if w.events("refused") != 1 {
		t.Fatal("a direct attempt must be logged")
	}
}

func TestOldPythonInstallersAreIgnored(t *testing.T) {
	w := newWorld(t)
	wheel := []byte("w")
	w.files["/f/pkg-1.0.0-py3-none-any.whl"] = wheel
	w.docs["/simple/pkg/"] = fmt.Sprintf(`{"name":"pkg","versions":["1.0.0"],"files":[
		{"filename":"pkg-0.1.win32-py2.5.exe","url":"https://files.pythonhosted.org/x.exe","hashes":{"sha256":"aa"},"upload-time":%q},
		{"filename":"pkg-1.0.0-py3-none-any.whl","url":%q,"hashes":{"sha256":%q},"upload-time":%q}]}`, days(3000), w.up.URL+"/f/pkg-1.0.0-py3-none-any.whl", hexsum(wheel), days(30))
	code, body := w.get("/pypi/simple/pkg/", "Accept", pypiJSON)
	if code != 200 || strings.Contains(body, ".exe") {
		t.Fatalf("%d %s", code, body)
	}
	if w.events("refused") != 0 {
		t.Fatal("an installer no client can use isn't a refusal")
	}
	if code, page := w.page(w.adminBrowser(), "/packages/pypi/pkg"); code != 200 || strings.Contains(page, "Unreadable filename") {
		t.Fatalf("package page: %d", code)
	}
	if code, _ := w.get("/pypi/files/pkg/pkg-0.1.win32-py2.5.exe"); code != 403 {
		t.Fatalf("asked for directly, it's still refused: %d", code)
	}
}
