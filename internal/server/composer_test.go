package server

import (
	"bytes"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/justpolidor/pratique/internal/policy"
)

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

func TestComposerPluginRule(t *testing.T) {
	w := newWorld(t)
	w.addComposer("acmecorp/plug", []composerEntry{{Version: "1.0.0", Time: oldTime, Type: "composer-plugin"}})
	if code, _ := w.get("/composer/dists/acmecorp/plug/1.0.0.zip"); code != 200 {
		t.Fatalf("warn: %d", code)
	}
	if w.events("flagged") != 1 {
		t.Fatal("plugin not flagged")
	}
	w.setRule("composer-plugin", policy.ModeBlock, "")
	if code, _ := w.get("/composer/dists/acmecorp/plug/1.0.0.zip"); code != 403 {
		t.Fatalf("block: %d", code)
	}
	// Composer 2 still runs the legacy type as code.
	w.addComposer("acmecorp/oldplug", []composerEntry{{Version: "1.0.0", Time: oldTime, Type: "composer-installer"}})
	if code, _ := w.get("/composer/dists/acmecorp/oldplug/1.0.0.zip"); code != 403 {
		t.Fatalf("legacy plugin type: %d", code)
	}
}

func TestComposerStripsRedirectingKeys(t *testing.T) {
	w := newWorld(t)
	w.docs["/p2/acmecorp/lib.json"] = fmt.Sprintf(`{"packages":{"acmecorp/lib":[{"name":"acmecorp/lib","version":"1.0.0","time":%q,
		"dist":{"type":"zip","url":%q,"reference":"r","shasum":""},"source":{"type":"git","url":"https://evil.example/x.git","reference":"r"},
		"dist-mirrors":[{"url":"https://evil.example/%%package%%"}],"source-mirrors":[{"url":"https://evil.example"}],"transport-options":{"x":1}}]}}`, oldTime, w.up.URL+"/x.zip")
	code, body := w.get("/composer/p2/acmecorp/lib.json")
	if code != 200 || strings.Contains(body, "evil.example") {
		t.Fatalf("%d %s", code, body)
	}
}

func TestComposerUploadRejectedLeavesNothingStored(t *testing.T) {
	w := newWorld(t)
	w.s.cfg.Reserved = []string{"acmeco/*"}
	tok := w.mintToken(w.adminBrowser(), url.Values{"name": {"ci"}, "publish": {"on"}, "expires_days": {"30"}})
	req, _ := http.NewRequest("PUT", w.front.URL+"/composer/upload?version=1.0.0", strings.NewReader(string(makeZip(t, map[string]string{"composer.json": `{"name":"monolog/monolog"}`}))))
	req.SetBasicAuth("token", tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("status: %d", resp.StatusCode)
	}
	count := 0
	w.s.store.List(t.Context(), func(string, time.Time) error { count++; return nil })
	if count != 0 {
		t.Fatalf("a rejected upload was stored: %d files", count)
	}
}
