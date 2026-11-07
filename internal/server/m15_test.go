package server

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func firewallWorld(t *testing.T) *world {
	t.Helper()
	w := newWorld(t)
	w.s.cfg.Firewall = true
	return w
}

// sweep ages the clock past the short-lived window and removes what's no longer kept. The collector
// compares with a file's real age, and the test clock is behind today, so it jumps well ahead.
func (w *world) sweep() {
	w.t.Helper()
	w.cleanupAt(400 * 24 * time.Hour)
	if _, err := w.s.gc(w.t.Context()); err != nil {
		w.t.Fatal(err)
	}
}

func TestFirewallModeKeepsNoFiles(t *testing.T) {
	w := firewallWorld(t)
	w.addNPMSpec("passing", []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a", License: "MIT"}})
	code, body := w.get("/npm/passing/-/passing-1.0.0.tgz")
	if code != 200 || body != "tarball passing1.0.0" {
		t.Fatalf("%d %q", code, body)
	}
	if evicted, ok := w.stored("passing", "1.0.0"); evicted == 0 || !ok {
		t.Fatalf("it should be a short-lived copy: evicted=%d file=%v", evicted, ok)
	}

	// A burst of installs shares the one download.
	before := w.upstream.Load()
	if code, _ := w.get("/npm/passing/-/passing-1.0.0.tgz"); code != 200 {
		t.Fatal(code)
	}
	if got := w.upstream.Load(); got != before {
		t.Fatalf("%d more upstream requests within the window", got-before)
	}

	w.sweep()
	if _, ok := w.stored("passing", "1.0.0"); ok {
		t.Fatal("the file should be gone")
	}
	var plan int
	w.s.db.QueryRow(`SELECT count(*) FROM artifacts WHERE evicted_at=0`).Scan(&plan)
	if plan != 0 {
		t.Fatalf("%d records claim a lasting copy", plan)
	}

	// After the window it's fetched again, and has to be the same file.
	if code, body := w.get("/npm/passing/-/passing-1.0.0.tgz"); code != 200 || body != "tarball passing1.0.0" {
		t.Fatalf("again: %d %q", code, body)
	}
	if evicted, _ := w.stored("passing", "1.0.0"); evicted == 0 {
		t.Fatal("fetching it again mustn't make it a lasting copy")
	}
	w.sweep()
	w.s.db.Exec(`UPDATE artifacts SET sha256=? WHERE name='passing'`, sampleSHA)
	if code, _ := w.get("/npm/passing/-/passing-1.0.0.tgz"); code == 200 {
		t.Fatal("a file that came back different was delivered")
	}
	if w.incidents("hash-changed") != 1 {
		t.Fatal("it should open an incident")
	}
}

func TestFirewallModeStillHoldsAndNeverFetchesHeldFiles(t *testing.T) {
	w := firewallWorld(t)
	w.addNPMSpec("toonew", []npmSpec{{Version: "1.0.0", Time: days(1), Publisher: "a", License: "MIT"}})
	if code, _ := w.get("/npm/toonew/-/toonew-1.0.0.tgz"); code == 200 {
		t.Fatal("a held release was delivered")
	}
	var fetched int
	w.s.db.QueryRow(`SELECT count(*) FROM artifacts WHERE name='toonew'`).Scan(&fetched)
	if fetched != 0 {
		t.Fatal("a held release was downloaded")
	}
}

func TestFirewallModeComposerArchives(t *testing.T) {
	w := firewallWorld(t)
	w.addComposer("acme/lib", []composerEntry{{Version: "1.0.0", Time: days(60), Ref: "aaa"}})
	file := "/composer/dists/acme/lib/1.0.0.zip"
	w.get("/composer/p2/acme/lib.json")
	code, first := w.get(file)
	if code != 200 {
		t.Fatalf("%d %s", code, first)
	}
	// GitHub can build the same commit into a different zip. With no copy to compare, that's not an attack.
	w.sweep()
	w.files["/dl/acme/lib/aaa.zip"] = []byte("rebuilt zip of the same commit")
	code, again := w.get(file)
	if code != 200 || again != "rebuilt zip of the same commit" {
		t.Fatalf("%d %q", code, again)
	}
	if w.incidents("hash-changed") != 0 {
		t.Fatal("the same commit shouldn't raise an incident")
	}
	if stored, err := w.s.storedHashes(t.Context(), "composer", "acme/lib", "1.0.0"); err != nil || len(stored) != 0 {
		t.Fatalf("a build's archive shouldn't be compared with the latest download: %v %v", stored, err)
	}
	// So clients aren't told a hash the next download might not match.
	if v := w.composerVersions("acme/lib")["1.0.0"]; v["dist"].(map[string]any)["shasum"] != "" {
		t.Fatalf("no hash should be promised: %v", v["dist"])
	}

	// The commit is still checked, so a tag moved to other code is refused.
	w.addComposer("acme/lib", []composerEntry{{Version: "1.0.0", Time: days(60), Ref: "bbb"}})
	w.cleanupAt(800 * 24 * time.Hour) // past the metadata cache as well
	w.s.gc(t.Context())
	if code, _ := w.get(file); code == 200 {
		t.Fatal("a moved tag was delivered")
	}
	if w.incidents("hash-changed") != 1 {
		t.Fatal("a moved tag should open an incident")
	}
}

func TestFirewallModeCompareAndManifestCheck(t *testing.T) {
	w := firewallWorld(t)
	w.addNPMArchive("cmp", []npmRel{{"1.0.0", 300, map[string]string{"index.js": "a\n"}}, {"1.1.0", 200, map[string]string{"index.js": "b\n"}}})
	w.get("/npm/cmp/-/cmp-1.1.0.tgz")
	if err := w.s.runManifestChecks(t.Context()); err != nil {
		t.Fatal(err)
	}
	var checks int
	w.s.db.QueryRow(`SELECT count(*) FROM manifest_checks WHERE name='cmp' AND version='1.1.0'`).Scan(&checks)
	if checks != 1 {
		t.Fatal("the manifest check should still run on the short-lived copy")
	}
	w.sweep()
	if code, page := w.page(w.adminBrowser(), "/diff/npm/cmp?to=1.1.0"); code != 200 || !strings.Contains(page, "line-add") {
		t.Fatalf("compare in firewall mode: %d", code)
	}
}

func TestFirewallModeSettingsAndUI(t *testing.T) {
	t.Setenv("PRATIQUE_LISTEN", "127.0.0.1:8484")
	t.Setenv("PRATIQUE_MODE", "firewall")
	c, err := configFromEnv()
	if err != nil || !c.Firewall {
		t.Fatalf("%+v %v", c.Firewall, err)
	}
	t.Setenv("PRATIQUE_S3_BUCKET", "packages")
	if _, err := configFromEnv(); err == nil || !strings.Contains(err.Error(), "S3") {
		t.Fatalf("S3 storage has no use here: %v", err)
	}
	t.Setenv("PRATIQUE_S3_BUCKET", "")
	t.Setenv("PRATIQUE_MODE", "gateway")
	if _, err := configFromEnv(); err == nil {
		t.Fatal("an unknown mode should be refused")
	}
	if _, _, err := parseConfigFile(writeConfig(t, "server: { mode: firewall }\n")); err != nil {
		t.Fatal(err)
	}

	w := firewallWorld(t)
	admin := w.adminBrowser()
	if code, _ := w.page(admin, "/storage"); code != http.StatusNotFound {
		t.Fatalf("storage page: %d", code)
	}
	for _, path := range []string{"/npm/@acme/x", "/composer/upload?version=1.0.0"} {
		req, _ := http.NewRequest(http.MethodPut, w.front.URL+path, strings.NewReader("{}"))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		msg, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(msg), "firewall mode") {
			t.Errorf("publishing to %s: %d %s", path, resp.StatusCode, msg)
		}
	}
	_, page := w.page(admin, "/connect")
	if strings.Contains(page, "Publish private packages") || strings.Contains(page, `href="/storage"`) {
		t.Fatal("publishing and storage shouldn't be offered")
	}
	if _, page := w.page(admin, "/"); strings.Contains(page, "Files stored") {
		t.Fatal("there's no stored file count to show")
	}
}

func TestFirewallModeSwitchingAnExistingServer(t *testing.T) {
	w := newWorld(t)
	w.addNPMSpec("older", []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a", License: "MIT"}})
	w.pulled("older", "1.0.0")
	w.s.cfg.Firewall = true
	if err := w.s.enterFirewallMode(t.Context()); err != nil {
		t.Fatal(err)
	}
	w.sweep()
	if evicted, ok := w.stored("older", "1.0.0"); evicted == 0 || ok {
		t.Fatalf("stored files should go: %d %v", evicted, ok)
	}
	w.s.db.Exec(`INSERT INTO private_files (eco, name, version, file, sha256, size, meta, publisher, published_at) VALUES ('npm','@acme/x','1.0.0','x.tgz',?,1,'','a',1)`, sampleSHA)
	if err := w.s.enterFirewallMode(t.Context()); err == nil || !strings.Contains(err.Error(), "private") {
		t.Fatalf("private packages exist nowhere else: %v", err)
	}
}
