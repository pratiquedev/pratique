package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/justpolidor/pratique/internal/blobstore"
)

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
	w.advance(intelMaxStale + time.Hour)
	if code, _ := w.get("/npm/thing"); code != 503 {
		t.Fatalf("OSV down with threat data older than the limit: %d", code)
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

func TestQuarantineRulesPrecedence(t *testing.T) {
	w := newWorld(t)
	w.addNPM("demo", "2.0.0", map[string]string{"1.0.0": oldTime, "2.0.0": newTime})
	admin := w.adminBrowser()
	set := func(eco, name, value, unit string) {
		t.Helper()
		code, body, _ := w.form(admin, "/settings/quarantine", url.Values{"eco": {eco}, "name": {name}, "value": {value}, "unit": {unit}})
		if code != 303 {
			t.Fatalf("set quarantine: %d %s", code, body)
		}
	}
	latest := func() any { return w.packument("demo")["dist-tags"].(map[string]any)["latest"] }

	if got := latest(); got != "1.0.0" {
		t.Fatalf("server default should hold 2.0.0, latest=%v", got)
	}
	set("npm", "", "12", "hours") // published a day ago, so a 12-hour window clears it
	if got := latest(); got != "2.0.0" {
		t.Fatalf("registry rule, latest=%v", got)
	}
	set("npm", "demo", "30", "days") // the package rule beats the registry rule
	if got := latest(); got != "1.0.0" {
		t.Fatalf("package rule, latest=%v", got)
	}
	set("npm", "demo", "0", "days") // zero means no quarantine, and it's not treated as unset
	if got := latest(); got != "2.0.0" {
		t.Fatalf("zero rule, latest=%v", got)
	}
	code, _, _ := w.form(admin, "/settings/quarantine/delete", url.Values{"eco": {"npm"}, "name": {"demo"}})
	if code != 303 {
		t.Fatalf("delete rule: %d", code)
	}
	set("npm", "", "30", "days")
	if got := latest(); got != "1.0.0" {
		t.Fatalf("after deleting the package rule, latest=%v", got)
	}
	// Python has its own setting.
	if q, source, _ := w.s.quarantineFor(t.Context(), "pypi", "x"); q != w.s.cfg.Quarantine || source != "default" {
		t.Fatalf("pypi inherited npm's rule: %v %s", q, source)
	}
	for _, bad := range []url.Values{
		{"eco": {"npm"}, "value": {"-1"}, "unit": {"days"}},
		{"eco": {"npm"}, "value": {"366"}, "unit": {"days"}},
		{"eco": {"npm"}, "value": {"abc"}, "unit": {"days"}},
		{"eco": {"nope"}, "value": {"1"}, "unit": {"days"}},
	} {
		if code, _, _ := w.form(admin, "/settings/quarantine", bad); code != 400 {
			t.Fatalf("%v accepted: %d", bad, code)
		}
	}
}

// Big writes reach the network immediately, so a check after the copy would be too late. The sizes
// below are the ones where every byte would otherwise be on the wire before the hash was compared.
func TestTamperedRemoteStorageNeverDeliversACompleteFile(t *testing.T) {
	for _, size := range []int{1, 100, 4096, 32 * 1024, 1 << 20} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			w := newWorld(t)
			good := bytes.Repeat([]byte("g"), size)
			sum, _, err := w.s.storeBlob(t.Context(), bytes.NewReader(good), nil)
			if err != nil {
				t.Fatal(err)
			}
			serve := func(store blobstore.Store) (int, []byte, error) {
				srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) { w.s.serveBlob(rw, r, sum) }))
				defer srv.Close()
				w.s.store = store
				resp, err := http.Get(srv.URL)
				if err != nil {
					return 0, nil, err
				}
				defer resp.Body.Close()
				b, err := io.ReadAll(resp.Body)
				return resp.StatusCode, b, err
			}
			real := w.s.store
			code, body, err := serve(fakeRemoteStore{Store: real})
			if err != nil || code != 200 || !bytes.Equal(body, good) {
				t.Fatalf("an intact file must be delivered: %d %d bytes %v", code, len(body), err)
			}
			evil := bytes.Repeat([]byte("e"), size)
			_, body, err = serve(fakeRemoteStore{Store: real, replace: evil})
			if err == nil && len(body) == size {
				t.Fatalf("the client received a complete tampered file of %d bytes", size)
			}
		})
	}
}

func TestRebuiltCompositeIncidentNotLost(t *testing.T) {
	// A refresh that both finds a new release and detects a moved tag used to lose the incident on
	// SQLite, because it wrote from a second connection while holding the first's write lock.
	w := newWorld(t)
	w.addComposer("acmecorp/lib", []composerEntry{{Version: "1.0.0", Time: oldTime, Ref: "good"}})
	w.composerVersions("acmecorp/lib")
	w.addComposer("acmecorp/lib", []composerEntry{{Version: "1.0.1", Time: oldTime}, {Version: "1.0.0", Time: oldTime, Ref: "evil"}})
	w.advance(10 * time.Minute)
	if code, _ := w.get("/composer/p2/acmecorp/lib.json"); code != 403 && code != 200 {
		t.Fatalf("metadata: %d", code)
	}
	if w.incidents("hash-changed") != 1 {
		t.Fatal("incident lost")
	}
}

func TestBackdatedReleaseGetsAQuarantine(t *testing.T) {
	w := newWorld(t)
	w.addNPM("seen", "1.0.0", map[string]string{"1.0.0": oldTime})
	w.packument("seen")
	w.advance(10 * time.Minute)

	// A compromised registry slips in a new version dated long before the listing above.
	w.addNPM("seen", "9.9.9", map[string]string{"1.0.0": oldTime, "9.9.9": oldTime})
	if code, body := w.get("/npm/seen/-/seen-9.9.9.tgz"); code != 403 || !strings.Contains(body, "quarantine") {
		t.Fatalf("backdated: %d %s", code, body)
	}
	var incidents int
	w.s.db.QueryRow(`SELECT count(*) FROM incidents WHERE kind='backdated' AND name='seen' AND version='9.9.9'`).Scan(&incidents)
	if incidents != 1 {
		t.Fatalf("%d incidents", incidents)
	}
	// Versions it already knew are untouched, and the clock runs from when it first appeared.
	if code, _ := w.get("/npm/seen/-/seen-1.0.0.tgz"); code != 200 {
		t.Fatalf("old version: %d", code)
	}
	w.advance(8 * 24 * time.Hour)
	if code, _ := w.get("/npm/seen/-/seen-9.9.9.tgz"); code != 200 {
		t.Fatalf("after its quarantine: %d", code)
	}
}

func TestIdlePackagesKeepTheirUpstreamDates(t *testing.T) {
	w := newWorld(t)
	w.addNPM("idle", "1.0.0", map[string]string{"1.0.0": oldTime})
	w.packument("idle")
	w.advance(60 * 24 * time.Hour)
	// Published well after anyone last asked about this package, so it really can be 30 days old.
	honest := clock.Add(30 * 24 * time.Hour).Format(time.RFC3339)
	w.addNPM("idle", "2.0.0", map[string]string{"1.0.0": oldTime, "2.0.0": honest})
	if code, body := w.get("/npm/idle/-/idle-2.0.0.tgz"); code != 200 {
		t.Fatalf("honest release: %d %s", code, body)
	}
	// A registry's replicas lagging by a few minutes isn't an attack either.
	w.advance(time.Hour)
	lagged := w.s.now().Add(-10 * time.Minute).Format(time.RFC3339)
	w.addNPM("idle", "3.0.0", map[string]string{"1.0.0": oldTime, "2.0.0": honest, "3.0.0": lagged})
	w.packument("idle")
	var incidents int
	w.s.db.QueryRow(`SELECT count(*) FROM incidents WHERE kind='backdated'`).Scan(&incidents)
	if incidents != 0 {
		t.Fatalf("%d incidents", incidents)
	}
}

func TestBackdatedPythonFileGetsAQuarantine(t *testing.T) {
	w := newWorld(t)
	old := "old_pkg-1.0.0-py3-none-any.whl"
	w.addPyPIFile("old-pkg", old, []byte("old"), oldTime)
	if code, _ := w.get("/pypi/files/old-pkg/" + old); code != 200 {
		t.Fatal(code)
	}
	w.advance(10 * time.Minute)
	// A new wheel added to the old release, with the old date, next to the original file.
	added := "old_pkg-1.0.0-cp312-none-any.whl"
	w.files["/f/"+added] = []byte("evil")
	w.docs["/simple/old-pkg/"] = fmt.Sprintf(`{"name":"old-pkg","versions":["1.0.0"],"files":[
		{"filename":%q,"url":%q,"hashes":{"sha256":%q},"upload-time":%q},
		{"filename":%q,"url":%q,"hashes":{"sha256":%q},"upload-time":%q}]}`,
		old, w.up.URL+"/f/"+old, hexsum([]byte("old")), oldTime, added, w.up.URL+"/f/"+added, hexsum([]byte("evil")), oldTime)
	if code, body := w.get("/pypi/files/old-pkg/" + added); code != 403 || !strings.Contains(body, "quarantine") {
		t.Fatalf("added wheel: %d %s", code, body)
	}
	if code, _ := w.get("/pypi/files/old-pkg/" + old); code != 200 {
		t.Fatalf("original wheel: %d", code)
	}
}

func TestSimultaneousFirstDownloadsGetTheSameBytes(t *testing.T) {
	w := newWorld(t)
	w.addComposer("vendor/lib", []composerEntry{{Version: "1.0.0", Time: oldTime, Ref: "abc"}})
	rt := &splitTransport{base: http.DefaultTransport}
	rt.gate.Add(2)
	w.s.http.Transport = rt
	out := make([]string, 2)
	var wg sync.WaitGroup
	for i := range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, out[i] = w.get("/composer/dists/vendor/lib/1.0.0.zip")
		}()
	}
	wg.Wait()
	_, third := w.get("/composer/dists/vendor/lib/1.0.0.zip")
	if out[0] != out[1] || out[0] != third || !strings.HasPrefix(third, "archive-") {
		t.Fatalf("%q %q %q", out[0], out[1], third)
	}
}

func TestHeadIsntADownload(t *testing.T) {
	w := newWorld(t)
	w.addNPM("demo", "1.0.0", map[string]string{"1.0.0": oldTime})
	req, _ := http.NewRequest("HEAD", w.front.URL+"/npm/demo/-/demo-1.0.0.tgz", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || w.events("cleared") != 0 {
		t.Fatalf("%d, %d downloads", resp.StatusCode, w.events("cleared"))
	}
	if code, _ := w.get("/npm/demo/-/demo-1.0.0.tgz"); code != 200 || w.events("cleared") != 1 {
		t.Fatalf("GET: %d, %d downloads", code, w.events("cleared"))
	}
}

func TestResolvedIncidentReopensOnlyForSomethingNew(t *testing.T) {
	w := newWorld(t)
	ctx := t.Context()
	open := func() (int, bool) {
		var n int
		var resolved int64
		w.s.db.QueryRow(`SELECT count(*), coalesce(max(resolved_at),0) FROM incidents WHERE name='demo'`).Scan(&n, &resolved)
		return n, resolved == 0
	}
	if !w.s.openIncident(ctx, "hash-changed", "npm", "demo", "1.0.0", "first") {
		t.Fatal("not opened")
	}
	if w.s.openIncident(ctx, "hash-changed", "npm", "demo", "1.0.0", "second, while open") {
		t.Fatal("an open incident alerted again")
	}
	if _, err := w.s.db.Exec(`UPDATE incidents SET resolved_at=1 WHERE name='demo'`); err != nil {
		t.Fatal(err)
	}
	if w.s.openIncident(ctx, "hash-changed", "npm", "demo", "1.0.0", "first") {
		t.Fatal("the same thing reopened a resolved incident")
	}
	if !w.s.openIncident(ctx, "hash-changed", "npm", "demo", "1.0.0", "something new") {
		t.Fatal("something new didn't reopen it")
	}
	if n, isOpen := open(); n != 1 || !isOpen {
		t.Fatalf("%d incidents, open %v", n, isOpen)
	}
}

func TestQuarantineIsSetFromThePackage(t *testing.T) {
	w := newWorld(t)
	admin := w.adminBrowser()
	following := *admin
	following.CheckRedirect = nil
	open := func(c *http.Client, path string) (string, string) {
		resp, err := c.Get(w.front.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.Request.URL.Path, string(body)
	}
	w.addNPM("fresh", "1.0.0", map[string]string{"1.0.0": newTime})

	// Searching for a package nobody has requested opens it, looked up upstream.
	at, _ := open(&following, "/packages?q=fresh&eco=npm")
	_, body := open(&following, "/packages/npm/fresh?tab=policy")
	if at != "/packages/npm/fresh" || !strings.Contains(body, `action="/settings/quarantine"`) {
		t.Fatalf("at %s:\n%s", at, body)
	}
	if !strings.Contains(body, `value="7"`) {
		t.Fatal("the form should show the current window")
	}
	if _, page := open(&following, "/packages?q=not-on-any-registry&eco=npm"); !strings.Contains(page, "not found") {
		t.Fatalf("unknown package:\n%s", page)
	}
	// A reserved name is answered locally, and isn't looked up.
	before := w.upstream.Load()
	if _, page := open(&following, "/packages?q=acme-secret&eco=npm"); !strings.Contains(page, "is reserved") || w.upstream.Load() != before {
		t.Fatalf("reserved, upstream %d to %d:\n%s", before, w.upstream.Load(), page)
	}

	// A rule for a package that has never been downloaded takes effect and is easy to find again.
	if code, _ := w.get("/npm/fresh/-/fresh-1.0.0.tgz"); code != 403 {
		t.Fatalf("held: %d", code)
	}
	code, _, res := w.form(admin, "/settings/quarantine", url.Values{"eco": {"npm"}, "name": {"fresh"}, "value": {"1"}, "unit": {"hours"}, "back": {"package"}})
	if code != 303 || !strings.HasPrefix(res.Header.Get("Location"), "/packages/npm/fresh") {
		t.Fatalf("%d to %s", code, res.Header.Get("Location"))
	}
	if code, _ := w.get("/npm/fresh/-/fresh-1.0.0.tgz"); code != 200 {
		t.Fatalf("after the rule: %d", code)
	}
	if _, page := w.page(admin, "/packages"); !strings.Contains(page, "their own quarantine") || !strings.Contains(page, `href="/packages/npm/fresh"`) {
		t.Fatalf("list:\n%s", page)
	}
	if _, page := w.page(admin, "/settings"); strings.Contains(page, "Quarantine by package") || !strings.Contains(page, "Quarantine by registry") {
		t.Fatalf("settings:\n%s", page)
	}
	code, _, res = w.form(admin, "/settings/quarantine/delete", url.Values{"eco": {"npm"}, "name": {"fresh"}, "back": {"packages"}})
	if code != 303 || !strings.HasPrefix(res.Header.Get("Location"), "/packages") || strings.Contains(res.Header.Get("Location"), "fresh") {
		t.Fatalf("%d to %s", code, res.Header.Get("Location"))
	}
	if _, page := w.page(admin, "/packages"); strings.Contains(page, "their own quarantine") {
		t.Fatal("the rule should be gone")
	}

	// Viewers can see rules, but not change them.
	w.s.cfg.Allowed = []string{"@example.com"}
	w.form(admin, "/settings/quarantine", url.Values{"eco": {"npm"}, "name": {"fresh"}, "value": {"1"}, "unit": {"days"}})
	viewer := w.sessionFor("dev@example.com")
	if _, page := w.page(viewer, "/packages"); !strings.Contains(page, "their own quarantine") || strings.Contains(page, "/settings/quarantine/delete") {
		t.Fatalf("viewer's list:\n%s", page)
	}
	if _, page := w.page(viewer, "/packages/npm/fresh"); strings.Contains(page, `action="/settings/quarantine"`) {
		t.Fatal("viewers can't have the form")
	}

	// A rule in the config file is shown as such, without a form that would refuse the change.
	w.s.cfg.Managed = &managedSettings{File: "p.yaml", Quarantine: map[string]time.Duration{"npm\x00coded": time.Hour}}
	w.addNPM("coded", "1.0.0", map[string]string{"1.0.0": oldTime})
	if _, page := w.page(admin, "/packages/npm/coded?tab=policy"); !strings.Contains(page, "In code") || strings.Contains(page, `action="/settings/quarantine"`) {
		t.Fatalf("managed:\n%s", page)
	}
}

// Pratique never fetches a release that clients can't have. A compare, an exception request or an
// AI's question all stop short of downloading it.
func TestHeldReleasesAreNeverDownloaded(t *testing.T) {
	w := newWorld(t)
	w.addNPMArchive("waiting", []npmRel{
		{"1.0.0", 60, map[string]string{"index.js": "one\n"}},
		{"1.0.1", 1, map[string]string{"index.js": "two\n"}},
	})
	w.packument("waiting")
	admin := w.adminBrowser()
	before := w.upstream.Load()

	// Holding the newest release fetches nothing, even after asking for it in every way there is.
	if code, page := w.page(admin, "/diff/npm/waiting?to=1.0.1"); code != 200 || !strings.Contains(page, "downloaded it and can") {
		t.Fatalf("compare: %d", code)
	}
	w.form(admin, "/requests", url.Values{"eco": {"npm"}, "name": {"waiting"}, "version": {"1.0.1"}, "reason": {"please"}})
	agent := w.agent(w.agentToken(nil))
	callOK(t, agent, "get_release", rel("waiting", "1.0.1"))
	if text := callOK(t, agent, "diff_release", rel("waiting", "1.0.1")); !strings.Contains(text, "hasn't downloaded it") {
		t.Fatalf("diff_release: %s", text)
	}
	if got := w.upstream.Load(); got != before {
		t.Fatalf("%d upstream requests for a held release", got-before)
	}
	var stored int
	if err := w.s.db.QueryRow(`SELECT count(*) FROM artifacts WHERE name='waiting'`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != 0 {
		t.Fatalf("%d files stored for a held release", stored)
	}

	// A release reported as malware isn't fetched even if a person allows it.
	w.addNPMArchive("marked", []npmRel{
		{"1.0.0", 60, map[string]string{"index.js": "one\n"}},
		{"1.0.1", 30, map[string]string{"index.js": "two\n"}},
	})
	w.osv["marked"] = `{"vulns":[{"id":"MAL-9","affected":[{"package":{"name":"marked","ecosystem":"npm"},"versions":["1.0.1"]}]}]}`
	w.form(admin, "/overrides", url.Values{"eco": {"npm"}, "name": {"marked"}, "version": {"1.0.1"}, "action": {"allow"}, "reason": {"sure"}})
	if code, page := w.page(admin, "/diff/npm/marked?to=1.0.1"); code != 200 || !strings.Contains(page, "reported as malware") {
		t.Fatalf("compare: %d", code)
	}
	if err := w.s.db.QueryRow(`SELECT count(*) FROM artifacts WHERE name='marked' AND version='1.0.1'`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != 0 {
		t.Fatal("a release reported as malware was downloaded")
	}

	// Comparing is available once a release is cleared, which a person's allow also does.
	w.form(admin, "/overrides", url.Values{"eco": {"npm"}, "name": {"waiting"}, "version": {"1.0.1"}, "action": {"allow"}, "reason": {"checked"}})
	if code, page := w.page(admin, "/diff/npm/waiting?to=1.0.1"); code != 200 || !strings.Contains(page, "line-add") {
		t.Fatalf("compare after an allow: %d", code)
	}
}

// A refused download tells the developer why, in the form their client shows, and links to that version.
func TestRefusalsReachTheDeveloper(t *testing.T) {
	w := newWorld(t)
	w.addNPMSpec("fresh-one", []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a", License: "MIT"}, {Version: "1.1.0", Time: days(1), Publisher: "a", License: "MIT"}})
	resp, err := http.Get(w.front.URL + "/npm/fresh-one/-/fresh-one-1.1.0.tgz")
	if err != nil {
		t.Fatal(err)
	}
	var body struct{ Error string }
	json.NewDecoder(resp.Body).Decode(&body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(resp.Header.Get("Content-Type"), "json") ||
		!strings.Contains(body.Error, "in quarantine until") || !strings.Contains(body.Error, "/packages/npm/fresh-one?version=1.1.0#why") {
		t.Fatalf("npm prints the error field: %d %q", resp.StatusCode, body.Error)
	}
	w.addNPMSpec("bad-one", []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a", License: "MIT"}})
	w.osv["bad-one"] = `{"vulns":[{"id":"MAL-7","summary":"Malicious code","affected":[{"package":{"name":"bad-one","ecosystem":"npm"},"versions":["1.0.0"]}]}]}`
	_, text := w.get("/npm/bad-one/-/bad-one-1.0.0.tgz")
	if !strings.Contains(text, "treat that machine as compromised") {
		t.Fatalf("malware should say what to do: %s", text)
	}
}
