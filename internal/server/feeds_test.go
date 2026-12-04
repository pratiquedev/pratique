package server

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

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
	w.docs["/Maven/modified_id.csv"] = "2026-05-31T10:00:00Z,OLD-6\n"
	w.docs["/NuGet/modified_id.csv"] = "2026-05-31T10:00:00Z,OLD-7\n"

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

func TestUnreadableOSVRecordIsSkipped(t *testing.T) {
	got, err := parseOSVFeed("vendor", []byte(`[{"id":"BAD","affected":"not a list"},
		{"id":"GOOD","affected":[{"package":{"name":"evil","ecosystem":"npm"},"versions":["1.0.0"]}]}]`))
	if err != nil || len(got[feedKey{"npm", "evil"}]) != 1 {
		t.Fatalf("custom feed with one bad record: %v %v", got, err)
	}

	w := newWorld(t)
	w.addNPM("sleeper", "1.0.0", map[string]string{"1.0.0": oldTime})
	if code, _ := w.get("/npm/sleeper/-/sleeper-1.0.0.tgz"); code != 200 {
		t.Fatalf("pull: %d", code)
	}
	for _, eco := range []string{"npm", "PyPI", "Packagist", "Go", "Maven", "NuGet"} {
		w.docs["/"+eco+"/modified_id.csv"] = "2026-05-31T10:00:00Z,OLD-1\n"
	}
	if err := w.s.syncFeed(t.Context()); err != nil {
		t.Fatal(err)
	}
	const record = `{"id":"MAL-NEW","summary":"Malicious code","affected":[{"package":{"name":"sleeper","ecosystem":"npm"},"versions":["1.0.0"]}]}`
	w.osv["sleeper"] = `{"vulns":[` + record + `]}`
	w.docs["/npm/modified_id.csv"] = "2026-05-31T12:30:00Z,BAD-1\n2026-05-31T12:00:00Z,MAL-NEW\n2026-05-31T10:00:00Z,OLD-1\n"
	w.docs["/npm/BAD-1.json"] = `{"id":"BAD-1","affected":"not a list"}`
	w.docs["/npm/MAL-NEW.json"] = record
	if err := w.s.syncFeed(t.Context()); err != nil {
		t.Fatalf("one unreadable record stopped the feed: %v", err)
	}
	if n := w.incidents("malware-after-pull"); n != 1 {
		t.Fatalf("the readable record wasn't handled: %d incidents", n)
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

func TestCustomFeeds(t *testing.T) {
	w := newWorld(t)
	w.addNPM("listed", "1.0.0", map[string]string{"1.0.0": oldTime})
	w.addNPM("pulled-earlier", "1.0.0", map[string]string{"1.0.0": oldTime})
	w.addNPM("bad-one-version", "1.1.0", map[string]string{"1.0.0": oldTime, "1.1.0": oldTime})
	w.addNPM("from-osv", "1.0.0", map[string]string{"1.0.0": oldTime})
	if code, _ := w.get("/npm/pulled-earlier/-/pulled-earlier-1.0.0.tgz"); code != 200 {
		t.Fatal("pull")
	}
	list := "# our list\nnpm listed * Typosquat from incident 142\nnpm pulled-earlier * Found later\nnpm bad-one-version 1.1.0 Bad release\nnpm never-requested-here * Elsewhere\n"
	osv := `[{"id":"VEND-1","summary":"Vendor says so","affected":[{"package":{"name":"from-osv","ecosystem":"npm"},"versions":["1.0.0"]}]},
		{"id":"VEND-2","withdrawn":"2025-01-01T00:00:00Z","affected":[{"package":{"name":"listed","ecosystem":"npm"},"versions":["9.9.9"]}]}]`
	status := 200
	listSrv, osvSrv := feedServer(t, &list, &status), feedServer(t, &osv, &status)
	w.s.cfg.Managed = &managedSettings{File: "pratique.yaml", Feeds: []customFeed{
		{Name: "team", URL: listSrv.URL + "/list?key=SECRETKEY", Format: "blocklist"},
		{Name: "vendor", URL: osvSrv.URL, Format: "osv"},
	}}
	if err := w.s.syncCustomFeeds(t.Context()); err != nil {
		t.Fatal(err)
	}
	if code, body := w.get("/npm/listed/-/listed-1.0.0.tgz"); code != 403 || !strings.Contains(body, "team:listed") || !strings.Contains(body, "incident 142") {
		t.Fatalf("listed: %d %s", code, body)
	}
	if code, _ := w.get("/npm/bad-one-version/-/bad-one-version-1.1.0.tgz"); code != 403 {
		t.Fatalf("listed version: %d", code)
	}
	if code, _ := w.get("/npm/bad-one-version/-/bad-one-version-1.0.0.tgz"); code != 200 {
		t.Fatalf("other version: %d", code)
	}
	if code, body := w.get("/npm/from-osv/-/from-osv-1.0.0.tgz"); code != 403 || !strings.Contains(body, "vendor:VEND-1") {
		t.Fatalf("osv format: %d %s", code, body)
	}
	if w.incidents("malware-after-pull") != 1 {
		t.Fatal("a package pulled before it was listed needs an incident")
	}
	var queried int
	w.s.db.QueryRow(`SELECT count(*) FROM intel WHERE name='never-requested-here'`).Scan(&queried)
	if queried != 0 {
		t.Fatal("a listed package this server has never seen must cost no OSV query")
	}

	admin := w.adminBrowser()
	code, page := w.page(admin, "/feeds")
	if code != 200 || !strings.Contains(page, "OSV: npm") || !strings.Contains(page, ">team<") || !strings.Contains(page, "4 packages") {
		t.Fatalf("feeds page: %d", code)
	}
	if strings.Contains(page, "SECRETKEY") {
		t.Fatal("a feed's API key was shown")
	}

	// A failing feed reports it, and keeps protecting with the last good copy.
	status = 500
	if err := w.s.syncCustomFeeds(t.Context()); err != nil {
		t.Fatal(err)
	}
	if code, _ := w.get("/npm/listed/-/listed-1.0.0.tgz"); code != 403 {
		t.Fatalf("protection dropped when the feed failed: %d", code)
	}
	if _, page = w.page(admin, "/feeds"); !strings.Contains(page, "Failing") || !strings.Contains(page, "HTTP 500") || !strings.Contains(page, "4 packages") {
		t.Fatalf("failing feed page:\n%s", page)
	}
	// A broken file is a failure too, instead of an empty list that unblocks everything.
	status, list = 200, "npm listed\n"
	w.s.syncCustomFeeds(t.Context())
	if code, _ := w.get("/npm/listed/-/listed-1.0.0.tgz"); code != 403 {
		t.Fatalf("a malformed feed unblocked a package: %d", code)
	}
	// A list that suddenly empties keeps the last good copy, like any other failure.
	list = "# nothing\n"
	w.s.syncCustomFeeds(t.Context())
	if code, _ := w.get("/npm/listed/-/listed-1.0.0.tgz"); code != 403 {
		t.Fatalf("an emptied feed unblocked a package: %d", code)
	}
	if _, page = w.page(admin, "/feeds"); !strings.Contains(page, "no entries now") {
		t.Fatal("an emptied feed wasn't reported")
	}
	// A package removed from a healthy list is no longer refused.
	list = "npm listed * Typosquat from incident 142\n"
	w.s.syncCustomFeeds(t.Context())
	if code, _ := w.get("/npm/bad-one-version/-/bad-one-version-1.1.0.tgz"); code != 200 {
		t.Fatalf("removed from the list: %d", code)
	}
	// Removing a feed from the config file retires it, while other feeds stay.
	w.s.cfg.Managed.Feeds = w.s.cfg.Managed.Feeds[1:]
	if err := w.s.syncCustomFeeds(t.Context()); err != nil {
		t.Fatal(err)
	}
	if code, _ := w.get("/npm/listed/-/listed-1.0.0.tgz"); code != 200 {
		t.Fatalf("a retired feed still blocks: %d", code)
	}
	if code, _ := w.get("/npm/from-osv/-/from-osv-1.0.0.tgz"); code != 403 {
		t.Fatalf("the remaining feed stopped blocking: %d", code)
	}
	if redactFeedURL("https://u:p@x.example/a?key=1") != "https://…@x.example/a?…" {
		t.Fatalf("redact: %s", redactFeedURL("https://u:p@x.example/a?key=1"))
	}
}

func TestOSVCanBeTurnedOff(t *testing.T) {
	w := newWorld(t)
	w.addNPM("hijacked", "1.0.0", map[string]string{"1.0.0": oldTime})
	w.osv["hijacked"] = `{"vulns":[{"id":"MAL-1","affected":[{"package":{"name":"hijacked","ecosystem":"npm"},"versions":["1.0.0"]}]}]}`
	if code, _ := w.get("/npm/hijacked/-/hijacked-1.0.0.tgz"); code != 403 {
		t.Fatal("on by default")
	}
	w.s.cfg.Managed = &managedSettings{File: "x", OSVDisabled: true}
	if code, _ := w.get("/npm/hijacked/-/hijacked-1.0.0.tgz"); code != 200 {
		t.Fatalf("off: %d", code)
	}
	if err := w.s.syncFeed(t.Context()); err != nil {
		t.Fatalf("the feed must not run: %v", err)
	}
	if _, page := w.page(w.adminBrowser(), "/feeds"); !strings.Contains(page, "OSV is turned off") {
		t.Fatal("the page must warn that OSV is off")
	}
}

func TestMalwareRecordMatchesEverySpellingOfAPythonName(t *testing.T) {
	for _, spelled := range []string{"evil-pkg", "evil_pkg", "evil.pkg", "Evil_Pkg"} {
		w := newWorld(t)
		w.addPyPIFile("evil-pkg", "evil_pkg-1.0.0-py3-none-any.whl", []byte("payload"), oldTime)
		w.osv["evil-pkg"] = fmt.Sprintf(`{"vulns":[{"id":"MAL-2026-1","summary":"Malicious code","affected":[{"package":{"name":%q,"ecosystem":"PyPI"},"versions":["1.0.0"]}]}]}`, spelled)
		code, body := w.get("/pypi/files/evil-pkg/evil_pkg-1.0.0-py3-none-any.whl")
		if code != 403 || !strings.Contains(body, "MAL-2026-1") {
			t.Fatalf("record spelled %q: got %d %q", spelled, code, body)
		}
	}
}

func TestFeedCantRedirectElsewhereOrQuoteResponses(t *testing.T) {
	w := newWorld(t)
	internal := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		io.WriteString(rw, "internal-secret-value and more\n")
	}))
	defer internal.Close()
	redirecting := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		http.Redirect(rw, r, internal.URL, http.StatusFound)
	}))
	defer redirecting.Close()
	for _, u := range []string{redirecting.URL, internal.URL} {
		w.s.cfg.Managed = &managedSettings{File: "p.yaml", Feeds: []customFeed{{Name: "vendor", URL: u, Format: "blocklist"}}}
		if err := w.s.syncCustomFeeds(t.Context()); err != nil {
			t.Fatal(err)
		}
		var last string
		w.s.db.QueryRow(`SELECT last_error FROM feed_status WHERE feed='vendor'`).Scan(&last)
		if last == "" || strings.Contains(last, "internal-secret-value") {
			t.Fatalf("%s: last_error %q", u, last)
		}
	}
}
