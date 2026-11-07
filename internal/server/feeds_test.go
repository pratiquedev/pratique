package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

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
	// A package removed from a healthy list is no longer refused.
	list = "# nothing\n"
	w.s.syncCustomFeeds(t.Context())
	if code, _ := w.get("/npm/bad-one-version/-/bad-one-version-1.1.0.tgz"); code != 200 {
		t.Fatalf("removed from the list: %d", code)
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
