package server

import (
	"context"
	"encoding/csv"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// You can reach everything that's held, and search it, with each list keeping its place.
func TestBlockedListIsPagedAndSearchable(t *testing.T) {
	w := newWorld(t)
	w.logBlocked("waiting", "held", blockedExceptionsPageSize+5)
	admin := w.adminBrowser()
	_, page := w.page(admin, "/exceptions")
	if !strings.Contains(page, fmt.Sprintf("Showing 1 to %d of %d", blockedExceptionsPageSize, blockedExceptionsPageSize+5)) {
		t.Fatal("the held list should have pages")
	}
	if !strings.Contains(page, `href="/exceptions?held=2#held"`) {
		t.Fatal("the next page should come back to the same list")
	}
	seen := map[string]bool{}
	for _, path := range []string{"/exceptions", "/exceptions?held=2"} {
		_, page := w.page(admin, path)
		for i := range blockedExceptionsPageSize + 5 {
			if name := fmt.Sprintf("waiting-%02d", i); strings.Contains(page, ">"+name+"<") {
				seen[name] = true
			}
		}
	}
	if len(seen) != blockedExceptionsPageSize+5 {
		t.Fatalf("every package should be reachable, got %d", len(seen))
	}
	_, page = w.page(admin, "/exceptions?q=waiting-07")
	if !strings.Contains(page, ">waiting-07<") || strings.Contains(page, ">waiting-08<") {
		t.Fatal("search should narrow the list")
	}
	if _, page := w.page(admin, "/exceptions?q=nothing-here"); !strings.Contains(page, "Nothing held matches") {
		t.Fatal("an empty search should say so")
	}
}

func TestListingEventsNameEveryClientAndReadClearly(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	log := func(actor string) {
		w.s.logEventOnce(ctx, event{Actor: actor, Eco: "npm", Name: "shared", Version: "2.1.4", Action: "refused", Rule: "malware",
			Detail: "3 of 66 versions withheld from metadata. Newest: known malware (MAL-1): Bad"})
	}
	log("ci-web")
	log("ci-web") // the same client again is noise
	log("alice")  // another client is a fact the audit log must keep
	var rows int
	if err := w.s.db.QueryRow(`SELECT count(*) FROM events WHERE name='shared'`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 2 {
		t.Fatalf("one row per client: got %d", rows)
	}
	var who int
	if err := w.s.db.QueryRow(`SELECT count(DISTINCT actor) FROM events WHERE name='shared'`).Scan(&who); err != nil {
		t.Fatal(err)
	}
	if who != 2 {
		t.Fatalf("both clients should be recorded: %d", who)
	}

	_, page := w.page(w.adminBrowser(), "/activity")
	for _, want := range []string{"Known malware (MAL-1): Bad", "3 of 66 versions hidden from the list this client received, the newest being 2.1.4. The client didn&#39;t request a file."} {
		if !strings.Contains(page, want) {
			t.Fatalf("missing %q: %s", want, page)
		}
	}
	if strings.Contains(page, "withheld from metadata") {
		t.Fatal("the stored wording shouldn't reach the page")
	}

	for _, c := range []struct {
		e    event
		want string
	}{
		{event{Version: "1.0.2", Detail: "1 of 289 versions withheld from metadata. Newest: in quarantine"}, "1 of 289 versions hidden from the list this client received: 1.0.2. The client didn't request a file."},
		{event{Detail: "34 of 4298 files withheld from metadata. Newest: odd"}, "34 of 4298 files hidden from the list this client received. The client didn't request a file."},
		{event{Version: "1", Detail: "2 of 3 versions withheld from metadata. Newest: first line\nsecond line"}, "2 of 3 versions hidden from the list this client received, the newest being 1. The client didn't request a file."},
	} {
		got := eventListing(c.e)
		if got == nil || got.Note != c.want {
			t.Fatalf("%q: %+v", c.e.Detail, got)
		}
	}
	if eventListing(event{Detail: "blocked by the malware rule"}) != nil {
		t.Fatal("other events keep their own text")
	}
}

func TestDownloadsShowWhoPulledWhat(t *testing.T) {
	w := newWorld(t)
	w.addNPM("alpha", "2.0.0", map[string]string{"1.0.0": oldTime, "2.0.0": oldTime})
	w.addNPM("beta", "1.0.0", map[string]string{"1.0.0": oldTime})
	w.s.cfg.AllowAnonymous = false
	w.s.cfg.Allowed = []string{"@example.com"}
	admin := w.adminBrowser()
	person := w.mintToken(w.sessionFor("dev@example.com"), url.Values{"name": {"laptop"}, "expires_days": {"30"}})
	bot := w.mintToken(admin, url.Values{"name": {"release-ci"}, "kind": {"bot"}, "expires_days": {"30"}})
	auth := func(t string) []string { return []string{"Authorization", "Bearer " + t} }
	w.get("/npm/alpha/-/alpha-1.0.0.tgz", auth(person)...)
	w.get("/npm/alpha/-/alpha-2.0.0.tgz", auth(bot)...)
	w.get("/npm/beta/-/beta-1.0.0.tgz", auth(bot)...)

	if code, _, _ := w.form(w.sessionFor("dev@example.com"), "/tokens", url.Values{"name": {"x"}, "kind": {"bot"}, "expires_days": {"30"}}); code != 403 {
		t.Fatalf("only admins make bot tokens: %d", code)
	}

	code, page := w.page(admin, "/activity?status=cleared")
	if code != 200 || !strings.Contains(page, "dev@example.com (laptop)") || !strings.Contains(page, "bot:release-ci") || !strings.Contains(page, "3 downloads") {
		t.Fatalf("downloads: %d\n%s", code, page)
	}
	_, page = w.page(admin, "/activity?status=cleared&actor="+url.QueryEscape("bot:release-ci"))
	if !strings.Contains(page, "2 downloads") || strings.Contains(page, `>1.0.0</td>`) && !strings.Contains(page, "beta") {
		t.Fatalf("by person:\n%s", page)
	}
	_, page = w.page(admin, "/activity?status=cleared&package=alph&version=1.0.0")
	if !strings.Contains(page, "1 download") || !strings.Contains(page, "dev@example.com") {
		t.Fatalf("by version:\n%s", page)
	}
	if _, page = w.page(admin, "/activity?status=cleared&package=nothing-like-this"); !strings.Contains(page, "No downloads match") {
		t.Fatal("empty result")
	}
	// Filters are parameters, whatever they contain.
	if code, _ := w.page(admin, "/activity?status=cleared&package="+url.QueryEscape("' OR 1=1 --")+"&actor="+url.QueryEscape("x' OR 'a'='a")); code != 200 {
		t.Fatalf("hostile search: %d", code)
	}

	resp, err := admin.Get(w.front.URL + "/activity.csv?status=cleared&package=alpha")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	rows, err := csv.NewReader(resp.Body).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 || rows[0][1] != "who" || !strings.HasPrefix(resp.Header.Get("Content-Disposition"), "attachment") {
		t.Fatalf("csv: %v", rows)
	}
	if rows[1][7] == "" || rows[1][4] != "alpha" {
		t.Fatalf("csv row: %v", rows[1])
	}
	if csvSafe("=cmd()") != "'=cmd()" || csvSafe("@scope/pkg") != "'@scope/pkg" || csvSafe("plain") != "plain" {
		t.Fatal("spreadsheet formulas must be neutralized")
	}
}

// The page says what's blocked now. The log says what happened, and the two drift apart.
func TestBlockedPageShowsCurrentState(t *testing.T) {
	w := newWorld(t)
	logMeta := func(name, version, action, rule string) {
		w.s.logEvent(t.Context(), event{Actor: "dev", Eco: "npm", Name: name, Version: version, Action: action, Rule: rule, Detail: "1 of 3 versions withheld from metadata. Newest: logged reason"})
	}
	// An old version withheld from metadata, while clients get a newer one: nobody is affected.
	w.addNPMSpec("oldonly", []npmSpec{{Version: "0.1.0", Time: days(900), Publisher: "a"}, {Version: "1.0.0", Time: days(30), Publisher: "a"}})
	w.s.db.Exec(`INSERT INTO overrides (eco, name, version, action, reason, actor, created_at) VALUES ('npm','oldonly','0.1.0','block','old','admin',0)`)
	logMeta("oldonly", "0.1.0", "refused", "override")
	// The same, but asked for directly: someone really wanted it.
	w.addNPMSpec("direct", []npmSpec{{Version: "0.1.0", Time: days(900), Publisher: "a"}, {Version: "1.0.0", Time: days(30), Publisher: "a"}})
	w.s.db.Exec(`INSERT INTO overrides (eco, name, version, action, reason, actor, created_at) VALUES ('npm','direct','0.1.0','block','do not use','admin',0)`)
	if code, _ := w.get("/npm/direct/-/direct-0.1.0.tgz"); code != 403 {
		t.Fatal("direct")
	}
	// An old entry with no version, from files nobody can install.
	w.addNPMSpec("noversion", []npmSpec{{Version: "1.0.0", Time: days(30), Publisher: "a"}})
	logMeta("noversion", "", "refused", "no-version")
	// Held when logged, and cleared since.
	w.addNPMSpec("clearedsince", []npmSpec{{Version: "1.0.0", Time: days(30), Publisher: "a"}})
	logMeta("clearedsince", "1.0.0", "held", "quarantine")
	// Removed upstream since.
	w.addNPMSpec("removed", []npmSpec{{Version: "1.0.0", Time: days(30), Publisher: "a"}})
	logMeta("removed", "9.9.9", "refused", "override")
	// The newest release, in quarantine, so it changes what clients get.
	w.addNPMSpec("heldnow", []npmSpec{{Version: "1.0.0", Time: days(30), Publisher: "a"}, {Version: "1.1.0", Time: days(1), Publisher: "a"}})
	logMeta("heldnow", "1.1.0", "held", "quarantine")
	// Old, but malware always counts.
	w.addNPMSpec("oldmalware", []npmSpec{{Version: "0.1.0", Time: days(900), Publisher: "a"}, {Version: "1.0.0", Time: days(30), Publisher: "a"}})
	w.osv["oldmalware"] = `{"vulns":[{"id":"MAL-44","affected":[{"package":{"name":"oldmalware","ecosystem":"npm"},"versions":["0.1.0"]}]}]}`
	logMeta("oldmalware", "0.1.0", "refused", "malware")

	code, page := w.page(w.adminBrowser(), "/exceptions")
	if code != 200 {
		t.Fatalf("page: %d", code)
	}
	// Hand-made blocks are also listed further down, so only the blocked sections are compared.
	start, end := strings.Index(page, "Refused now"), strings.Index(page, "Allowed by exception")
	if start < 0 || end < start {
		t.Fatal("page layout changed")
	}
	blocked := page[start:end]
	for _, gone := range []string{">oldonly<", ">noversion<", ">clearedsince<", ">removed<", "logged reason"} {
		if strings.Contains(blocked, gone) {
			t.Errorf("%s shouldn't be listed", gone)
		}
	}
	for _, want := range []string{">direct<", "do not use", ">heldnow<", "In quarantine until", ">oldmalware<", "MAL-44"} {
		if !strings.Contains(blocked, want) {
			t.Errorf("missing %s", want)
		}
	}
	if !strings.Contains(page, `<span class="code">1.0.0</span>`) {
		t.Error("the page must say what clients get instead")
	}
}

// The list has a limit, and hitting it must never make the page wrongly say nothing is refused.
func TestBlockedPageNeverHidesRefusalsBehindHeldReleases(t *testing.T) {
	w := newWorld(t)
	w.addNPMSpec("oldmalware", []npmSpec{{Version: "0.1.0", Time: days(900), Publisher: "a"}, {Version: "1.0.0", Time: days(30), Publisher: "a"}})
	w.osv["oldmalware"] = `{"vulns":[{"id":"MAL-44","affected":[{"package":{"name":"oldmalware","ecosystem":"npm"},"versions":["0.1.0"]}]}]}`
	w.s.logEvent(t.Context(), event{Actor: "dev", Eco: "npm", Name: "oldmalware", Version: "0.1.0", Action: "refused", Rule: "malware", Detail: "1 of 2 versions withheld from metadata. Newest: x"})
	defer func(n int) { maxBlockedPackages = n }(maxBlockedPackages)
	maxBlockedPackages = 20
	for i := range maxBlockedPackages + 5 { // logged later, so these are the most recent
		name := fmt.Sprintf("busy%d", i)
		w.addNPMSpec(name, []npmSpec{{Version: "1.0.0", Time: days(30), Publisher: "a"}, {Version: "1.0.1", Time: days(1), Publisher: "a"}})
		w.s.logEvent(t.Context(), event{Actor: "dev", Eco: "npm", Name: name, Version: "1.0.1", Action: "held", Rule: "quarantine", Detail: "1 of 2 versions withheld from metadata. Newest: x"})
	}
	code, page := w.page(w.adminBrowser(), "/exceptions")
	if code != 200 || !strings.Contains(page, "MAL-44") {
		t.Fatalf("a refusal was hidden by newer held releases: %d", code)
	}
	if !strings.Contains(page, "This covers the 20 packages") {
		t.Fatal("the page must say when it isn't showing everything")
	}
}

func TestActivityIncludesDownloads(t *testing.T) {
	w := newWorld(t)
	admin := w.adminBrowser()
	w.addNPM("alpha", "1.0.0", map[string]string{"1.0.0": oldTime})
	w.addNPM("beta", "1.0.0", map[string]string{"1.0.0": newTime})
	for range activityPageSize + 5 {
		w.get("/npm/alpha/-/alpha-1.0.0.tgz")
	}
	w.get("/npm/beta/-/beta-1.0.0.tgz")

	if _, page := w.page(admin, "/activity"); strings.Contains(page, `href="/downloads"`) || !strings.Contains(page, "Refused") && !strings.Contains(page, "Held") {
		t.Fatalf("all activity:\n%s", page)
	}
	code, page := w.page(admin, "/activity?status=cleared&package=alph")
	want := fmt.Sprintf("%d downloads", activityPageSize+5)
	if code != 200 || !strings.Contains(page, want) || !strings.Contains(page, "Last download") {
		t.Fatalf("downloads tab:\n%s", page)
	}
	// Links keep the search, with their separators intact, and paging reaches the rest.
	if !strings.Contains(page, `href="/activity.csv?package=alph&amp;status=cleared"`) || !strings.Contains(page, `href="/activity?package=alph"`) {
		t.Fatalf("links:\n%s", page)
	}
	j := strings.Index(page, "Show older activity")
	if j < 0 {
		t.Fatal("no pager")
	}
	start := strings.LastIndex(page[:j], `href="`) + len(`href="`)
	next := strings.ReplaceAll(page[start:strings.Index(page[start:], `"`)+start], "&amp;", "&")
	if !strings.Contains(next, "before=") || !strings.Contains(next, "package=alph") || !strings.Contains(next, "status=cleared") {
		t.Fatalf("pager: %s", next)
	}
	if code, older := w.page(admin, next); code != 200 || !strings.Contains(older, "alpha") || strings.Contains(older, "Show older activity") {
		t.Fatalf("older: %d", code)
	}
	// Other tabs have a search too, and the export follows the tab.
	if _, page := w.page(admin, "/activity?status=held&package=beta"); !strings.Contains(page, "beta") || strings.Contains(page, "Last download") {
		t.Fatalf("held tab:\n%s", page)
	}
	resp, err := admin.Get(w.front.URL + "/activity.csv?status=held")
	if err != nil {
		t.Fatal(err)
	}
	csvBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(csvBody), "beta") || strings.Contains(string(csvBody), "alpha") {
		t.Fatalf("csv:\n%s", csvBody)
	}
	// Old links keep working.
	following := *admin
	following.CheckRedirect = nil
	resp, err = following.Get(w.front.URL + "/downloads?package=alph")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if q := resp.Request.URL; q.Path != "/activity" || q.Query().Get("status") != "cleared" || q.Query().Get("package") != "alph" {
		t.Fatalf("redirected to %s", q)
	}
	// Every filter is a parameter, and an unknown tab is just all activity.
	if code, _ := w.page(admin, "/activity?status="+url.QueryEscape("' OR 1=1 --")+"&package="+url.QueryEscape("' OR 1=1 --")); code != 200 {
		t.Fatalf("hostile search: %d", code)
	}
}

func TestPagerKeepsTheSearchAndStaysInRange(t *testing.T) {
	at := func(target string, total int) pager {
		return newPager(httptest.NewRequest(http.MethodGet, target, nil), total, 50)
	}
	p := at("/packages?q=vite&eco=npm&page=2&notice=x", 120)
	if p.Page != 2 || p.First != 51 || p.Last != 100 || p.Offset() != 50 {
		t.Fatalf("%+v", p)
	}
	if p.PrevHref != "/packages?eco=npm&q=vite" || p.NextHref != "/packages?eco=npm&page=3&q=vite" {
		t.Fatalf("links keep the search and drop the notice: %q %q", p.PrevHref, p.NextHref)
	}
	if p := at("/x?page=99", 120); p.Page != 3 || p.Last != 120 || p.NextHref != "" {
		t.Fatalf("past the end should show the last page: %+v", p)
	}
	for _, bad := range []string{"0", "-3", "soon", "99999999999999999999"} {
		if p := at("/x?page="+bad, 120); p.Page != 1 || p.Offset() != 0 {
			t.Errorf("page=%s: %+v", bad, p)
		}
	}
	if p := at("/x?page=5", 0); p.Page != 1 || p.First != 0 || p.NextHref != "" || p.PrevHref != "" {
		t.Fatalf("an empty list: %+v", p)
	}
	if p := at("/x", 50); p.NextHref != "" {
		t.Fatalf("exactly one page: %+v", p)
	}
}

func TestPackagesArePaged(t *testing.T) {
	w := newWorld(t)
	w.seedPackages("widget", 120)
	admin := w.adminBrowser()
	names := func(path string) (list []string, page string) {
		t.Helper()
		code, body := w.page(admin, path)
		if code != http.StatusOK {
			t.Fatalf("%s: %d", path, code)
		}
		for _, m := range rowLinks.FindAllStringSubmatch(body, -1) {
			list = append(list, m[1])
		}
		return list, body
	}
	seen := map[string]bool{}
	for n, want := range []int{50, 50, 20} {
		list, body := names(fmt.Sprintf("/packages?page=%d", n+1))
		if len(list) != want {
			t.Fatalf("page %d: %d rows", n+1, len(list))
		}
		for _, name := range list {
			if seen[name] {
				t.Fatalf("%s is on two pages", name)
			}
			seen[name] = true
		}
		if n == 0 && !strings.Contains(body, "Showing 1 to 50 of 120") {
			t.Fatal("the page should say how much there is")
		}
	}
	if len(seen) != 120 {
		t.Fatalf("every package should be reachable, got %d", len(seen))
	}

	// A search keeps its terms from page to page, with the exact name first.
	w.seedPackages("exact", 1)
	w.seedPackages("exact-000-more", 60)
	if code, _ := w.page(w.adminBrowser(), "/packages?q=exact-000&eco=npm"); code != http.StatusSeeOther {
		t.Fatalf("an exact name opens its package: %d", code)
	}
	list, body := names("/packages?q=exact-000&eco=npm&page=1")
	if len(list) != 50 || list[0] != "exact-000" {
		t.Fatalf("exact name should lead: %v", list[:3])
	}
	if !strings.Contains(body, `href="/packages?eco=npm&amp;page=2&amp;q=exact-000"`) {
		t.Fatal("the next page should keep the search")
	}
	// An existing package is never reported as unknown.
	if _, body := names("/packages?q=widget-119&eco=npm&page=1"); strings.Contains(body, "Nobody has requested") {
		t.Fatal("an existing package was reported as never requested")
	}
	// A name nobody has requested still goes to its page, on any page number.
	if code, _ := w.page(admin, "/packages?q=not-here&eco=npm&page=3"); code != http.StatusSeeOther {
		t.Fatalf("lookup: %d", code)
	}
}

func TestIncidentsRequestsAndTokensArePaged(t *testing.T) {
	w := newWorld(t)
	for i := range incidentsPageSize + 5 {
		w.s.openIncident(t.Context(), "hash-changed", "npm", fmt.Sprintf("inc-%02d", i), "1.0.0", "x")
	}
	for i := range requestsPageSize + 5 {
		status := "denied"
		if i == 0 { // the oldest, and still the first thing on the page
			status = "pending"
		}
		if _, err := w.s.db.Exec(`INSERT INTO requests (eco, name, version, reason, requester, created_at, status) VALUES ('npm',?,'1.0.0','r','dev@example.com',1,?)`, fmt.Sprintf("req-%02d", i), status); err != nil {
			t.Fatal(err)
		}
	}
	for i := range tokensPageSize + 5 {
		if _, err := w.s.createToken(t.Context(), "dev@example.com", fmt.Sprintf("tok-%02d", i), tokenOptions{}, 0); err != nil {
			t.Fatal(err)
		}
	}
	admin := w.adminBrowser()
	_, body := w.page(admin, "/incidents?page=2")
	if !strings.Contains(body, fmt.Sprintf("Showing %d to %d of %d", incidentsPageSize+1, incidentsPageSize+5, incidentsPageSize+5)) {
		t.Fatal("incidents should page")
	}
	_, body = w.page(admin, "/requests")
	if !strings.Contains(body, "req-00") || !strings.Contains(body, "rel=\"next\"") {
		t.Fatal("a waiting request must be on the first page, however old")
	}
	_, body = w.page(admin, "/tokens?page=2")
	if !strings.Contains(body, "tok-00") {
		t.Fatal("every token must be reachable, so it can be revoked")
	}
	// A token that's on a later page can still be revoked, and it returns to that page.
	var id int64
	if err := w.s.db.QueryRow(`SELECT id FROM tokens WHERE name='tok-00'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	_, _, resp := w.form(admin, fmt.Sprintf("/tokens/%d/revoke", id), url.Values{"page": {"2"}})
	if loc := resp.Header.Get("Location"); loc != "/tokens?page=2&notice=token-revoked" {
		t.Fatalf("redirect: %q", loc)
	}
}

// Held releases are far more common than refusals, and mustn't push one off the page.
func TestBlockedListKeepsRefusalsPastTheCutOff(t *testing.T) {
	w := newWorld(t)
	w.s.logEvent(t.Context(), event{Actor: "dev", Eco: "npm", Name: "refused-old", Version: "1.0.0", Action: "refused", Rule: "malware", Detail: "x"})
	defer func(n int) { maxBlockedRows = n }(maxBlockedRows)
	maxBlockedRows = 50
	for i := range maxBlockedRows + 5 {
		w.s.logEvent(t.Context(), event{Actor: "dev", Eco: "npm", Name: fmt.Sprintf("held-%03d", i), Version: "1.0.0", Action: "held", Rule: "quarantine", Detail: "x"})
	}
	rows, err := w.s.loggedBlocks(t.Context(), clock.Unix()-3600)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != maxBlockedRows || rows[0].Name != "refused-old" {
		t.Fatalf("got %d rows, first %q", len(rows), rows[0].Name)
	}
}

// Selecting a version explains its decision, rule by rule, in the order the policy runs.
func TestPackagePageExplainsAVersion(t *testing.T) {
	w := newWorld(t)
	w.addNPMSpec("waiting", []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a", License: "MIT"}, {Version: "1.1.0", Time: days(1), Publisher: "a", License: "MIT"}})
	w.packument("waiting")
	admin := w.adminBrowser()
	_, page := w.page(admin, "/packages/npm/waiting?version=1.1.0")
	for _, want := range []string{"Why <span class=\"mono\">1.1.0</span> is held", "Rule evaluation", "Known malware in OSV", `class="step-decided-held"`} {
		if !strings.Contains(page, want) {
			t.Fatalf("missing %q", want)
		}
	}
	if _, page := w.page(admin, "/packages/npm/waiting?d=held"); strings.Contains(page, `href="/packages/npm/waiting?version=1.0.0#why"`) {
		t.Fatal("the decision filter should hide cleared versions")
	}
	if code, _ := w.page(admin, "/packages/npm/waiting?tab=nonsense"); code != 200 {
		t.Fatalf("an unknown tab: %d", code)
	}
}

func TestActivityQueryBar(t *testing.T) {
	var f activitySearch
	f.parseQuery(`decision:(held OR refused) client:bot:ci* registry:python rule:malware lodash weird:thing`)
	if !slices.Equal(f.Actions, []string{"held", "refused"}) || f.ActorPrefix != "bot:ci" || f.Eco != "pypi" ||
		!slices.Equal(f.Rules, []string{"malware"}) || f.Package != "lodash" || len(f.Unknown) != 1 {
		t.Fatalf("%+v", f)
	}
	where, args := f.where(clock)
	if strings.Contains(where, "lodash") || strings.Contains(where, "bot:ci") || len(args) != 7 {
		t.Fatalf("values must be bound parameters: %s %v", where, args)
	}

	w := newWorld(t)
	w.addNPMSpec("seen", []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a", License: "MIT"}})
	w.get("/npm/seen/-/seen-1.0.0.tgz")
	admin := w.adminBrowser()
	_, page := w.page(admin, "/activity?q="+url.QueryEscape("decision:cleared package:seen"))
	if !strings.Contains(page, "1 event") || !strings.Contains(page, "seen") {
		t.Fatal("the query should find the download")
	}
	if _, page := w.page(admin, "/activity?q="+url.QueryEscape("decision:refused package:seen")); !strings.Contains(page, "0 events") {
		t.Fatal("a refused-only query shouldn't match a download")
	}
	var id int64
	w.s.db.QueryRow(`SELECT id FROM events WHERE action='cleared' AND name='seen'`).Scan(&id)
	code0, page := w.page(admin, fmt.Sprintf("/activity?event=%d", id))
	if code0 != 200 {
		t.Fatalf("event page: %d %d", code0, id)
	}
	for _, want := range []string{"Audit seq", "Chain hash", "Open package", "Same client", fmt.Sprintf("/activity/event.json?id=%d", id)} {
		if !strings.Contains(page, want) {
			t.Fatalf("the event panel lacks %q", want)
		}
	}
	code, body := w.page(admin, fmt.Sprintf("/activity/event.json?id=%d", id))
	if code != 200 || !strings.Contains(body, `"package": "seen"`) || !strings.Contains(body, `"seq": `) {
		t.Fatalf("json: %d %s", code, body)
	}
	if code, _ := w.page(admin, "/activity/event.json?id=999999"); code != http.StatusNotFound {
		t.Fatalf("missing event: %d", code)
	}
}

// An exception can be removed from the version it's on, not only from the Policy tab.
func TestExceptionRemovableFromItsVersion(t *testing.T) {
	w := newWorld(t)
	w.addNPMSpec("pinned", []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a", License: "MIT"}})
	admin := w.adminBrowser()
	_, _, resp := w.form(admin, "/overrides", url.Values{"eco": {"npm"}, "name": {"pinned"}, "version": {"1.0.0"}, "action": {"block"}, "reason": {"Testing"}, "expires_days": {"0"}})
	if loc := resp.Header.Get("Location"); !strings.Contains(loc, "?version=1.0.0&notice=exception-saved#why") {
		t.Fatalf("saving should return to the version: %s", loc)
	}
	_, page := w.page(admin, "/packages/npm/pinned")
	if !strings.Contains(page, "Blocked by a person") {
		t.Fatal("a block should read as what it did")
	}
	if !strings.Contains(page, "Remove exception<span class=\"sr\"> for 1.0.0") || !strings.Contains(page, `href="/packages/npm/pinned?tab=policy#exceptions"`) {
		t.Fatal("the versions table should offer to remove it")
	}
	w.form(admin, "/overrides/delete", url.Values{"eco": {"npm"}, "name": {"pinned"}, "version": {"1.0.0"}})
	if _, page := w.page(admin, "/packages/npm/pinned"); strings.Contains(page, "Remove exception") {
		t.Fatal("it should be gone")
	}
}

// Exception forms live in the version's explanation, and menus only link to them.
func TestExceptionFormsSitWithTheExplanation(t *testing.T) {
	w := newWorld(t)
	w.addNPMSpec("gated", []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a", License: "MIT"}, {Version: "1.1.0", Time: days(1), Publisher: "a", License: "MIT"}})
	admin := w.adminBrowser()
	_, page := w.page(admin, "/packages/npm/gated")
	if !strings.Contains(page, `href="/packages/npm/gated?version=1.1.0#exception"`) || strings.Contains(page, `action="/overrides"`) {
		t.Fatal("the row menu should link to the form, not hold it")
	}
	_, page = w.page(admin, "/packages/npm/gated?version=1.1.0")
	if !strings.Contains(page, `id="exception"`) || !strings.Contains(page, `action="/overrides"`) || !strings.Contains(page, "Allow 1.1.0") {
		t.Fatal("the explanation should hold the exception form")
	}
	w.s.cfg.Allowed = []string{"@example.com"}
	_, page = w.page(w.sessionFor("dev@example.com"), "/packages/npm/gated?version=1.1.0")
	if !strings.Contains(page, `action="/requests"`) || strings.Contains(page, `action="/overrides"`) {
		t.Fatal("a viewer gets the request form")
	}
	resp, err := admin.Get(w.front.URL + "/assets/app.js")
	if err != nil || resp.StatusCode != 200 || !strings.Contains(resp.Header.Get("Content-Type"), "javascript") {
		t.Fatalf("the script should be served: %v", err)
	}
	resp.Body.Close()
	resp, _ = admin.Get(w.front.URL + "/")
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") || strings.Contains(csp, "unsafe-inline") {
		t.Fatalf("csp: %s", csp)
	}
	resp.Body.Close()
}

// Holding a version someone already has says so, because the hold doesn't reach their copy.
func TestHeldVersionsSayWhoAlreadyHasThem(t *testing.T) {
	w := newWorld(t)
	w.addNPMSpec("late", []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a", License: "MIT"}, {Version: "1.1.0", Time: days(20), Publisher: "a", License: "MIT"}})
	w.get("/npm/late/-/late-1.1.0.tgz")
	admin := w.adminBrowser()
	w.form(admin, "/settings/quarantine", url.Values{"eco": {"npm"}, "name": {"late"}, "value": {"30"}, "unit": {"days"}, "back": {"package"}})
	_, page := w.page(admin, "/packages/npm/late")
	if !strings.Contains(page, "1 version now held or refused was already downloaded") || !strings.Contains(page, "Already pulled by anonymous") {
		t.Fatal("the page should warn that the hold doesn't reach existing copies")
	}
}

// One search box: an exact name opens its package in whichever registry, and an unknown name is offered
// in every registry where it's valid, rather than assumed to be npm.
func TestSearchLeadsToThePackage(t *testing.T) {
	w := newWorld(t)
	w.seedPackages("solo", 1)
	admin := w.adminBrowser()
	resp, err := admin.Get(w.front.URL + "/packages?q=solo-000")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if loc := resp.Header.Get("Location"); resp.StatusCode != http.StatusSeeOther || loc != "/packages/npm/solo-000" {
		t.Fatalf("%d to %s", resp.StatusCode, loc)
	}
	_, page := w.page(admin, "/packages?q=nobody-asked")
	for _, want := range []string{`href="/packages/npm/nobody-asked"`, `href="/packages/pypi/nobody-asked"`} {
		if !strings.Contains(page, want) {
			t.Fatalf("missing lookup %q", want)
		}
	}
	if strings.Contains(page, `id="tq"`) || strings.Contains(page, `id="q"`) {
		t.Fatal("there should be one search box, the sidebar's")
	}
}

// A new token comes with each tool's setting filled in, and developers aren't shown admin-only setup.
func TestTokenAndConnectGuideTheDeveloper(t *testing.T) {
	w := newWorld(t)
	w.s.cfg.Allowed = []string{"@example.com"}
	dev := w.sessionFor("dev@example.com")
	_, body, _ := w.form(dev, "/tokens", url.Values{"name": {"laptop"}, "expires_days": {"30"}})
	tok := regexp.MustCompile(`prq_[0-9a-f]+`).FindString(body)
	if tok == "" {
		t.Fatalf("no token shown: %s", body)
	}
	for _, want := range []string{"/npm/:_authToken=" + tok, "token:" + tok + "@", "UV_INDEX_PRATIQUE_PASSWORD=" + tok, `"password": "` + tok + `"`} {
		if !strings.Contains(html.UnescapeString(body), want) {
			t.Fatalf("the token page lacks %q", want)
		}
	}
	_, page := w.page(dev, "/connect")
	if strings.Contains(page, "Connect an AI for triage") || strings.Contains(page, "Publish private packages") {
		t.Fatal("admin-only setup shouldn't be offered to a developer")
	}
	if !strings.Contains(html.UnescapeString(page), "token: ${{ secrets.PRATIQUE_TOKEN }}") {
		t.Fatal("the GitHub Actions step should show the secret reference literally")
	}
	if !strings.Contains(page, `recorded as “anonymous”`) {
		t.Fatal("a server that accepts anonymous clients should still push tokens")
	}
	if _, page := w.page(w.adminBrowser(), "/connect"); !strings.Contains(page, "Connect an AI for triage") {
		t.Fatal("admins still see it")
	}
}

// A step the policy never reached is listed, and isn't styled like the hidden skip link.
func TestUnreachedStepsAreShown(t *testing.T) {
	w := newWorld(t)
	w.addNPMSpec("stopped", []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a", License: "MIT"}})
	admin := w.adminBrowser()
	w.form(admin, "/overrides", url.Values{"eco": {"npm"}, "name": {"stopped"}, "version": {"1.0.0"}, "action": {"block"}, "reason": {"no"}})
	_, page := w.page(admin, "/packages/npm/stopped?version=1.0.0")
	if strings.Count(page, `class="step-skip"`) != 9 || strings.Contains(page, `<li class="skip"`) {
		t.Fatal("the nine checks after the block should be listed as not reached")
	}
}

// The package page answers what a plain install gets, and hides columns with nothing to show.
func TestInstalledTodayAndColumns(t *testing.T) {
	rels := []release{
		{Version: "2.0.0-rc.1", Status: "cleared"},
		{Version: "1.10.0", Status: "held"},
		{Version: "1.9.0", Status: "cleared"},
		{Version: "1.2.0", Status: "cleared", Pulls30: 3},
	}
	got := installedToday("npm", rels)
	if got.Cleared.Version != "1.9.0" || got.Newest.Version != "1.10.0" {
		t.Fatalf("got %s and %s", got.Cleared.Version, got.Newest.Version)
	}
	if c := versionColumns(rels); c.Pinned || c.Provenance || !c.Pulls {
		t.Fatalf("columns: %+v", c)
	}
}

// Client addresses are for admins. Everyone else sees only their own.
func TestClientAddressesAreForAdmins(t *testing.T) {
	w := newWorld(t)
	w.s.cfg.Allowed = []string{"@example.com"}
	w.addNPM("left-pad", "1.0.0", map[string]string{"1.0.0": oldTime})
	ctx := t.Context()
	w.s.logEvent(ctx, event{Actor: "bob@example.com", IP: "203.0.113.7", Eco: "npm", Name: "left-pad", Version: "1.0.0", Action: "cleared", Rule: "", Detail: "ok"})
	w.s.logEvent(ctx, event{Actor: "ann@example.com", IP: "198.51.100.9", Eco: "npm", Name: "left-pad", Version: "1.0.0", Action: "cleared", Rule: "", Detail: "ok"})
	w.s.openIncident(ctx, "malware-after-pull", "npm", "left-pad", "1.0.0", "MAL-1")
	var bobEvent int64
	w.s.db.QueryRow(`SELECT id FROM events WHERE actor='bob@example.com'`).Scan(&bobEvent)
	pages := []string{"/activity", "/activity.csv", fmt.Sprintf("/activity/event.json?id=%d", bobEvent), fmt.Sprintf("/activity?event=%d", bobEvent), "/packages/npm/left-pad?tab=audit", "/incidents"}

	viewer := w.sessionFor("ann@example.com")
	if code, _ := w.page(viewer, "/people"); code != http.StatusForbidden {
		t.Fatalf("ann must not be an admin: %d", code)
	}
	for _, p := range pages {
		code, body := w.page(viewer, p)
		if code != 200 || strings.Contains(body, "203.0.113.7") {
			t.Fatalf("%s showed someone else's address to a viewer: %d", p, code)
		}
	}
	if _, body := w.page(viewer, fmt.Sprintf("/activity/event.json?id=%d", bobEvent)); !strings.Contains(body, `"hash": ""`) {
		t.Fatalf("the hash, which covers the address, was shown: %s", body)
	}
	if _, body := w.page(viewer, "/activity"); !strings.Contains(body, "198.51.100.9") {
		t.Fatal("a viewer should still see their own address")
	}
	var annEvent int64
	w.s.db.QueryRow(`SELECT id FROM events WHERE actor='ann@example.com'`).Scan(&annEvent)
	if _, body := w.page(viewer, fmt.Sprintf("/activity/event.json?id=%d", annEvent)); !strings.Contains(body, `"hash": ""`) || !strings.Contains(body, `"prev": ""`) {
		t.Fatalf("a viewer's own event showed hashes, and its prev is someone else's hash: %s", body)
	}
	admin := w.adminBrowser()
	for _, p := range pages {
		if code, body := w.page(admin, p); code != 200 || !strings.Contains(body, "203.0.113.7") {
			t.Fatalf("%s hid the address from an admin: %d", p, code)
		}
	}
}

// The incidents page reads every incident's downloads in one query, so each must keep its own.
func TestIncidentPullersStayWithTheirIncident(t *testing.T) {
	w := newWorld(t)
	ctx := t.Context()
	w.s.logEvent(ctx, event{Actor: "one@example.com", Eco: "npm", Name: "twin", Version: "1.0.0", Action: "cleared"})
	w.s.logEvent(ctx, event{Actor: "two@example.com", Eco: "npm", Name: "twin", Version: "2.0.0", Action: "cleared"})
	w.s.logEvent(ctx, event{Actor: "three@example.com", Eco: "pypi", Name: "twin", Version: "1.0.0", Action: "cleared"})
	for _, in := range []struct{ eco, version string }{{"npm", "1.0.0"}, {"npm", "2.0.0"}, {"pypi", "1.0.0"}} {
		w.s.openIncident(ctx, "malware-after-pull", in.eco, "twin", in.version, "MAL-1")
	}
	list := []incident{{Eco: "npm", Name: "twin", Version: "1.0.0"}, {Eco: "npm", Name: "twin", Version: "2.0.0"}, {Eco: "pypi", Name: "twin", Version: "1.0.0"}}
	if err := w.s.incidentPullers(ctx, list); err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"one@example.com", "two@example.com", "three@example.com"} {
		if len(list[i].Pulled) != 1 || list[i].Pulled[0].Actor != want || list[i].Pulled[0].Count != 1 {
			t.Fatalf("incident %d: %+v", i, list[i].Pulled)
		}
	}
	if code, _ := w.page(w.adminBrowser(), "/incidents"); code != 200 {
		t.Fatalf("incidents page: %d", code)
	}
}

// Every tab on the Settings and Connect pages names a part that is on the page, and the addresses
// other pages link to still exist.
func TestTabsNameWhatIsOnThePage(t *testing.T) {
	w := newWorld(t)
	for path, also := range map[string][]string{"/settings": {"helm", "oidc", "server"}, "/connect": {"helm", "tools"}} {
		_, page := w.page(w.adminBrowser(), path)
		ids := regexp.MustCompile(`<nav class="(?:tabs|segmented)" data-tabs[^>]*>(?s:.*?)</nav>`).FindAllString(page, -1)
		if len(ids) == 0 {
			t.Fatalf("%s has no tabs", path)
		}
		for _, m := range regexp.MustCompile(`href="#([a-z-]+)"`).FindAllStringSubmatch(strings.Join(ids, ""), -1) {
			also = append(also, m[1])
		}
		for _, id := range also {
			if strings.Count(page, `id="`+id+`"`) != 1 {
				t.Fatalf("%s: %d parts are named %q", path, strings.Count(page, `id="`+id+`"`), id)
			}
		}
	}
}
