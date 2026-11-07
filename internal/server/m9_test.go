package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// bigNPM adds a package whose document is big enough to be cached.
func (w *world) bigNPM(name string) {
	w.t.Helper()
	w.addNPMSpec(name, []npmSpec{{Version: "1.0.0", Time: days(60)}, {Version: "1.1.0", Time: days(30)}, {Version: "2.0.0", Time: days(1)}})
	var d map[string]any
	json.Unmarshal([]byte(w.docs["/"+name]), &d)
	d["readme"] = strings.Repeat("x", npmCacheMinBody)
	b, _ := json.Marshal(d)
	w.docs["/"+name] = string(b)
}

// Sharing parsed documents must save work without freezing a decision.
func TestNPMCacheKeepsPolicyLive(t *testing.T) {
	w := newWorld(t)
	w.bigNPM("hefty")
	has := func(version string) bool {
		t.Helper()
		_, ok := w.packument("hefty")["versions"].(map[string]any)[version]
		return ok
	}
	if !has("1.1.0") || has("2.0.0") {
		t.Fatal("quarantine should hold only the newest version")
	}
	if len(w.s.npmDocs.entries) != 1 {
		t.Fatalf("a big document should be cached: %d", len(w.s.npmDocs.entries))
	}
	// A person's decision applies to the very next request, in both directions.
	admin := w.adminBrowser()
	block := url.Values{"eco": {"npm"}, "name": {"hefty"}, "version": {"1.1.0"}, "action": {"block"}, "reason": {"no"}}
	w.form(admin, "/overrides", block)
	if has("1.1.0") {
		t.Fatal("a block must apply even though the document is cached")
	}
	allow := url.Values{"eco": {"npm"}, "name": {"hefty"}, "version": {"2.0.0"}, "action": {"allow"}, "reason": {"yes"}, "expires_days": {"1"}}
	w.form(admin, "/overrides", allow)
	if !has("2.0.0") {
		t.Fatal("an allow must apply even though the document is cached")
	}
	// A threat report does too.
	w.form(admin, "/overrides/delete", url.Values{"eco": {"npm"}, "name": {"hefty"}, "version": {"1.1.0"}})
	w.osv["hefty"] = `{"vulns":[{"id":"MAL-1","summary":"bad","affected":[{"package":{"name":"hefty","ecosystem":"npm"},"versions":["1.0.0"]}]}]}`
	if _, err := w.s.intel(t.Context(), "npm", "hefty", true); err != nil {
		t.Fatal(err)
	}
	if has("1.0.0") {
		t.Fatal("a malware report must apply even though the document is cached")
	}
	// A change upstream is a new document, once the metadata expires.
	w.advance(metaTTL + time.Second)
	var d map[string]any
	json.Unmarshal([]byte(w.docs["/hefty"]), &d)
	d["time"].(map[string]any)["modified"] = "2026-06-06T00:00:00.000Z"
	b, _ := json.Marshal(d)
	w.docs["/hefty"] = string(b)
	if got := w.packument("hefty")["modified"]; got != "2026-06-06T00:00:00.000Z" {
		t.Fatalf("a changed document must not be served from the cache: %v", got)
	}
}

// A backdated release's corrected date stays with that request's view of the package, and never
// changes the shared document. Its facts are worked out from the corrected dates.
func TestNPMCacheKeepsMovedDatesPrivate(t *testing.T) {
	w := newWorld(t)
	w.bigNPM("shifty")
	w.packument("shifty")
	w.advance(backdateGrace + metaTTL + time.Second)
	// A release appears that claims to be older than the listing it wasn't in.
	w.addNPMSpec("shifty", []npmSpec{{Version: "1.0.0", Time: days(60)}, {Version: "1.1.0", Time: days(30)}, {Version: "1.5.0", Time: days(20)}, {Version: "2.0.0", Time: days(1)}})
	var d map[string]any
	json.Unmarshal([]byte(w.docs["/shifty"]), &d)
	d["readme"] = strings.Repeat("x", npmCacheMinBody)
	b, _ := json.Marshal(d)
	w.docs["/shifty"] = string(b)

	for range 2 { // the second time, the document comes from the cache
		if _, ok := w.packument("shifty")["versions"].(map[string]any)["1.5.0"]; ok {
			t.Fatal("a backdated release must still be held")
		}
	}
	doc, err := w.s.npmLoad(t.Context(), "shifty")
	if err != nil {
		t.Fatal(err)
	}
	if doc.cached == nil || !doc.moved {
		t.Fatalf("expected a private copy of a shared document: moved=%v", doc.moved)
	}
	if !doc.published("1.5.0").After(w.s.now().Add(-time.Hour)) {
		t.Fatalf("this view should carry the corrected date: %v", doc.published("1.5.0"))
	}
	if !doc.cached.doc.published("1.5.0").Before(w.s.now().Add(-24 * time.Hour)) {
		t.Fatal("the shared document mustn't change")
	}
	// Moved dates don't use the shared facts, and shared facts expire because signals depend on time.
	shared := doc.cached.doc
	now := w.s.now()
	first := shared.factsFor(now)
	first["sentinel"] = versionFacts{}
	if _, ok := doc.factsFor(now)["sentinel"]; ok {
		t.Fatal("a document with moved dates mustn't use the shared facts")
	}
	if _, ok := shared.factsFor(now)["sentinel"]; !ok {
		t.Fatal("facts should be shared within their short life")
	}
	if _, ok := shared.factsFor(now.Add(npmFactsTTL))["sentinel"]; ok {
		t.Fatal("facts must expire")
	}
}

func TestNPMCacheStaysWithinItsBudget(t *testing.T) {
	var c npmDocCache
	body := []byte(`{"name":"x","readme":"` + strings.Repeat("z", npmCacheBudget/npmCacheFactor/3) + `"}`)
	start := time.Unix(1000, 0)
	for i := range 8 {
		name := "pkg" + strconv.Itoa(i)
		if _, err := c.parse(name, body, start.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatal(err)
		}
		if c.total > npmCacheBudget {
			t.Fatalf("over budget: %d", c.total)
		}
	}
	if len(c.entries) != 2 {
		t.Fatalf("entries: %d", len(c.entries))
	}
}

// Clients asking at the moment metadata expires share one upstream request, and one of them hanging
// up doesn't fail the rest.
func TestMetadataRefreshIsShared(t *testing.T) {
	w := newWorld(t)
	w.addNPM("popular", "1.0.0", map[string]string{"1.0.0": days(60)})
	if _, err := w.s.fetchMeta(t.Context(), "npm", "popular"); err != nil {
		t.Fatal(err)
	}
	w.advance(metaTTL + time.Second)
	var calls atomic.Int32
	release := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		<-release
		io.WriteString(rw, `{"name":"popular"}`)
	}))
	defer up.Close()
	w.s.cfg.NPMUpstream = up.URL

	gone, hangUp := context.WithCancel(t.Context())
	errs := make(chan error, 16)
	got := make(chan string, 16)
	for i := range 16 {
		ctx := t.Context()
		if i == 0 {
			ctx = gone
		}
		go func() {
			b, err := w.s.fetchMeta(ctx, "npm", "popular")
			errs <- err
			got <- string(b)
		}()
	}
	for calls.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond) // let the others join
	hangUp()
	if err := <-errs; !errors.Is(err, context.Canceled) {
		t.Fatalf("the client that hung up: %v", err)
	}
	<-got
	close(release)
	for range 15 {
		if err := <-errs; err != nil {
			t.Fatalf("one client hanging up failed another: %v", err)
		}
		if b := <-got; b != `{"name":"popular"}` {
			t.Fatalf("body: %q", b)
		}
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("%d upstream requests", n)
	}
}

// Only pages that describe things may use expired data. A proxy decision never does.
func TestOnlyDescriptivePagesPreferTheCache(t *testing.T) {
	w := newWorld(t)
	w.addNPM("listed", "2.0.0", map[string]string{"1.0.0": days(60), "2.0.0": days(1)})
	w.packument("listed")
	if w.events("held") == 0 {
		t.Fatal("the page should have something to look up")
	}
	w.advance(metaTTL + time.Second)
	before := w.upstream.Load()
	if code, _ := w.page(w.adminBrowser(), "/exceptions"); code != http.StatusOK {
		t.Fatal(code)
	}
	if got := w.upstream.Load(); got != before {
		t.Fatalf("the page made %d upstream requests", got-before)
	}
	w.packument("listed")
	if w.upstream.Load() == before {
		t.Fatal("a proxy request must refresh expired metadata")
	}
}

func TestMetadataCacheIsASetting(t *testing.T) {
	w := newWorld(t)
	w.addNPM("steady", "1.0.0", map[string]string{"1.0.0": days(60)})
	w.packument("steady")
	calls := w.upstream.Load
	admin := w.adminBrowser()

	// The default applies until someone changes it.
	before := calls()
	w.advance(metaTTL - time.Second)
	w.packument("steady")
	if calls() != before {
		t.Fatal("within the default, metadata should be reused")
	}
	if _, page := w.page(admin, "/settings"); !strings.Contains(page, `id="cache-value" name="value" type="number" min="1" max="1440" value="5"`) {
		t.Fatal("settings should show the default")
	}

	// Only admins can change it, within limits, and the change is in the audit log.
	w.s.cfg.Allowed = []string{"@example.com"}
	save := func(c *http.Client, value, unit string) int {
		t.Helper()
		code, _, _ := w.form(c, "/settings/metadata-cache", url.Values{"value": {value}, "unit": {unit}})
		return code
	}
	if code := save(w.sessionFor("dev@example.com"), "6", "hours"); code != http.StatusForbidden {
		t.Fatalf("a viewer changed the cache: %d", code)
	}
	for _, bad := range [][2]string{{"0", "minutes"}, {"-1", "hours"}, {"25", "hours"}, {"1441", "minutes"}, {"99999999999999", "hours"}, {"soon", "minutes"}} {
		if code := save(admin, bad[0], bad[1]); code != http.StatusBadRequest {
			t.Errorf("%v should be refused: %d", bad, code)
		}
	}
	if code := save(admin, "6", "hours"); code >= 400 {
		t.Fatalf("saving: %d", code)
	}
	if _, page := w.page(admin, "/settings"); !strings.Contains(page, `max="1440" value="6"`) {
		t.Fatal("settings should show the new value")
	}
	if got, _ := w.s.metadataCache(t.Context()); got != 6*time.Hour {
		t.Fatalf("cache: %v", got)
	}

	// It applies to the next request, in both directions.
	w.advance(6*time.Hour - 2*time.Second)
	before = calls()
	w.packument("steady")
	if calls() != before {
		t.Fatal("within 6 hours, metadata should be reused")
	}
	w.advance(6*time.Hour + time.Second)
	w.packument("steady")
	if calls() == before {
		t.Fatal("after 6 hours, metadata should be refreshed")
	}
}

// A long cache only delays news. Decisions stay live, and a release published while the list was
// cached mustn't look backdated.
func TestLongMetadataCacheDoesNotWeakenPolicy(t *testing.T) {
	w := newWorld(t)
	w.addNPM("slow", "1.0.0", map[string]string{"1.0.0": days(60), "1.1.0": days(30)})
	w.packument("slow")
	admin := w.adminBrowser()
	w.form(admin, "/settings/metadata-cache", url.Values{"value": {"24"}, "unit": {"hours"}})

	w.form(admin, "/overrides", url.Values{"eco": {"npm"}, "name": {"slow"}, "version": {"1.1.0"}, "action": {"block"}, "reason": {"no"}})
	if _, ok := w.packument("slow")["versions"].(map[string]any)["1.1.0"]; ok {
		t.Fatal("a block must apply during a long cache")
	}

	// Read the cached list for hours, then a real release appears, published during that time.
	w.advance(20 * time.Hour)
	w.packument("slow")
	published := clock.Add(10 * time.Hour).Format(time.RFC3339)
	w.addNPM("slow", "1.2.0", map[string]string{"1.0.0": days(60), "1.1.0": days(30), "1.2.0": published})
	w.advance(25 * time.Hour)
	w.packument("slow")
	if w.incidents("backdated") != 0 {
		t.Fatal("an ordinary release published during a long cache was reported as backdated")
	}
}

func TestMetadataCacheInTheConfigFile(t *testing.T) {
	for _, bad := range []string{"30s", "25h", "soon", "0"} {
		p := writeConfig(t, "metadata_cache: "+bad+"\n")
		if _, _, err := parseConfigFile(p); err == nil || !strings.Contains(err.Error(), "metadata_cache") {
			t.Errorf("%q should be refused: %v", bad, err)
		}
	}
	p := writeConfig(t, "metadata_cache: 30m\n")
	_, m, err := parseConfigFile(p)
	if err != nil {
		t.Fatal(err)
	}
	w := newWorld(t)
	admin := w.adminBrowser()
	w.form(admin, "/settings/metadata-cache", url.Values{"value": {"2"}, "unit": {"hours"}})
	w.s.cfg.Managed = m
	if got, _ := w.s.metadataCache(t.Context()); got != 30*time.Minute {
		t.Fatalf("the file should win: %v", got)
	}
	if code, _, _ := w.form(admin, "/settings/metadata-cache", url.Values{"value": {"1"}, "unit": {"hours"}}); code != http.StatusConflict {
		t.Fatalf("a value from the file can't be changed in the UI: %d", code)
	}
	if _, page := w.page(admin, "/settings"); !strings.Contains(page, "Set in the config file") {
		t.Fatal("the page should say where it's set")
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

func (w *world) seedPackages(prefix string, n int) {
	w.t.Helper()
	for i := range n {
		if _, err := w.s.db.Exec(`INSERT INTO meta (eco, name, body, etag, fetched_at) VALUES ('npm',?,?,'',?)`,
			fmt.Sprintf("%s-%03d", prefix, i), []byte("{}"), clock.Unix()-int64(i)); err != nil {
			w.t.Fatal(err)
		}
	}
}

var rowLinks = regexp.MustCompile(`<td class="cell-pkg"><a class="code" href="/packages/npm/([^"]+)"`)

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
	list, body := names("/packages?q=exact-000&eco=npm")
	if len(list) != 50 || list[0] != "exact-000" {
		t.Fatalf("exact name should lead: %v", list[:3])
	}
	if !strings.Contains(body, `href="/packages?eco=npm&amp;page=2&amp;q=exact-000"`) {
		t.Fatal("the next page should keep the search")
	}
	// An existing package is never reported as unknown.
	if _, body := names("/packages?q=widget-119&eco=npm"); strings.Contains(body, "Nobody has requested") {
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

// A rule left over in a config file gets a clear answer, not a generic one.
func TestRemovedRuleExplainsItself(t *testing.T) {
	p := writeConfig(t, "rules:\n  suspicious-code: { action: warn }\n")
	if _, _, err := parseConfigFile(p); err == nil || !strings.Contains(err.Error(), "has been removed") {
		t.Fatalf("got %v", err)
	}
}
