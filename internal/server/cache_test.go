package server

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pratiquedev/pratique/internal/policy"
)

// Opening the list a second time mustn't look at every package again, and a change someone just made
// must show straight away.
func TestBlockedListIsReusedUntilSomethingChanges(t *testing.T) {
	w := newWorld(t)
	w.logBlocked("kept", "held", 2)
	w.s.blockedMaxAge = time.Minute
	admin := w.adminBrowser()
	if _, page := w.page(admin, "/exceptions"); !strings.Contains(page, ">kept-00<") {
		t.Fatal("first look")
	}
	first := w.s.blockedSnap.Load()
	w.page(admin, "/exceptions?q=kept")
	if w.s.blockedSnap.Load() != first {
		t.Fatal("a second look should reuse the list")
	}
	w.form(admin, "/overrides", url.Values{"eco": {"npm"}, "name": {"kept-00"}, "version": {"1.0.1"}, "action": {"allow"}, "reason": {"fine"}, "expires_days": {"30"}})
	if _, page := w.page(admin, "/exceptions"); strings.Contains(page, `<td class="cell-pkg"><a class="code" href="/packages/npm/kept-00">`) && strings.Contains(page, "Held now") && strings.Count(page, "kept-00") > 2 {
		t.Fatal("an allow should take it off the held list straight away")
	}
	// Past its age, the old list is shown at once, and replaced behind the scenes.
	before := w.s.blockedSnap.Load()
	w.s.now = func() time.Time { return clock.Add(2 * time.Minute) }
	admin = w.adminBrowser()
	if code, _ := w.page(admin, "/exceptions"); code != 200 {
		t.Fatal(code)
	}
	for range 200 {
		if w.s.blockedSnap.Load() != before {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("an old list should be refreshed")
}

// A preview looks back, so it must not wait on upstream for what's cached.
func TestPreviewDoesntWaitOnUpstream(t *testing.T) {
	w := newWorld(t)
	w.addNPMSpec("looked", []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a"}})
	w.get("/npm/looked/-/looked-1.0.0.tgz")
	w.advance(metaTTL + 2*time.Hour)
	before := w.upstream.Load()
	if code, _ := w.page(w.adminBrowser(), "/simulate?code=dormant-release&param=12&mode=warn"); code != http.StatusOK {
		t.Fatal(code)
	}
	if got := w.upstream.Load(); got != before {
		t.Fatalf("%d upstream requests", got-before)
	}
}

func TestMetadataGzipAndRevalidation(t *testing.T) {
	w := newWorld(t)
	versions := map[string]string{}
	for i := range 40 {
		versions[fmt.Sprintf("1.0.%d", i)] = oldTime
	}
	w.addNPM("big", "1.0.39", versions)
	client := &http.Client{Transport: &http.Transport{DisableCompression: true}}
	req, _ := http.NewRequest("GET", w.front.URL+"/npm/big", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.Header.Get("Content-Encoding") != "gzip" || !strings.Contains(resp.Header.Get("Vary"), "Accept-Encoding") {
		t.Fatalf("no gzip: %v", resp.Header)
	}
	zr, err := gzip.NewReader(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.NewDecoder(zr).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	if doc["name"] != "big" {
		t.Fatalf("doc: %v", doc["name"])
	}
	req, _ = http.NewRequest("GET", w.front.URL+"/npm/big", nil)
	req.Header.Set("If-None-Match", resp.Header.Get("ETag"))
	r2, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	r2.Body.Close()
	if r2.StatusCode != 304 {
		t.Fatalf("revalidation: %d", r2.StatusCode)
	}
}

func TestMetadataWaitsForMemory(t *testing.T) {
	w := newWorld(t)
	w.addNPM("demo", "1.0.0", map[string]string{"1.0.0": oldTime})
	if err := metaMemory.Acquire(t.Context(), metaBudget); err != nil {
		t.Fatal(err)
	}
	done := make(chan int, 1)
	go func() {
		code, _ := w.get("/npm/demo")
		done <- code
	}()
	select {
	case code := <-done:
		metaMemory.Release(metaBudget)
		t.Fatalf("didn't wait: %d", code)
	case <-time.After(200 * time.Millisecond):
	}
	metaMemory.Release(metaBudget)
	if code := <-done; code != 200 {
		t.Fatal(code)
	}
	// Everything was given back.
	if !metaMemory.TryAcquire(metaBudget) {
		t.Fatal("metadata memory leaked")
	}
	metaMemory.Release(metaBudget)
}

// Sharing parsed documents must save work without freezing a decision.
func TestNPMCacheKeepsPolicyLive(t *testing.T) {
	w := newWorld(t)
	w.bigNPM("hefty")
	has := func(version string) bool {
		t.Helper()
		return w.offered("hefty", version)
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
		if w.offered("shifty", "1.5.0") {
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
	first["sentinel"] = policy.Facts{}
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
	body := []byte(`{"name":"x","readme":"` + strings.Repeat("z", int(npmCacheBudget)/npmCacheFactor/3) + `"}`)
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
	if w.offered("slow", "1.1.0") {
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

// After a new hold or refusal, an old list would say nothing is blocked. The page waits for the new one.
func TestBlockedListWaitsAfterANewDecision(t *testing.T) {
	w := newWorld(t)
	w.logBlocked("early", "held", 1)
	w.s.blockedMaxAge = time.Minute
	admin := w.adminBrowser()
	if _, page := w.page(admin, "/exceptions"); !strings.Contains(page, ">early-00<") {
		t.Fatal("first look")
	}
	w.s.now = func() time.Time { return clock.Add(2 * time.Minute) }
	w.logBlocked("late", "held", 1)
	if _, page := w.page(admin, "/exceptions"); !strings.Contains(page, ">late-00<") {
		t.Fatal("a hold logged after the old list should show on the next look")
	}
}

// A download with warnings is logged twice, but shows as one row.
func TestWarningsMergeIntoTheirDownload(t *testing.T) {
	e := event{Actor: "dev", Eco: "npm", Name: "a", Version: "1.0.0", File: "a-1.0.0.tgz"}
	flagged, cleared, other := e, e, e
	flagged.Action, cleared.Action = "flagged", "cleared"
	other.Action, other.Version = "cleared", "2.0.0"
	got := mergeWarnings([]event{flagged, cleared, other})
	if len(got) != 2 || got[0].Action != "flagged" || got[1].Version != "2.0.0" {
		t.Fatalf("got %+v", got)
	}
	if eventLabel(flagged) != "Cleared, with warnings" || decisionRule("age", true) != "" {
		t.Fatal("labels")
	}
}

// A package nobody has asked for yet is counted as what it turns out to be, not as small: counted as
// small, a cold cache let every big document be parsed at once and the server ran out of memory.
func TestMetadataNotYetCachedCountsAtItsSize(t *testing.T) {
	w := newWorld(t)
	w.addNPM("demo", "1.0.0", map[string]string{"1.0.0": oldTime})
	w.docs["/demo"] = strings.Replace(w.docs["/demo"], "{", `{"readme":"`+strings.Repeat("z", 3<<20)+`",`, 1)
	release, err := w.s.metaGate(t.Context(), "npm", "demo")
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if metaMemory.TryAcquire(metaBudget - 2<<20) {
		metaMemory.Release(metaBudget - 2<<20)
		t.Fatal("a 3 MB document was counted as less than 2 MB")
	}
}

func TestMemoryBudgetFollowsTheLimit(t *testing.T) {
	if got := memoryBudget(0, 16, 512<<20); got != 512<<20 {
		t.Fatal(got)
	}
	if got := memoryBudget(768<<20, 16, 512<<20); got != 48<<20 {
		t.Fatal(got)
	}
	if got := memoryBudget(64<<30, 16, 512<<20); got != 512<<20 {
		t.Fatal(got)
	}
}
