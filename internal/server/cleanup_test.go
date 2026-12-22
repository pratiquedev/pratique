package server

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCleanupIsOffAndPreviewChangesNothing(t *testing.T) {
	w := newWorld(t)
	w.addNPMSpec("idle", []npmSpec{{Version: "1.0.0", Time: days(300), Publisher: "a"}, {Version: "1.1.0", Time: days(200), Publisher: "a"}})
	w.pulled("idle", "1.0.0")
	w.cleanupAt(200 * 24 * time.Hour)
	if err := w.s.cleanupJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	if evicted, ok := w.stored("idle", "1.0.0"); evicted != 0 || !ok {
		t.Fatal("cleanup must do nothing until someone turns it on")
	}
	admin := w.adminBrowser()
	_, page := w.page(admin, "/storage?preview=1&keep_newest=0&unused_days=30")
	if !strings.Contains(page, "idle") || !strings.Contains(page, "Not downloaded for over 30 days") || !strings.Contains(page, "nothing has been saved") {
		t.Fatal("the preview should list it")
	}
	if evicted, ok := w.stored("idle", "1.0.0"); evicted != 0 || !ok {
		t.Fatal("a preview must change nothing")
	}
	if _, page := w.page(admin, "/storage"); strings.Contains(page, "Remove these now") && strings.Contains(page, "keep_newest=0") {
		t.Fatal("the preview's settings shouldn't stick")
	}
	if code, _ := w.page(admin, "/storage?preview=1&unused_days=soon"); code != http.StatusBadRequest {
		t.Fatalf("a bad number: %d", code)
	}
	if code, _ := w.page(admin, "/storage?preview=1&unused_days=-1"); code != http.StatusBadRequest {
		t.Fatalf("a negative number: %d", code)
	}
}

func TestCleanupRemovesAndFilesComeBackIdentical(t *testing.T) {
	w := newWorld(t)
	w.addNPMSpec("oldie", []npmSpec{{Version: "1.0.0", Time: days(300), Publisher: "a"}, {Version: "1.1.0", Time: days(200), Publisher: "a"}})
	w.pulled("oldie", "1.0.0")
	w.pulled("oldie", "1.1.0")
	var before string
	w.s.db.QueryRow(`SELECT sha256 FROM artifacts WHERE version='1.0.0'`).Scan(&before)
	w.cleanupAt(200 * 24 * time.Hour)
	if _, err := w.s.runCleanup(t.Context(), cleanupPolicy{UnusedDays: 90, KeepNewest: 1}, "test"); err != nil {
		t.Fatal(err)
	}
	if evicted, ok := w.stored("oldie", "1.0.0"); evicted == 0 || ok {
		t.Fatalf("it should be gone: evicted=%d file=%v", evicted, ok)
	}
	if evicted, ok := w.stored("oldie", "1.1.0"); evicted != 0 || !ok {
		t.Fatal("the newest should stay")
	}
	// It's fetched again, and comes back the same.
	code, body := w.get("/npm/oldie/-/oldie-1.0.0.tgz")
	if code != 200 || body != "tarball oldie1.0.0" {
		t.Fatalf("again: %d %q", code, body)
	}
	if evicted, ok := w.stored("oldie", "1.0.0"); evicted != 0 || !ok {
		t.Fatal("it should be back")
	}
	// A file that changes while it's gone is exactly what the pin is for.
	w.s.db.Exec(`UPDATE artifacts SET sha256=?, evicted_at=1 WHERE version='1.0.0'`, sampleSHA)
	if code, _ := w.get("/npm/oldie/-/oldie-1.0.0.tgz"); code == 200 {
		t.Fatal("a file that came back different was served")
	}
	if w.incidents("hash-changed") != 1 {
		t.Fatal("it should open an incident")
	}
}

func TestCleanupLeavesAloneWhatItShould(t *testing.T) {
	w := newWorld(t)
	w.addNPMSpec("inproject", []npmSpec{{Version: "1.0.0", Time: days(300), Publisher: "a"}, {Version: "1.1.0", Time: days(200), Publisher: "a"}})
	w.addNPMSpec("inbuild", []npmSpec{{Version: "1.0.0", Time: days(300), Publisher: "a"}, {Version: "1.1.0", Time: days(200), Publisher: "a"}})
	w.addNPMSpec("loose", []npmSpec{{Version: "1.0.0", Time: days(300), Publisher: "a"}, {Version: "1.1.0", Time: days(200), Publisher: "a"}})
	for _, n := range []string{"inproject", "inbuild", "loose"} {
		w.pulled(n, "1.0.0")
		w.pulled(n, "1.1.0")
	}
	w.report("", "acme/api", projectPackage{"npm", "inproject", "1.0.0"})
	w.s.db.Exec(`INSERT INTO artifacts (eco, name, version, file, sha256, declared, size, first_seen, sha1) VALUES ('composer','acme/x','1.0.0','1.0.0.zip',?,'ref-abc',5,1,'')`, sampleSHA)
	w.cleanupAt(200 * 24 * time.Hour)
	w.recordBuild("", buildInput{Name: "a", Number: "1", Consumed: []projectPackage{{"npm", "inbuild", "1.0.0"}}})
	plan, err := w.s.runCleanup(t.Context(), cleanupPolicy{UnusedDays: 90}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if evicted, _ := w.stored("inproject", "1.0.0"); evicted != 0 {
		t.Fatal("a project's lockfile protects a version")
	}
	if evicted, _ := w.stored("inbuild", "1.0.0"); evicted != 0 {
		t.Fatal("a recent build protects a version")
	}
	if evicted, _ := w.stored("loose", "1.0.0"); evicted == 0 {
		t.Fatal("nothing protects this one")
	}
	if evicted, _ := w.stored("inproject", "1.1.0"); evicted == 0 {
		t.Fatal("only the version in use is protected")
	}
	var composer int64
	w.s.db.QueryRow(`SELECT evicted_at FROM artifacts WHERE eco='composer'`).Scan(&composer)
	if composer != 0 || plan.UnstableFiles != 1 {
		t.Fatalf("an archive with no stable hash must stay: %d %+v", composer, plan)
	}
}

func TestCleanupRemovesWhatNoClientReceived(t *testing.T) {
	w := newWorld(t)
	w.addNPMArchive("merely", []npmRel{{"1.0.0", 300, map[string]string{"index.js": "a\n"}}, {"1.1.0", 200, map[string]string{"index.js": "b\n"}}})
	if code, _ := w.page(w.adminBrowser(), "/diff/npm/merely?to=1.1.0"); code != 200 {
		t.Fatal(code)
	}
	if evicted, ok := w.stored("merely", "1.1.0"); evicted != 0 || !ok {
		t.Fatal("comparing stores the files")
	}
	w.cleanupAt(20 * 24 * time.Hour)
	if plan, _ := w.s.planCleanup(t.Context(), cleanupPolicy{UndeliveredDays: 30, KeepNewest: 3}); len(plan.Remove) != 0 {
		t.Fatalf("too soon: %+v", plan.Remove)
	}
	w.cleanupAt(400 * 24 * time.Hour)
	// The newest versions aren't protected here, because nobody ever received these.
	if _, err := w.s.runCleanup(t.Context(), cleanupPolicy{UndeliveredDays: 30, KeepNewest: 3}, "test"); err != nil {
		t.Fatal(err)
	}
	if evicted, ok := w.stored("merely", "1.1.0"); evicted == 0 || ok {
		t.Fatal("it should be removed")
	}
	// Comparing works again, fetching it back.
	if code, page := w.page(w.adminBrowser(), "/diff/npm/merely?to=1.1.0"); code != 200 || !strings.Contains(page, "line-add") {
		t.Fatalf("compare after removal: %d", code)
	}
	// A held release that was removed isn't fetched back, even to compare.
	w = newWorld(t)
	w.addNPMArchive("heldback", []npmRel{{"1.0.0", 60, map[string]string{"index.js": "a\n"}}, {"1.1.0", 1, map[string]string{"index.js": "b\n"}}})
	w.s.db.Exec(`INSERT INTO artifacts (eco, name, version, file, sha256, declared, size, first_seen, sha1, evicted_at) VALUES ('npm','heldback','1.1.0','heldback-1.1.0.tgz',?,'sha512-x',1,1,'',5)`, sampleSHA)
	w.packument("heldback")
	before := w.upstream.Load()
	if code, page := w.page(w.adminBrowser(), "/diff/npm/heldback?to=1.1.0"); code != 200 || !strings.Contains(page, "downloaded it and can") {
		t.Fatalf("%d", code)
	}
	if got := w.upstream.Load(); got != before {
		t.Fatalf("%d upstream requests for a held release", got-before)
	}
}

func TestCleanupSizeLimitGoesOldestFirst(t *testing.T) {
	w := newWorld(t)
	for i, n := range []string{"first", "second"} {
		w.addNPMSpec(n, []npmSpec{{Version: "1.0.0", Time: days(300), Publisher: "a"}})
		w.cleanupAt(time.Duration(i) * time.Hour)
		w.pulled(n, "1.0.0")
	}
	w.s.db.Exec(`UPDATE artifacts SET size=?`, int64(1)<<30)
	plan, err := w.s.planCleanup(t.Context(), cleanupPolicy{MaxGB: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Remove) != 1 || plan.Remove[0].Name != "first" || !strings.Contains(plan.Remove[0].Reason, "Least recently used") {
		t.Fatalf("%+v", plan.Remove)
	}
	if plan, _ := w.s.planCleanup(t.Context(), cleanupPolicy{MaxGB: 1, KeepNewest: 1}); len(plan.Remove) != 0 {
		t.Fatalf("what's kept stays, even over the limit: %+v", plan.Remove)
	}
}

func TestCleanupSettingsAndBuildRecords(t *testing.T) {
	w := newWorld(t)
	w.recordBuild("", buildInput{Name: "old", Number: "1", Consumed: []projectPackage{{"npm", "x", "1.0.0"}}})
	admin := w.adminBrowser()
	save := url.Values{"unused_days": {"60"}, "keep_newest": {"2"}, "undelivered_days": {"10"}, "max_gb": {"5"}, "build_days": {"30"}, "enabled": {"on"}}
	if code, _, _ := w.form(admin, "/storage/policy", save); code >= 400 {
		t.Fatalf("save: %d", code)
	}
	p, err := w.s.cleanupPolicy(t.Context())
	if err != nil || !p.Enabled || p.UnusedDays != 60 || p.KeepNewest != 2 || p.UndeliveredDays != 10 || p.MaxGB != 5 || p.BuildDays != 30 {
		t.Fatalf("%+v %v", p, err)
	}
	if code, _, _ := w.form(admin, "/storage/policy", url.Values{"unused_days": {"99999"}}); code != http.StatusBadRequest {
		t.Fatalf("too many days: %d", code)
	}
	w.cleanupAt(60 * 24 * time.Hour)
	admin = w.adminBrowser()
	if err := w.s.cleanupJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	var builds, items int
	w.s.db.QueryRow(`SELECT count(*) FROM builds`).Scan(&builds)
	w.s.db.QueryRow(`SELECT count(*) FROM build_items`).Scan(&items)
	if builds != 0 || items != 0 {
		t.Fatalf("old build records should go: %d %d", builds, items)
	}
	if code, _ := w.page(admin, "/storage"); code != 200 {
		t.Fatal(code)
	}
	w.s.cfg.Allowed = []string{"@example.com"}
	viewer := w.sessionFor("dev@example.com")
	if code, _ := w.page(viewer, "/storage"); code != http.StatusForbidden {
		t.Fatalf("a viewer saw storage: %d", code)
	}
	if code, _, _ := w.form(viewer, "/storage/run", url.Values{}); code != http.StatusForbidden {
		t.Fatalf("a viewer ran cleanup: %d", code)
	}
	for _, bad := range []string{"storage_cleanup: { unused_days: -1 }\n", "storage_cleanup: { keep_newest: 99999 }\n", "storage_cleanup: { nonsense: 1 }\n"} {
		if _, _, err := parseConfigFile(writeConfig(t, bad)); err == nil {
			t.Errorf("%q should be refused", bad)
		}
	}
	_, m, err := parseConfigFile(writeConfig(t, "storage_cleanup: { enabled: true, unused_days: 7 }\n"))
	if err != nil {
		t.Fatal(err)
	}
	w.s.cfg.Managed = m
	if p, _ := w.s.cleanupPolicy(t.Context()); !p.Managed || p.UnusedDays != 7 {
		t.Fatalf("the file should win: %+v", p)
	}
	if code, _, _ := w.form(w.adminBrowser(), "/storage/policy", save); code != http.StatusConflict {
		t.Fatalf("a policy from the file can't be changed here: %d", code)
	}
}

func TestGarbageCollection(t *testing.T) {
	w := newWorld(t)
	ctx := t.Context()
	w.addNPM("demo", "1.0.0", map[string]string{"1.0.0": oldTime})
	if code, _ := w.get("/npm/demo/-/demo-1.0.0.tgz"); code != 200 {
		t.Fatal("pull")
	}
	orphan, _, err := w.s.storeBlob(ctx, strings.NewReader("orphan"), nil)
	if err != nil {
		t.Fatal(err)
	}
	// Age everything by moving the clock forward, past both the stored times and the grace period.
	var sums []string
	list := func() {
		t.Helper()
		sums = nil
		if err := w.s.store.List(ctx, func(sum string, _ time.Time) error {
			sums = append(sums, sum)
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	list()
	if len(sums) != 2 {
		t.Fatalf("stored: %v", sums)
	}
	w.s.now = time.Now
	w.s.store = w.s.store.(testClockStore).Store // real clock, so real file ages
	if n, err := w.s.gc(ctx); err != nil || n != 0 {
		t.Fatalf("a new orphan is within the grace period: %d %v", n, err)
	}
	w.s.now = func() time.Time { return time.Now().Add(2 * orphanGrace) }
	stale := filepath.Join(w.s.scratch, "incoming-stale")
	if err := os.WriteFile(stale, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, err := w.s.gc(ctx); err != nil || n != 1 {
		t.Fatalf("gc: %d %v", n, err)
	}
	list()
	if len(sums) != 1 || sums[0] == orphan {
		t.Fatalf("after gc: %v, orphan %s", sums, orphan)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatal("stale temp file left behind")
	}
	w.s.now = func() time.Time { return clock }
	if code, body := w.get("/npm/demo/-/demo-1.0.0.tgz"); code != 200 || body != "tarball demo1.0.0" {
		t.Fatalf("a referenced file must survive: %d %q", code, body)
	}
}
