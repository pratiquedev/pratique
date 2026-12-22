package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pratiquedev/pratique/internal/policy"

	"github.com/pratiquedev/pratique/internal/lockfile"
)

func TestOpsEndpoints(t *testing.T) {
	w := newWorld(t)
	w.addNPM("demo", "1.0.0", map[string]string{"1.0.0": oldTime})
	w.get("/npm/demo/-/demo-1.0.0.tgz")
	if code, _ := w.get("/healthz"); code != 200 {
		t.Fatal("healthz")
	}
	if code, _ := w.get("/readyz"); code != 200 {
		t.Fatal("readyz")
	}
	if code, _ := w.get("/metrics"); code != 404 {
		t.Fatalf("metrics with no token configured: %d", code)
	}
	w.s.cfg.MetricsToken = "metrics-token-0123456789"
	if code, _ := w.get("/metrics"); code != 404 {
		t.Fatalf("metrics without the token: %d", code)
	}
	code, body := w.get("/metrics", "Authorization", "Bearer metrics-token-0123456789")
	if code != 200 || !strings.Contains(body, `pratique_events_total{action="cleared"} 1`) || !strings.Contains(body, "pratique_artifacts 1") {
		t.Fatalf("metrics: %d\n%s", code, body)
	}
	// Webhooks fire when an incident opens.
	hooks := make(chan string, 1)
	hook := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		hooks <- string(b)
	}))
	defer hook.Close()
	w.s.cfg.WebhookURL = hook.URL
	w.osv["demo"] = `{"vulns":[{"id":"MAL-7","affected":[{"package":{"name":"demo","ecosystem":"npm"},"versions":["1.0.0"]}]}]}`
	if err := w.s.recheck(t.Context()); err != nil {
		t.Fatal(err)
	}
	select {
	case b := <-hooks:
		if !strings.Contains(b, "demo@1.0.0") || !strings.Contains(b, "/incidents") {
			t.Fatalf("webhook: %s", b)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no incident webhook")
	}
}

func TestBackupRestores(t *testing.T) {
	if os.Getenv(testDatabaseEnv) != "" || os.Getenv(testS3Env) != "" {
		t.Skip("backup only handles SQLite and local disk; other backends use their own tools")
	}
	w := newWorld(t)
	w.addNPM("demo", "1.0.0", map[string]string{"1.0.0": oldTime})
	w.get("/npm/demo/-/demo-1.0.0.tgz")
	t.Setenv("PRATIQUE_DATA", w.s.cfg.DataDir)
	dst := filepath.Join(t.TempDir(), "backup")
	if err := runBackup([]string{dst}); err != nil {
		t.Fatal(err)
	}
	if err := runBackup([]string{dst}); err != nil {
		t.Fatalf("second backup: %v", err)
	}
	cfg := w.s.cfg
	cfg.DataDir = dst
	restored, err := newServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.db.Close()
	var sum string
	if err := restored.db.QueryRow(`SELECT sha256 FROM artifacts WHERE name='demo'`).Scan(&sum); err != nil {
		t.Fatal(err)
	}
	rc, _, err := restored.store.Open(t.Context(), sum)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	b, _ := io.ReadAll(rc)
	if string(b) != "tarball demo1.0.0" {
		t.Fatalf("restored blob: %q", b)
	}
}

func TestLockcheck(t *testing.T) {
	const host = "pratique.example.com"
	cases := []struct {
		file, content string
		want          []string
	}{
		{"package-lock.json", `{"packages":{"node_modules/a":{"resolved":"https://pratique.example.com/npm/a/-/a-1.0.0.tgz"},
			"node_modules/b":{"resolved":"https://registry.npmjs.org/b/-/b-1.0.0.tgz"},
			"node_modules/c":{"resolved":"git+ssh://git@github.com/x/c.git#abc"},
			"node_modules/d":{"resolved":"file:../d"}}}`,
			[]string{"registry.npmjs.org", "git+ssh://REDACTED@github.com"}},
		{"yarn.lock", "a@1:\n  version \"1\"\n  resolved \"https://registry.yarnpkg.com/a/-/a-1.tgz#abc\"\n", []string{"registry.yarnpkg.com"}},
		{"pnpm-lock.yaml", "  a@1:\n    resolution: {tarball: https://evil.example/a.tgz}\n  b@1:\n    resolution: {integrity: sha512-x}\n", []string{"evil.example"}},
		{"uv.lock", "source = { registry = \"https://pypi.org/simple\" }\nwheels = [{ url = \"https://files.pythonhosted.org/a.whl\", hash = \"x\" }]\nsource = { git = \"https://github.com/x/y\" }\nsource = { registry = \"https://pratique.example.com/pypi/simple/\" }\n",
			[]string{"pypi.org", "files.pythonhosted.org", "github.com"}},
		{"poetry.lock", "[package.source]\nurl = \"https://evil.example/simple\"\n", []string{"evil.example"}},
		{"requirements.txt", "# a comment with https://ignored.example\n--index-url https://user:secret@pypi.org/simple\n--extra-index-url https://evil.example/simple\nflask==3.0\nfoo @ https://evil.example/foo.whl\ngit+https://github.com/x/y\n-i https://pratique.example.com/pypi/simple/\n",
			[]string{"REDACTED@pypi.org", "evil.example", "evil.example/foo.whl", "github.com/x/y"}},
	}
	for _, c := range cases {
		t.Run(c.file, func(t *testing.T) {
			got, err := lockfile.Scan(strings.NewReader(c.content), c.file, host)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(c.want) {
				t.Fatalf("got %+v, want %d findings", got, len(c.want))
			}
			for i, w := range c.want {
				if !strings.Contains(got[i].Source, w) {
					t.Errorf("finding %d = %q, want %q", i, got[i].Source, w)
				}
				if strings.Contains(got[i].Source, "secret") {
					t.Errorf("credentials leaked: %s", got[i].Source)
				}
			}
		})
	}

	dir := t.TempDir()
	write := func(p, content string) {
		t.Helper()
		full := filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	reg := "--registry=https://" + host
	if err := runLockcheck([]string{reg, dir}); err == nil {
		t.Fatal("an empty directory checked nothing, and must not pass")
	}
	write("node_modules/x/package-lock.json", `"resolved":"https://evil.example/x.tgz"`)
	write("package-lock.json", `"resolved":"https://pratique.example.com/npm/a.tgz"`)
	if err := runLockcheck([]string{reg, dir}); err != nil {
		t.Fatalf("clean tree, skipping node_modules: %v", err)
	}
	write("app/requirements.txt", "--extra-index-url https://pypi.org/simple\n")
	if err := runLockcheck([]string{reg, dir}); err == nil {
		t.Fatal("a bypass passed")
	}
}

func TestLeases(t *testing.T) {
	w := newWorld(t)
	ctx := t.Context()
	other := &Server{db: w.s.db, holder: "another-instance", now: w.s.now}
	if ok, err := w.s.acquireLease(ctx, "job", time.Hour); err != nil || !ok {
		t.Fatalf("first: %v %v", ok, err)
	}
	if ok, _ := other.acquireLease(ctx, "job", time.Hour); ok {
		t.Fatal("two instances ran the same job")
	}
	if ok, _ := w.s.acquireLease(ctx, "job", time.Hour); ok {
		t.Fatal("a job must wait out its interval, even on the replica that ran it")
	}
	if ok, _ := other.acquireLease(ctx, "another-job", time.Hour); !ok {
		t.Fatal("jobs lease independently")
	}
	// Whichever replica is first after the interval does the work, so a dead holder doesn't matter.
	other.now = func() time.Time { return clock.Add(2 * time.Hour) }
	if ok, _ := other.acquireLease(ctx, "job", time.Hour); !ok {
		t.Fatal("the job must run again once its interval has passed")
	}
	// A clean shutdown hands its jobs over straight away.
	w.s.now = other.now
	if ok, _ := other.acquireLease(ctx, "third-job", time.Hour); !ok {
		t.Fatal("first run of a new job")
	}
	if ok, _ := w.s.acquireLease(ctx, "third-job", time.Hour); ok {
		t.Fatal("still inside the interval")
	}
	other.releaseLeases()
	if ok, _ := w.s.acquireLease(ctx, "third-job", time.Hour); !ok {
		t.Fatal("a released lease must be available immediately")
	}
}

func TestRemoteDependencies(t *testing.T) {
	for spec, want := range map[string]bool{
		"^1.0.0": false, "latest": false, "1.x || >=2.5.0": false, "npm:other@1.0.0": false, "*": false, "": false,
		"workspace:*": false, "https://evil.example/x.tgz": true, "http://evil.example/x.tgz": true,
		"git+https://github.com/a/b.git": true, "git://github.com/a/b": true, "git+ssh://git@github.com/a/b": true,
		"github:a/b": true, "a/b": true, "a/b#main": true, "file:../x": true, "gitlab:a/b": true,
	} {
		if got := policy.RemoteDependency(spec); got != want {
			t.Errorf("remoteDependency(%q) = %v", spec, got)
		}
	}

	w := newWorld(t)
	file := "/phantom/-/phantom-1.1.0.tgz"
	body := []byte("x")
	w.files[file] = body
	w.docs["/phantom"] = fmt.Sprintf(`{"name":"phantom","dist-tags":{"latest":"1.1.0"},"time":{"1.0.0":%q,"1.1.0":%q},"versions":{
		"1.0.0":{"name":"phantom","version":"1.0.0","dist":{"tarball":%q,"integrity":%q}},
		"1.1.0":{"name":"phantom","version":"1.1.0","dependencies":{"payload":"https://evil.example/x.tgz"},"dist":{"tarball":%q,"integrity":%q}}}}`,
		days(30), days(20), w.up.URL+file, sri(body), w.up.URL+file, sri(body))
	// Blocked out of the box, because the client would otherwise skip the proxy entirely.
	if got := w.packument("phantom")["dist-tags"].(map[string]any)["latest"]; got != "1.0.0" {
		t.Fatalf("latest = %v", got)
	}
	if code, page := w.page(w.adminBrowser(), "/packages/npm/phantom"); code != 200 || !strings.Contains(page, "https://evil.example/x.tgz") {
		t.Fatalf("the page must name the URL: %d", code)
	}
}

func TestReadyChecksStorage(t *testing.T) {
	w := newWorld(t)
	if code, _ := w.get("/readyz"); code != 200 {
		t.Fatal("ready")
	}
	w.s.store = failingStore{w.s.store}
	if code, _ := w.get("/readyz"); code != 200 {
		t.Fatalf("storage that just answered must not fail every replica at once: %d", code)
	}
	w.advance(storageOKFor)
	if code, _ := w.get("/readyz"); code != 503 {
		t.Fatalf("storage down: %d", code)
	}
}

func TestChatMessagesCantBeInjected(t *testing.T) {
	w := newWorld(t)
	got := w.webhookCapture()
	// What a person types is kept, but it can't mention or link.
	w.s.notify("title", "<!channel> & <https://evil.example|click>")
	select {
	case m := <-got:
		var dec map[string]string
		json.Unmarshal([]byte(m), &dec)
		if strings.Contains(dec["text"], "<") || !strings.Contains(dec["text"], "&lt;!channel&gt; &amp;") {
			t.Fatalf("text: %q", dec["text"])
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no webhook")
	}
}

// While draining, the load balancer sees the replica as not ready, but requests still work.
func TestDrainingFailsReadinessButKeepsServing(t *testing.T) {
	w := newWorld(t)
	w.addNPM("demo", "1.0.0", map[string]string{"1.0.0": oldTime})
	if code, _ := w.get("/readyz"); code != 200 {
		t.Fatalf("ready before shutdown: %d", code)
	}
	w.s.drain(0)
	if code, body := w.get("/readyz"); code != 503 || !strings.Contains(body, "shutting down") {
		t.Fatalf("readyz while draining: %d %q", code, body)
	}
	if code, _ := w.get("/healthz"); code != 200 {
		t.Fatalf("healthz while draining: %d", code)
	}
	if code, _ := w.get("/npm/demo/-/demo-1.0.0.tgz"); code != 200 {
		t.Fatalf("a download while draining: %d", code)
	}
}

// A daily job that failed must not wait a day: any replica runs it again within jobRetry.
func TestAFailedJobRunsAgainSoon(t *testing.T) {
	w := newWorld(t)
	ctx := t.Context()
	runs := 0
	job := func(_ context.Context) error {
		runs++
		if runs == 1 {
			return errors.New("storage is down")
		}
		return nil
	}
	w.s.runJobOnce(ctx, "daily-test", 24*time.Hour, job)
	w.s.runJobOnce(ctx, "daily-test", 24*time.Hour, job)
	if runs != 1 {
		t.Fatalf("a failed job ran again at once: %d runs", runs)
	}
	w.advance(jobRetry)
	w.s.runJobOnce(ctx, "daily-test", 24*time.Hour, job)
	if runs != 2 {
		t.Fatalf("a failed job didn't run again after %s: %d runs", jobRetry, runs)
	}
	w.advance(jobRetry + 23*time.Hour)
	w.s.runJobOnce(ctx, "daily-test", 24*time.Hour, job)
	if runs != 2 {
		t.Fatalf("a job that succeeded ran again before its schedule: %d runs", runs)
	}
}

// A replica that crashes in the middle of a daily job must not hold it for a day.
func TestAJobWhoseReplicaCrashedIsTakenOver(t *testing.T) {
	w := newWorld(t)
	ctx := t.Context()
	started, crashed := make(chan struct{}), make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.s.runJobOnce(ctx, "daily-test", 24*time.Hour, func(_ context.Context) error {
			close(started)
			<-crashed // never finishes while the other replica looks
			return nil
		})
	}()
	<-started
	later := w.s.now().Add(jobRetry)
	other := &Server{db: w.s.db, holder: "another-instance", now: func() time.Time { return later }}
	ran := false
	other.runJobOnce(ctx, "daily-test", 24*time.Hour, func(_ context.Context) error { ran = true; return nil })
	if !ran {
		t.Fatalf("the job wasn't taken over %s after its replica stopped answering", jobRetry)
	}
	// The first replica finishing late must not move the lease the other one now holds.
	close(crashed)
	<-done
	var holder string
	var expires int64
	if err := w.s.db.QueryRow(`SELECT holder, expires_at FROM leases WHERE name='daily-test'`).Scan(&holder, &expires); err != nil {
		t.Fatal(err)
	}
	if holder != "another-instance" || expires != later.Add(24*time.Hour).Unix() {
		t.Fatalf("lease is held by %q until %d", holder, expires)
	}
}

// A job that runs for longer than its claim keeps it, so another replica doesn't start the job too.
func TestARunningJobKeepsItsLease(t *testing.T) {
	w := newWorld(t)
	ctx := t.Context()
	// Real clocks: the renewal runs on a timer.
	first := &Server{db: w.s.db, holder: "first", now: time.Now}
	other := &Server{db: w.s.db, holder: "another-instance", now: time.Now}
	started, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		first.runJobOnce(ctx, "long-job", 2*time.Second, func(_ context.Context) error {
			close(started)
			time.Sleep(3200 * time.Millisecond)
			return nil
		})
	}()
	<-started
	time.Sleep(2200 * time.Millisecond) // past the first claim, which ended 2 seconds after the start at the latest
	if ok, err := other.acquireLease(ctx, "long-job", 2*time.Second); err != nil || ok {
		t.Fatalf("another replica took a job that was still running: %v %v", ok, err)
	}
	<-done
}
