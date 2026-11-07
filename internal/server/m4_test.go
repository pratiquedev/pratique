package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/justpolidor/pratique/internal/blobstore"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

const (
	testDatabaseEnv = "PRATIQUE_TEST_DATABASE_URL" // run the whole suite on Postgres
	testS3Env       = "PRATIQUE_TEST_S3_ENDPOINT"  // run the whole suite on S3-compatible storage
)

// applyTestBackends points a test server at real Postgres or S3 when asked, with data isolated per
// test. Every test in the suite then doubles as a check of that backend.
func applyTestBackends(t *testing.T, cfg *Config) {
	t.Helper()
	id, err := randomHex(6)
	if err != nil {
		t.Fatal(err)
	}
	if base := os.Getenv(testDatabaseEnv); base != "" {
		schema := "t" + id
		admin, err := sql.Open("pgx", base)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := admin.Exec(`CREATE SCHEMA ` + schema); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			admin.Exec(`DROP SCHEMA ` + schema + ` CASCADE`)
			admin.Close()
		})
		sep := "?"
		if strings.Contains(base, "?") {
			sep = "&"
		}
		cfg.DatabaseURL = base + sep + "search_path=" + schema
	}
	if endpoint := os.Getenv(testS3Env); endpoint != "" {
		cfg.S3Endpoint, cfg.S3Insecure = endpoint, true
		cfg.S3Bucket = os.Getenv("PRATIQUE_TEST_S3_BUCKET")
		cfg.S3AccessKey = os.Getenv("PRATIQUE_TEST_S3_ACCESS_KEY")
		cfg.S3SecretKey = os.Getenv("PRATIQUE_TEST_S3_SECRET_KEY")
		cfg.S3Prefix = "test-" + id + "/"
		client, err := minio.New(endpoint, &minio.Options{Creds: credentials.NewStaticV4(cfg.S3AccessKey, cfg.S3SecretKey, "")})
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := client.BucketExists(context.Background(), cfg.S3Bucket); err != nil {
			t.Fatal(err)
		} else if !ok {
			if err := client.MakeBucket(context.Background(), cfg.S3Bucket, minio.MakeBucketOptions{}); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func auditKeypair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func seedEvents(t *testing.T, w *world, n int) {
	t.Helper()
	for i := range n {
		w.s.logEvent(t.Context(), event{Actor: "a", Action: "cleared", Name: fmt.Sprintf("pkg%d", i), Detail: "detail"})
	}
}

func TestAuditLogDetectsTampering(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name, sql string
		want      string
	}{
		{"changed event", `UPDATE events SET actor='innocent' WHERE id=3`, "was changed"},
		{"changed verdict", `UPDATE events SET action='refused' WHERE id=2`, "was changed"},
		{"removed event", `DELETE FROM events WHERE id=3`, "doesn't follow"},
		{"removed newest", `DELETE FROM events WHERE id=5`, "newest events were removed"},
		{"inserted unsigned event", `INSERT INTO events (ts, actor, ip, eco, name, version, file, action, rule, detail) VALUES (1,'x','','','','','','cleared','','')`, "inserted later"},
		{"forged signature", `UPDATE events SET sig='AAAA' WHERE id=2`, "invalid signature"},
		{"stripped signature", `UPDATE events SET sig='' WHERE id=2`, "isn't signed"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			pub, priv := auditKeypair(t)
			w.s.cfg.AuditKey = priv
			seedEvents(t, w, 5)
			if r, err := verifyChain(ctx, w.s.db, pub, ""); err != nil || r.Chained != 5 || r.Signed != 5 {
				t.Fatalf("a clean log must verify: %+v %v", r, err)
			}
			if _, err := w.s.db.Exec(c.sql); err != nil {
				t.Fatal(err)
			}
			_, err := verifyChain(ctx, w.s.db, pub, "")
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
		})
	}
}

// Someone who can write to the database can rebuild the chain, but not the signatures, and an
// unsigned rebuild can't reach back past a published anchor.
func TestAuditRebuildAndTruncationNeedTheKeyAndAnchor(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	pub, priv := auditKeypair(t)
	w.s.cfg.AuditKey = priv
	seedEvents(t, w, 3)
	r, err := verifyChain(ctx, w.s.db, pub, "")
	if err != nil {
		t.Fatal(err)
	}
	anchor := r.Head
	seedEvents(t, w, 2)
	if _, err := verifyChain(ctx, w.s.db, pub, anchor); err != nil {
		t.Fatalf("anchor from earlier: %v", err)
	}

	// Remove all but the first event, and rewrite the head to match. The chain itself looks fine.
	var firstHash string
	w.s.db.QueryRow(`SELECT hash FROM events WHERE id=1`).Scan(&firstHash)
	w.s.db.Exec(`DELETE FROM events WHERE id>1`)
	w.s.db.Exec(`UPDATE chain_head SET hash=? WHERE id=1`, firstHash)
	if _, err := verifyChain(ctx, w.s.db, pub, ""); err != nil {
		t.Fatalf("expected: without an anchor, truncation with a rewritten head can't be seen: %v", err)
	}
	if _, err := verifyChain(ctx, w.s.db, pub, anchor); err == nil || !strings.Contains(err.Error(), "anchor") {
		t.Fatalf("the anchor must expose it: %v", err)
	}

	// A chain rebuilt without the key verifies only until signatures are required.
	w2 := newWorld(t)
	seedEvents(t, w2, 2)
	if _, err := verifyChain(ctx, w2.s.db, nil, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyChain(ctx, w2.s.db, pub, ""); err == nil {
		t.Fatal("unsigned events must fail when a public key is given")
	}
}

func TestAuditChainStaysValidUnderConcurrency(t *testing.T) {
	w := newWorld(t)
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w.s.logEvent(context.Background(), event{Actor: "a", Action: "cleared", Name: fmt.Sprint(i)})
		}()
	}
	wg.Wait()
	r, err := verifyChain(context.Background(), w.s.db, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if r.Chained != 40 {
		t.Fatalf("lost events: %d of 40", r.Chained)
	}
}

// A client hanging up mustn't erase the record of what it did.
func TestAuditSurvivesCancelledRequest(t *testing.T) {
	w := newWorld(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	w.s.logEvent(ctx, event{Actor: "a", Action: "refused", Name: "x"})
	if w.events("refused") != 1 {
		t.Fatal("event lost")
	}
}

func TestLegacyEventsBeforeTheChain(t *testing.T) {
	w := newWorld(t)
	if _, err := w.s.db.Exec(`INSERT INTO events (ts, actor, ip, eco, name, version, file, action, rule, detail) VALUES (1,'old','','','','','','cleared','','')`); err != nil {
		t.Fatal(err)
	}
	seedEvents(t, w, 2)
	r, err := verifyChain(context.Background(), w.s.db, nil, "")
	if err != nil || r.Legacy != 1 || r.Chained != 2 {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestPublishAnchorGoesToWebhook(t *testing.T) {
	w := newWorld(t)
	got := make(chan string, 1)
	hook := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- string(b)
	}))
	defer hook.Close()
	w.s.cfg.WebhookURL = hook.URL
	seedEvents(t, w, 1)
	if err := w.s.publishAnchor(t.Context()); err != nil {
		t.Fatal(err)
	}
	var head string
	w.s.db.QueryRow(`SELECT hash FROM chain_head WHERE id=1`).Scan(&head)
	select {
	case b := <-got:
		if !strings.Contains(b, head) {
			t.Fatalf("anchor: %s", b)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no anchor")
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

// remoteBody hides the local file's type, so the store behaves like a bucket. Wrong bytes model
// someone with write access to it.
type remoteBody struct{ io.Reader }

func (remoteBody) Close() error { return nil }

type fakeRemoteStore struct {
	blobstore.Store
	replace []byte
}

func (c fakeRemoteStore) Open(ctx context.Context, sum string) (io.ReadCloser, int64, error) {
	rc, n, err := c.Store.Open(ctx, sum)
	if err != nil {
		return nil, 0, err
	}
	if c.replace == nil {
		return remoteBody{rc}, n, nil
	}
	rc.Close()
	return remoteBody{bytes.NewReader(c.replace)}, n, nil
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

func TestRemoteDependencies(t *testing.T) {
	for spec, want := range map[string]bool{
		"^1.0.0": false, "latest": false, "1.x || >=2.5.0": false, "npm:other@1.0.0": false, "*": false, "": false,
		"workspace:*": false, "https://evil.example/x.tgz": true, "http://evil.example/x.tgz": true,
		"git+https://github.com/a/b.git": true, "git://github.com/a/b": true, "git+ssh://git@github.com/a/b": true,
		"github:a/b": true, "a/b": true, "a/b#main": true, "file:../x": true, "gitlab:a/b": true,
	} {
		if got := remoteDependency(spec); got != want {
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

func TestSafeNext(t *testing.T) {
	for in, want := range map[string]string{
		"/settings": "/settings", "/packages/npm/x?a=1": "/packages/npm/x?a=1", "": "/",
		"//evil.example": "/", "/\\evil.example": "/", "https://evil.example": "/", "evil.example": "/",
		"/\t/evil.example": "/", "/\n/evil.example": "/", "\t//evil.example": "/", "javascript:alert(1)": "/",
	} {
		if got := safeNext(in); got != want {
			t.Errorf("safeNext(%q) = %q", in, got)
		}
	}
}

func TestClearedHashesLookLegacyUntilAnAnchorIsChecked(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	pub, priv := auditKeypair(t)
	w.s.cfg.AuditKey = priv
	seedEvents(t, w, 3)
	r, err := verifyChain(ctx, w.s.db, pub, "")
	if err != nil {
		t.Fatal(err)
	}
	anchor := r.Head
	if _, err := w.s.db.Exec(`UPDATE events SET hash=NULL, prev=NULL, sig=NULL, actor='forged'`); err != nil {
		t.Fatal(err)
	}
	if _, err := w.s.db.Exec(`UPDATE chain_head SET hash='' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	r, err = verifyChain(ctx, w.s.db, pub, "")
	if err != nil || r.Legacy != 3 {
		t.Fatalf("without outside data this reads as an old log, which the CLI warns about: %+v %v", r, err)
	}
	if _, err := verifyChain(ctx, w.s.db, pub, anchor); err == nil {
		t.Fatal("the anchor must expose it")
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

func TestReadyChecksStorage(t *testing.T) {
	w := newWorld(t)
	if code, _ := w.get("/readyz"); code != 200 {
		t.Fatal("ready")
	}
	w.s.store = failingStore{w.s.store}
	if code, _ := w.get("/readyz"); code != 503 {
		t.Fatalf("storage down: %d", code)
	}
}

type failingStore struct{ blobstore.Store }

func (failingStore) Ready(context.Context) error { return fmt.Errorf("down") }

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

func TestAuditKeyConfig(t *testing.T) {
	if _, err := parseAuditKey("not-a-key"); err == nil {
		t.Fatal("bad key accepted")
	}
	_, priv := auditKeypair(t)
	got, err := parseAuditKey(base64.StdEncoding.EncodeToString(priv.Seed()))
	if err != nil || !got.Equal(priv) {
		t.Fatalf("round trip: %v", err)
	}
	t.Setenv("PRATIQUE_DATABASE_URL", "mysql://nope")
	if _, err := configFromEnv(); err == nil {
		t.Fatal("non-Postgres URL accepted")
	}
}

// A browser keeps resending Basic credentials it saved for this address, which must not lock the
// person out of the login page or break the session they get from it.
func TestStaleBrowserCredentials(t *testing.T) {
	w := newWorld(t)
	get := func(c *http.Client, path, accept string) *http.Response {
		t.Helper()
		req, _ := http.NewRequest("GET", w.front.URL+path, nil)
		req.SetBasicAuth("x", "an-old-password-from-before")
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp
	}
	const html = "text/html,application/xhtml+xml"
	c := w.browser()
	if r := get(c, "/", html); r.StatusCode != 303 || !strings.HasPrefix(r.Header.Get("Location"), "/login") {
		t.Fatalf("browser: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if r := get(c, "/login", html); r.StatusCode != 200 {
		t.Fatalf("login page: %d", r.StatusCode)
	}
	if r := get(c, "/", "application/json"); r.StatusCode != 401 {
		t.Fatalf("a script with a wrong token must get a 401: %d", r.StatusCode)
	}
	if code, _, _ := w.form(c, "/login", url.Values{"token": {w.s.cfg.AdminToken}}); code != 303 {
		t.Fatalf("sign in: %d", code)
	}
	if r := get(c, "/", html); r.StatusCode != 200 {
		t.Fatalf("signed in with stale credentials still being sent: %d", r.StatusCode)
	}
	if r := get(c, "/login", html); r.StatusCode != 303 {
		t.Fatalf("a signed-in visit to the login page should move on: %d", r.StatusCode)
	}
	// Admin rights never come from a wrong token: this session has them only because it signed in.
	w.s.cfg.Allowed = []string{"@example.com"}
	viewer := w.sessionFor("dev@example.com")
	req, _ := http.NewRequest("POST", w.front.URL+"/settings/quarantine", strings.NewReader(url.Values{"eco": {"npm"}, "value": {"1"}, "unit": {"days"}}.Encode()))
	req.SetBasicAuth("x", "an-old-password-from-before")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := viewer.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("a viewer with a stale header: %d", resp.StatusCode)
	}
}
