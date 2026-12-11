package server

import (
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGoProxyOffersOnlyWhatsCleared(t *testing.T) {
	w := newWorld(t)
	w.addGoModule("example.com/lib", []goRelease{{"v1.0.0", 60, "package lib\n"}, {"v1.1.0", 30, "package lib\n"}, {"v1.2.0", 1, "package lib\n"}})

	code, list := w.get("/go/example.com/lib/@v/list")
	if code != 200 || list != "v1.0.0\nv1.1.0\n" {
		t.Fatalf("list: %d %q", code, list)
	}
	if code, body := w.get("/go/example.com/lib/@latest"); code != 200 || !strings.Contains(body, `"Version":"v1.1.0"`) {
		t.Fatalf("latest should be the newest cleared: %d %s", code, body)
	}
	if code, body := w.get("/go/example.com/lib/@v/v1.1.0.info"); code != 200 || !strings.Contains(body, days(30)) {
		t.Fatalf("info: %d %s", code, body)
	}
	if code, _ := w.get("/go/example.com/lib/@v/v1.1.0.mod"); code != 200 {
		t.Fatalf("mod: %d", code)
	}
	code, body := w.get("/go/example.com/lib/@v/v1.1.0.zip")
	if code != 200 || !strings.HasPrefix(body, "PK") {
		t.Fatalf("zip: %d", code)
	}
	if w.events("cleared") != 1 {
		t.Fatalf("only the zip counts as a download: %d", w.events("cleared"))
	}

	// A held release can't be reached by asking for it directly, and isn't fetched.
	before := w.upstream.Load()
	for _, suffix := range []string{".info", ".mod", ".zip"} {
		if code, body := w.get("/go/example.com/lib/@v/v1.2.0" + suffix); code != http.StatusForbidden || !strings.Contains(body, "quarantine") {
			t.Errorf("%s: %d %s", suffix, code, body)
		}
	}
	if got := w.upstream.Load(); got != before {
		t.Errorf("a held release caused %d upstream requests", got-before)
	}
	var stored int
	w.s.db.QueryRow(`SELECT count(*) FROM artifacts WHERE eco='go' AND version='v1.2.0'`).Scan(&stored)
	if stored != 0 {
		t.Fatal("a held release was stored")
	}

	// A person's exception works here like everywhere else.
	w.form(w.adminBrowser(), "/overrides", url.Values{"eco": {"go"}, "name": {"example.com/lib"}, "version": {"v1.2.0"}, "action": {"allow"}, "reason": {"tested"}, "expires_days": {"7"}})
	if _, list := w.get("/go/example.com/lib/@v/list"); !strings.Contains(list, "v1.2.0") {
		t.Fatal("an allow should list it")
	}
	if code, _ := w.page(w.adminBrowser(), "/packages/go/example.com/lib"); code != 200 {
		t.Fatalf("package page: %d", code)
	}
}

// The checksum database is what makes a file trustworthy, so a file it can't vouch for isn't served.
func TestGoFilesMustMatchTheChecksumDatabase(t *testing.T) {
	w := newWorld(t)
	w.addGoModule("example.com/tampered", []goRelease{{"v1.0.0", 60, "package a\n"}})
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	f, _ := zw.Create("example.com/tampered@v1.0.0/lib.go")
	io.WriteString(f, "package a // with a backdoor\n")
	zw.Close()
	w.files["/example.com/tampered/@v/v1.0.0.zip"] = buf.Bytes()
	if code, _ := w.get("/go/example.com/tampered/@v/v1.0.0.zip"); code == http.StatusOK {
		t.Fatal("a file that doesn't match the database was served")
	}
	if w.incidents("hash-mismatch") != 1 {
		t.Fatal("a mismatch should open an incident")
	}

	w.addGoModule("example.com/unknown", []goRelease{{"v1.0.0", 60, "package a\n"}})
	w.s.goSumLookup = func(string, string) (string, string, error) { return "", "", errors.New("the database is down") }
	code, body := w.get("/go/example.com/unknown/@v/v1.0.0.zip")
	if code != http.StatusBadGateway || !strings.Contains(body, "can't be verified") {
		t.Fatalf("when it can't be checked it must not be served: %d %s", code, body)
	}

	// Once pinned, the file can't change even if the database were to disagree later.
	w = newWorld(t)
	w.addGoModule("example.com/pinned", []goRelease{{"v1.0.0", 60, "package a\n"}})
	if code, _ := w.get("/go/example.com/pinned/@v/v1.0.0.zip"); code != 200 {
		t.Fatalf("first: %d", code)
	}
	w.s.db.Exec(`UPDATE go_versions SET h1_zip='h1:AAAA'`)
	if code, _ := w.get("/go/example.com/pinned/@v/v1.0.0.zip"); code == http.StatusOK {
		t.Fatal("a changed hash should be refused")
	}
	if w.incidents("hash-changed") != 1 {
		t.Fatal("a changed hash should open an incident")
	}
}

func TestGoNamesAndPaths(t *testing.T) {
	w := newWorld(t)
	// Capitals are written with a "!" in the protocol.
	w.addGoModule("github.com/Azure/sdk", []goRelease{{"v1.0.0", 60, "package a\n"}})
	if code, list := w.get("/go/github.com/!azure/sdk/@v/list"); code != 200 || !strings.Contains(list, "v1.0.0") {
		t.Fatalf("escaped path: %d %q", code, list)
	}
	if code, _ := w.get("/go/github.com/!azure/sdk/@v/v1.0.0.zip"); code != 200 {
		t.Fatalf("escaped zip: %d", code)
	}
	var stored int
	w.s.db.QueryRow(`SELECT count(*) FROM artifacts WHERE name='github.com/Azure/sdk'`).Scan(&stored)
	if stored != 1 {
		t.Fatal("it should be stored under its real name")
	}
	for _, bad := range []string{"/go/", "/go/example.com/lib", "/go/../../etc/@v/list", "/go/example.com/lib/@v/nonsense.zip", "/go/example.com/lib/@v/v1.0.0.exe", "/go/UPPER/@v/list"} {
		if code, _ := w.get(bad); code == http.StatusOK {
			t.Errorf("%s: %d", bad, code)
		}
	}
	if code, _, _ := w.form(w.browser(), "/go/example.com/lib/@v/list", url.Values{}); code == http.StatusOK {
		t.Error("POST should not work")
	}
}

// An internal module's name mustn't reach the public proxy or the public checksum database.
func TestGoKeepsPrivateNamesInside(t *testing.T) {
	w := newWorld(t)
	w.s.cfg.Reserved = []string{"git.acme.example/*"}
	before := w.upstream.Load()
	for _, p := range []string{"/go/git.acme.example/secret/@v/list", "/go/git.acme.example/secret/@latest", "/go/git.acme.example/secret/@v/v1.0.0.zip", "/go/sumdb/sum.golang.org/lookup/git.acme.example/secret@v1.0.0"} {
		if code, body := w.get(p); code != http.StatusNotFound || !strings.Contains(body, "reserved") {
			t.Errorf("%s: %d %s", p, code, body)
		}
	}
	if got := w.upstream.Load(); got != before {
		t.Fatalf("%d upstream requests for a private name", got-before)
	}
}

func TestGoChecksumDatabaseProxy(t *testing.T) {
	w := newWorld(t)
	w.docs["/latest"] = "signed tree"
	w.docs["/lookup/example.com/lib@v1.0.0"] = "record"
	if code, _ := w.get("/go/sumdb/sum.golang.org/supported"); code != 200 {
		t.Fatalf("supported: %d", code)
	}
	if code, body := w.get("/go/sumdb/sum.golang.org/latest"); code != 200 || body != "signed tree" {
		t.Fatalf("latest: %d %q", code, body)
	}
	if code, body := w.get("/go/sumdb/sum.golang.org/lookup/example.com/lib@v1.0.0"); code != 200 || body != "record" {
		t.Fatalf("lookup: %d %q", code, body)
	}
	for _, bad := range []string{"/go/sumdb/evil.example/latest", "/go/sumdb/sum.golang.org/../../secret", "/go/sumdb/sum.golang.org/anything"} {
		if code, _ := w.get(bad); code == http.StatusOK {
			t.Errorf("%s: %d", bad, code)
		}
	}
	// An encoded slash must not let a tile or lookup path reach another path upstream.
	w.files["/latest"] = []byte("signed tree")
	for _, bad := range []string{"/go/sumdb/sum.golang.org/tile/..%2F..%2Flatest", "/go/sumdb/sum.golang.org/tile/8/..%2f..%2flatest", "/go/sumdb/sum.golang.org/lookup/example.com/lib@v1.0.0%2F..%2F..%2Flatest", "/go/sumdb/sum.golang.org/tile/8/0/x%3Fa"} {
		if code, body := w.get(bad); code != http.StatusNotFound {
			t.Errorf("%s: %d %q, want 404", bad, code, body)
		}
	}
}

func TestGoThreatDataAndRules(t *testing.T) {
	w := newWorld(t)
	w.addGoModule("example.com/bad", []goRelease{{"v1.0.0", 60, "package a\n"}, {"v1.1.0", 30, "package a\n"}})
	w.osv["example.com/bad"] = `{"vulns":[{"id":"MAL-G","affected":[{"package":{"name":"example.com/bad","ecosystem":"Go"},"ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.0"},{"fixed":"1.1.0"}]}]}]}]}`
	if _, list := w.get("/go/example.com/bad/@v/list"); list != "v1.1.0\n" {
		t.Fatalf("a Go version with a v should match a report without one: %q", list)
	}
	if code, body := w.get("/go/example.com/bad/@v/v1.0.0.zip"); code == 200 || !strings.Contains(body, "MAL-G") {
		t.Fatalf("known malware: %d %s", code, body)
	}

	// A release dated before a listing that didn't include it has its clock started now. Go's times come
	// from commits, so this is what stops someone tagging an old commit to skip quarantine.
	w = newWorld(t)
	w.addGoModule("example.com/old", []goRelease{{"v1.0.0", 60, "package a\n"}})
	w.get("/go/example.com/old/@v/list")
	w.advance(backdateGrace + metaTTL + time.Minute)
	w.addGoModule("example.com/old", []goRelease{{"v1.0.0", 60, "package a\n"}, {"v1.1.0", 30, "package a\n"}})
	if _, list := w.get("/go/example.com/old/@v/list"); strings.Contains(list, "v1.1.0") {
		t.Fatalf("a backdated release should be held: %q", list)
	}
	if w.incidents("backdated") != 1 {
		t.Fatal("it should open an incident")
	}

	// A sudden release after silence works from the same dates.
	w = newWorld(t)
	w.addGoModule("example.com/sleepy", []goRelease{{"v1.0.0", 900, "package a\n"}, {"v1.5.0", 20, "package a\n"}})
	if got := signalCodes(w.verdictFor("go", "example.com/sleepy", "v1.5.0")); !strings.Contains(got, "dormant-release") {
		t.Fatalf("signals: %q", got)
	}
}

func TestGoComparesAndReportsProjects(t *testing.T) {
	w := newWorld(t)
	w.addGoModule("example.com/cmp", []goRelease{{"v1.0.0", 60, "package old\n"}, {"v1.1.0", 30, "package new\n"}})
	code, page := w.page(w.adminBrowser(), "/diff/go/example.com/cmp?to=v1.1.0")
	if code != 200 || !strings.Contains(page, "lib.go") || !strings.Contains(page, "line-add") {
		t.Fatalf("compare: %d", code)
	}
	list := parseGoSum([]byte("example.com/a v1.2.3 h1:x=\nexample.com/a v1.2.3/go.mod h1:y=\nexample.com/b v2.0.0+incompatible/go.mod h1:z=\n"))
	if len(list) != 1 || list[0].Name != "example.com/a" || list[0].Version != "v1.2.3" {
		t.Fatalf("go.sum: %+v", list)
	}
	w.report("", "acme/svc", projectPackage{"go", "example.com/cmp", "v1.0.0"})
	if _, page := w.page(w.adminBrowser(), "/projects?q=example.com/cmp"); !strings.Contains(page, "acme/svc") {
		t.Fatal("search should find a Go module")
	}
	if _, m, err := parseConfigFile(writeConfig(t, "quarantine:\n  go: 30d\nupstreams:\n  go: https://goproxy.example.com\n")); err != nil || m.Quarantine["go\x00"] != 30*24*time.Hour {
		t.Fatalf("config: %v %+v", err, m)
	}
}

// TestLiveGoModule fetches one tiny well-known module through the real proxy and the real checksum
// database, using the real client. Run it by hand with PRATIQUE_LIVE_GO=1.
func TestLiveGoModule(t *testing.T) {
	if os.Getenv("PRATIQUE_LIVE_GO") == "" {
		t.Skip("set PRATIQUE_LIVE_GO=1 to use the real services")
	}
	w := newWorld(t)
	w.s.cfg.GoProxy = "https://proxy.golang.org"
	w.s.cfg.GoSumDB = "https://sum.golang.org"
	w.s.goSumLookup = nil
	w.s.now = time.Now
	dir := t.TempDir()
	run := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("go", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GOPROXY="+w.front.URL+"/go", "GOFLAGS=-mod=mod -modcacherw", "GOMODCACHE="+t.TempDir(), "GOWORK=off", "GONOSUMDB=", "GONOPROXY=", "GOPRIVATE=", "GOINSECURE=*", "GOTOOLCHAIN=local")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("go %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	run("mod", "init", "example.com/livecheck")
	t.Log(run("get", "rsc.io/quote/v3@v3.1.0"))
	if got := w.events("cleared"); got == 0 {
		t.Fatal("the download should go through Pratique")
	}
	sum, err := os.ReadFile(filepath.Join(dir, "go.sum"))
	if err != nil {
		t.Fatal(err)
	}
	var want string
	w.s.db.QueryRow(`SELECT h1_zip FROM go_versions WHERE module='rsc.io/quote/v3' AND version='v3.1.0'`).Scan(&want)
	if want == "" || !strings.Contains(string(sum), want) {
		t.Fatalf("Pratique's checksum %q should match go.sum:\n%s", want, sum)
	}
}

func TestGoProxyMayOnlyRedirectToItsOwnBucket(t *testing.T) {
	w := newWorld(t)
	w.s.cfg.GoProxy = "https://proxy.golang.org"
	const goFile = "https://proxy.golang.org/github.com/a/b/@v/v1.0.0.zip"
	const bucket = "https://storage.googleapis.com/proxy-golang-org-prod/abc-github.com:a:b-v1.0.0.zip?Expires=1"
	for _, c := range []struct {
		name, from, to string
		ok             bool
	}{
		{"the Go proxy's bucket", goFile, bucket, true},
		{"someone else's bucket", goFile, "https://storage.googleapis.com/evil/x.zip", false},
		{"a bucket with a similar name", goFile, "https://storage.googleapis.com/proxy-golang-org-prod-evil/x.zip", false},
		{"climbing out of the bucket", goFile, "https://storage.googleapis.com/proxy-golang-org-prod/../evil/x.zip", false},
		{"climbing out, encoded", goFile, "https://storage.googleapis.com/proxy-golang-org-prod/%2e%2e/evil/x.zip", false},
		{"plain http", goFile, "http://storage.googleapis.com/proxy-golang-org-prod/x.zip", false},
		{"credentials in the URL", goFile, "https://u:p@storage.googleapis.com/proxy-golang-org-prod/x.zip", false},
		{"a lookalike host", goFile, "https://storage.googleapis.com.evil.example/proxy-golang-org-prod/x.zip", false},
		{"not from the Go proxy", "https://registry.npmjs.org/a/-/a-1.0.0.tgz", bucket, false},
		{"from another bucket", "https://storage.googleapis.com/evil/x", bucket, false},
	} {
		to, err := url.Parse(c.to)
		if err != nil {
			t.Fatal(err)
		}
		from, err := url.Parse(c.from)
		if err != nil {
			t.Fatal(err)
		}
		err = w.s.http.CheckRedirect(&http.Request{URL: to}, []*http.Request{{URL: from}})
		if (err == nil) != c.ok {
			t.Errorf("%s: allowed=%v, want %v (%v)", c.name, err == nil, c.ok, err)
		}
	}
}
