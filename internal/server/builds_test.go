package server

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildsAnswerWhatWentIn(t *testing.T) {
	w := newWorld(t)
	w.addNPMSpec("usedpkg", []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a"}, {Version: "1.1.0", Time: days(30), Publisher: "a"}})
	before := w.upstream.Load()
	code, res := w.recordBuild("", buildInput{Name: "acme/api", Number: "41", Commit: "abcdef0123456789", Repo: "https://github.com/acme/api", Branch: "main", URL: "https://ci.example/41", Status: "success",
		Produced: []buildItem{{"npm", "acme-api", "1.2.3", sampleSHA}, {"npm", "../bad", "1", ""}},
		Consumed: []projectPackage{{"npm", "usedpkg", "1.0.0"}, {"nope", "x", "1"}}})
	if code != 200 || res.Produced != 1 || res.Consumed != 1 || res.Skipped != 2 {
		t.Fatalf("%d %+v", code, res)
	}
	if got := w.upstream.Load(); got != before {
		t.Fatalf("recording made %d upstream requests", got-before)
	}
	admin := w.adminBrowser()
	for _, q := range []string{"acme/api", "abcdef01", sampleSHA, "usedpkg", "usedpkg@1.0.0", "acme-api@1.2.3"} {
		if _, page := w.page(admin, "/builds?q="+url.QueryEscape(q)); !strings.Contains(page, "acme/api #41") {
			t.Errorf("searching for %q should find it", q)
		}
	}
	for _, q := range []string{"usedpkg@9.9.9", "unrelated"} {
		if _, page := w.page(admin, "/builds?q="+url.QueryEscape(q)); strings.Contains(page, "acme/api #41") {
			t.Errorf("searching for %q shouldn't find it", q)
		}
	}
	code, page := w.page(admin, fmt.Sprintf("/builds/%d", res.ID))
	if code != 200 {
		t.Fatal(code)
	}
	for _, want := range []string{"abcdef0123456789", "github.com/acme/api", "acme-api", "usedpkg", "Open this run", "Nothing stored yet"} {
		if !strings.Contains(page, want) {
			t.Errorf("the build's page lacks %q", want)
		}
	}
	if _, page := w.page(admin, "/packages/npm/usedpkg?tab=builds"); !strings.Contains(page, "acme/api #41") {
		t.Fatal("the package's page should link the build")
	}

	// A malware report later names the build.
	w.osv["usedpkg"] = `{"vulns":[{"id":"MAL-8","affected":[{"package":{"name":"usedpkg","ecosystem":"npm"},"versions":["1.0.0"]}]}]}`
	if err := w.s.recheck(t.Context()); err != nil {
		t.Fatal(err)
	}
	if w.incidents("malware-in-project") != 1 {
		t.Fatal("it should open an incident")
	}
	if _, page := w.page(admin, "/incidents"); !strings.Contains(page, "acme/api #41") {
		t.Fatal("the incident should name the build")
	}
	if _, page := w.page(admin, "/builds"); !strings.Contains(page, "1 package reported as malware") {
		t.Fatal("the list should show it")
	}
	if _, page := w.page(admin, fmt.Sprintf("/builds/%d", res.ID)); !strings.Contains(page, "MAL-8") {
		t.Fatal("the build's page should say why")
	}
	// The next build that uses it is told straight away.
	if _, res := w.recordBuild("", buildInput{Name: "acme/api", Number: "42", Consumed: []projectPackage{{"npm", "usedpkg", "1.0.0"}}}); len(res.KnownMalware) != 1 {
		t.Fatalf("%+v", res)
	}
	// Reporting the same run again replaces it.
	if _, res2 := w.recordBuild("", buildInput{Name: "acme/api", Number: "41", Consumed: []projectPackage{{"npm", "usedpkg", "1.1.0"}}}); res2.ID != res.ID {
		t.Fatal("the same run should keep its record")
	}
	if _, page := w.page(admin, fmt.Sprintf("/builds/%d", res.ID)); strings.Contains(page, "MAL-8") {
		t.Fatal("a replaced record shouldn't keep what it dropped")
	}
}

// A file stored under a version that its build didn't make is what a stolen publish token looks like.
func TestBuildCatchesAFileItDidntMake(t *testing.T) {
	w := newWorld(t)
	w.addNPMSpec("shipped", []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a"}})
	if code, _ := w.get("/npm/shipped/-/shipped-1.0.0.tgz"); code != 200 {
		t.Fatal(code)
	}
	var real string
	w.s.db.QueryRow(`SELECT sha256 FROM artifacts WHERE name='shipped'`).Scan(&real)
	_, same := w.recordBuild("", buildInput{Name: "a", Number: "1", Produced: []buildItem{{"npm", "shipped", "1.0.0", real}, {"npm", "never-stored", "1.0.0", sampleSHA}}})
	if len(same.Mismatches) != 0 {
		t.Fatalf("the same file: %+v", same)
	}
	if _, page := w.page(w.adminBrowser(), fmt.Sprintf("/builds/%d", same.ID)); !strings.Contains(page, "Same file") || !strings.Contains(page, "Nothing stored yet") || strings.Contains(page, "A different file is stored") {
		t.Fatal("the page should compare each produced file with what's stored")
	}
	_, res := w.recordBuild("", buildInput{Name: "a", Number: "2", Produced: []buildItem{{"npm", "shipped", "1.0.0", sampleSHA}}})
	if len(res.Mismatches) != 1 || w.incidents("build-mismatch") != 1 {
		t.Fatalf("a different file: %+v", res)
	}
	admin := w.adminBrowser()
	if _, page := w.page(admin, fmt.Sprintf("/builds/%d", res.ID)); !strings.Contains(page, "A different file is stored") {
		t.Fatal("the page should say so")
	}
}

func TestBuildInputIsChecked(t *testing.T) {
	w := newWorld(t)
	for _, bad := range []buildInput{{Number: "1"}, {Name: "a"}, {Name: "a", Number: "1", Status: "weird"}} {
		if code, _ := w.recordBuild("", bad); code != http.StatusBadRequest {
			t.Errorf("%+v: %d", bad, code)
		}
	}
	// Only a web address becomes a link, because CI could be told to report anything.
	_, res := w.recordBuild("", buildInput{Name: "a", Number: "1", URL: "javascript:alert(1)", Repo: "<script>x</script>", Produced: []buildItem{{"npm", "p", "1", "not-a-hash"}}})
	if res.Skipped != 1 {
		t.Fatalf("a bad hash should be skipped: %+v", res)
	}
	_, page := w.page(w.adminBrowser(), fmt.Sprintf("/builds/%d", res.ID))
	if strings.Contains(page, "javascript:") || strings.Contains(page, "<script>x") {
		t.Fatal("reported text must stay text")
	}
	w.s.cfg.AllowAnonymous = false
	if code, _ := w.recordBuild("", buildInput{Name: "a", Number: "2"}); code != http.StatusUnauthorized {
		t.Fatalf("no token: %d", code)
	}
	if code, _ := w.recordBuild(w.agentToken(nil), buildInput{Name: "a", Number: "2"}); code != http.StatusForbidden {
		t.Fatalf("an AI's token: %d", code)
	}
	it, err := parseProduced("python:acme-lib@2.0.0")
	if err != nil || it.Registry != "python" || it.Name != "acme-lib" || it.Version != "2.0.0" {
		t.Fatalf("%+v %v", it, err)
	}
	it, err = parseProduced("npm:@acme/lib@1.0.0")
	if err != nil || it.Name != "@acme/lib" || it.Version != "1.0.0" {
		t.Fatalf("a scoped name: %+v %v", it, err)
	}
	file := filepath.Join(t.TempDir(), "f.tgz")
	os.WriteFile(file, []byte("x"), 0o600)
	if it, err := parseProduced("npm:a@1=" + file); err != nil || !buildSHARe.MatchString(it.SHA256) {
		t.Fatalf("%+v %v", it, err)
	}
	for _, bad := range []string{"nothing", "npm:noversion", "npm:a@1=/no/such/file"} {
		if _, err := parseProduced(bad); err == nil {
			t.Errorf("%q should be refused", bad)
		}
	}
	t.Setenv("GITLAB_CI", "")
	t.Setenv("GITHUB_ACTIONS", "true")
	t.Setenv("GITHUB_REPOSITORY", "acme/api")
	t.Setenv("GITHUB_RUN_NUMBER", "7")
	t.Setenv("GITHUB_SERVER_URL", "https://github.com")
	t.Setenv("GITHUB_RUN_ID", "99")
	if d := ciDefaults(); d.Name != "acme/api" || d.Number != "7" || d.URL != "https://github.com/acme/api/actions/runs/99" {
		t.Fatalf("%+v", d)
	}
}
