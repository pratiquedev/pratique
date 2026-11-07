package server

import (
	"bytes"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestParseLockfiles(t *testing.T) {
	cases := map[string]struct {
		body string
		want []string
	}{
		"package-lock.json":   {`{"lockfileVersion":3,"packages":{"":{"name":"me","version":"9.9.9"},"node_modules/a":{"version":"1.0.0"},"node_modules/a/node_modules/@s/b":{"version":"2.0.0"},"node_modules/alias":{"name":"real","version":"3.0.0"},"node_modules/local":{"link":true}}}`, []string{"npm a 1.0.0", "npm @s/b 2.0.0", "npm real 3.0.0"}},
		"npm-shrinkwrap.json": {`{"lockfileVersion":1,"dependencies":{"a":{"version":"1.0.0","dependencies":{"b":{"version":"2.0.0"}}},"g":{"version":"github:x/y#abc"}}}`, []string{"npm a 1.0.0", "npm b 2.0.0"}},
		"yarn.lock":           {"# yarn lockfile v1\n\n\"@s/b@^2.0.0\", \"@s/b@^2.1.0\":\n  version \"2.1.0\"\n  resolved \"x\"\n\na@^1.0.0:\n  version \"1.0.0\"\n", []string{"npm @s/b 2.1.0", "npm a 1.0.0"}},
		"pnpm-lock.yaml":      {"lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: x}\n  '@s/b@2.0.0(peer@1.0.0)':\n    resolution: {integrity: y}\n  /c/3.0.0:\n    resolution: {integrity: z}\n", []string{"npm a 1.0.0", "npm @s/b 2.0.0", "npm c 3.0.0"}},
		"composer.lock":       {`{"packages":[{"name":"acme/a","version":"v1.0.0"}],"packages-dev":[{"name":"acme/b","version":"2.0.0"}]}`, []string{"composer acme/a 1.0.0", "composer acme/b 2.0.0"}},
		"uv.lock":             {"version = 1\n\n[[package]]\nname = \"me\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\n\n[[package]]\nname = \"requests\"\nversion = \"2.31.0\"\nsource = { registry = \"https://x\" }\n\n[package.optional-dependencies]\nsocks = [\n]\n", []string{"python requests 2.31.0"}},
		"poetry.lock":         {"[[package]]\nname = \"flask\"\nversion = \"3.0.0\"\n\n[package.dependencies]\nclick = \">=8\"\n\n[metadata]\nlock-version = \"2.0\"\n", []string{"python flask 3.0.0"}},
		"requirements.txt":    {"# comment\nflask==3.0.0\nrequests[socks]===2.31.0 ; python_version > '3.8'\nnumpy>=1.0\n-r other.txt\n", []string{"python flask 3.0.0", "python requests 2.31.0"}},
	}
	for file, c := range cases {
		list, known, err := parseLockfile("some/dir/"+file, []byte(c.body))
		if err != nil || !known {
			t.Errorf("%s: known=%v err=%v", file, known, err)
			continue
		}
		var got []string
		for _, p := range list {
			got = append(got, p.Registry+" "+p.Name+" "+p.Version)
		}
		slices.Sort(got)
		want := slices.Clone(c.want)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s:\n got %v\nwant %v", file, got, want)
		}
	}
	if _, known, _ := parseLockfile("notes.md", []byte("x")); known {
		t.Error("an unknown file shouldn't be read")
	}
	if _, _, err := parseLockfile("package-lock.json", []byte("{broken")); err == nil {
		t.Error("a broken lockfile should say so")
	}
}

func TestInventoryAnswersWhoHasIt(t *testing.T) {
	w := newWorld(t)
	w.addNPMSpec("hurt", []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a"}, {Version: "1.0.1", Time: days(30), Publisher: "a"}})
	before := w.upstream.Load()

	if code, res := w.report("", "acme/api", projectPackage{"npm", "hurt", "1.0.0"}, projectPackage{"npm", "../../etc", "1"}, projectPackage{"nope", "x", "1"}, projectPackage{"python", "Flask_Thing", "3.0.0"}); code != http.StatusOK || res.Packages != 2 || res.Skipped != 2 {
		t.Fatalf("report: %d %+v", code, res)
	}
	w.report("", "acme/web", projectPackage{"npm", "hurt", "1.0.1"})
	if got := w.upstream.Load(); got != before {
		t.Fatalf("reporting made %d upstream requests", got-before)
	}
	admin := w.adminBrowser()
	_, page := w.page(admin, "/projects?q=hurt")
	if !strings.Contains(page, "acme/api") || !strings.Contains(page, "acme/web") || !strings.Contains(page, "2 uses of hurt") {
		t.Fatal("search by name should find both")
	}
	_, page = w.page(admin, "/projects?q=hurt@1.0.1")
	if strings.Contains(page, ">acme/api</a></td>\n        <td class=\"cell-pkg\"") {
		t.Fatal("search by version should narrow it")
	}
	_, page = w.page(admin, "/projects?q=flask-thing")
	if !strings.Contains(page, "acme/api") {
		t.Fatal("Python names are normalized")
	}
	_, page = w.page(admin, "/packages/npm/hurt?tab=dependents")
	if !strings.Contains(page, "acme/web") {
		t.Fatal("the package page should say who uses it")
	}

	// A report arrives later, and neither project ever installed through Pratique.
	w.osv["hurt"] = `{"vulns":[{"id":"MAL-7","summary":"bad","affected":[{"package":{"name":"hurt","ecosystem":"npm"},"versions":["1.0.0"]}]}]}`
	if err := w.s.recheck(t.Context()); err != nil {
		t.Fatal(err)
	}
	if w.incidents("malware-in-project") != 1 {
		t.Fatal("the recheck should open an incident for a project's lockfile")
	}
	_, page = w.page(admin, "/incidents")
	if !strings.Contains(page, "A project or build uses a package reported as malware") || !strings.Contains(page, "acme/api") || strings.Contains(page, "acme/web") {
		t.Fatal("the incident should name the project with that version only")
	}
	_, page = w.page(admin, "/projects")
	if !strings.Contains(page, "1 package reported as malware") {
		t.Fatal("the list should show the affected project")
	}

	// The next report says so straight away, and dropping the package clears the project.
	if code, res := w.report("", "acme/api", projectPackage{"npm", "hurt", "1.0.0"}); code != 200 || len(res.KnownMalware) != 1 || res.KnownMalware[0].Report != "MAL-7" {
		t.Fatalf("report: %d %+v", code, res)
	}
	w.report("", "acme/api", projectPackage{"npm", "hurt", "1.0.1"})
	_, page = w.page(admin, "/projects")
	if strings.Contains(page, "reported as malware</span>") {
		t.Fatal("a project that dropped it is no longer affected")
	}
}

func TestInventoryNeedsAToken(t *testing.T) {
	w := newWorld(t)
	w.s.cfg.AllowAnonymous = false
	if code, _ := w.report("", "acme/api"); code != http.StatusUnauthorized {
		t.Fatalf("no token: %d", code)
	}
	if code, _ := w.report(w.agentToken(nil), "acme/api"); code != http.StatusForbidden {
		t.Fatalf("an AI's token: %d", code)
	}
	var n int
	w.s.db.QueryRow(`SELECT count(*) FROM projects`).Scan(&n)
	if n != 0 {
		t.Fatal("nothing should have been saved")
	}
}

// A private package's name is in the inventory, but it must never reach an outside service.
func TestInventoryKeepsPrivateNamesInside(t *testing.T) {
	w := newWorld(t)
	w.report("", "acme/api", projectPackage{"npm", "acme-secret", "1.0.0"})
	before := w.upstream.Load()
	if err := w.s.recheck(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := w.upstream.Load(); got != before {
		t.Fatalf("%d upstream requests", got-before)
	}
	var intel int
	w.s.db.QueryRow(`SELECT count(*) FROM intel WHERE name='acme-secret'`).Scan(&intel)
	if intel != 0 {
		t.Fatal("the name was sent to OSV")
	}
}

func TestProjectPages(t *testing.T) {
	w := newWorld(t)
	w.report("", "acme/api", projectPackage{"npm", "alpha", "1.0.0"}, projectPackage{"npm", "beta", "2.0.0"})
	admin := w.adminBrowser()
	var id int64
	w.s.db.QueryRow(`SELECT id FROM projects WHERE name='acme/api'`).Scan(&id)
	path := fmt.Sprintf("/projects/%d", id)
	if _, page := w.page(admin, path+"?q=alph"); !strings.Contains(page, "alpha") || strings.Contains(page, ">beta<") {
		t.Fatal("search within a project")
	}
	if _, err := w.s.db.Exec(`UPDATE projects SET updated_at=?`, clock.Add(-projectStaleAfter-time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	if _, page := w.page(admin, path); !strings.Contains(page, "hasn&#39;t reported") && !strings.Contains(page, "hasn't reported") {
		t.Fatal("an old report should say so")
	}
	if code, _ := w.page(admin, "/projects/9999"); code != http.StatusNotFound {
		t.Fatalf("no such project: %d", code)
	}
	w.s.cfg.Allowed = []string{"@example.com"}
	if code, _, _ := w.form(w.sessionFor("dev@example.com"), path+"/delete", url.Values{}); code != http.StatusForbidden {
		t.Fatalf("a viewer removed a project: %d", code)
	}
	w.form(admin, path+"/delete", url.Values{})
	var n int
	w.s.db.QueryRow(`SELECT count(*) FROM project_packages`).Scan(&n)
	if n != 0 {
		t.Fatal("its packages should go too")
	}
}

func TestUploadLockfileFromTheBrowser(t *testing.T) {
	w := newWorld(t)
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	mw.WriteField("project", "acme/uploaded")
	f, _ := mw.CreateFormFile("lockfile", "requirements.txt")
	f.Write([]byte("flask==3.0.0\n" + strings.Repeat("# padding\n", 200000))) // bigger than a form's usual limit
	mw.Close()
	admin := w.adminBrowser()
	req, _ := http.NewRequest(http.MethodPost, w.front.URL+"/projects/upload", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Origin", w.front.URL)
	resp, err := admin.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("upload: %d", resp.StatusCode)
	}
	if _, page := w.page(admin, "/projects?q=flask"); !strings.Contains(page, "acme/uploaded") {
		t.Fatal("the upload should be searchable")
	}
}
