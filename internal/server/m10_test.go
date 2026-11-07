package server

import (
	"archive/tar"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const vulnFixedIn101 = `{"vulns":[{"id":"GHSA-fix","summary":"Bad thing","database_specific":{"severity":"HIGH"},"affected":[{"package":{"name":"%s","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.0.1"}]}]}]}]}`

// offered says whether metadata lists a version.
func (w *world) offered(name, version string) bool {
	w.t.Helper()
	versions, _ := w.packument(name)["versions"].(map[string]any)
	_, ok := versions[version]
	return ok
}

func fixWorld(t *testing.T, name string, used bool) *world {
	t.Helper()
	w := newWorld(t)
	w.addNPMSpec(name, []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a"}, {Version: "1.0.1", Time: days(1), Publisher: "a"}})
	w.osv[name] = strings.ReplaceAll(vulnFixedIn101, "%s", name)
	if used {
		if code, body := w.get("/npm/" + name + "/-/" + name + "-1.0.0.tgz"); code != http.StatusOK {
			t.Fatalf("download: %d %s", code, body)
		}
	}
	return w
}

func TestFastTrackIsOffUntilTurnedOn(t *testing.T) {
	w := fixWorld(t, "fixme", true)
	if w.offered("fixme", "1.0.1") {
		t.Fatal("a fix must wait out quarantine unless this is turned on")
	}
	w.setRule(fastTrackRule, modeFastTrack, "high")
	if !w.offered("fixme", "1.0.1") {
		t.Fatal("a named fix should skip quarantine once it's on")
	}
	_, page := w.page(w.adminBrowser(), "/packages/npm/fixme")
	if !strings.Contains(page, "Fast-tracked out of quarantine as the fix for GHSA-fix") {
		t.Fatal("the package page should say why it was let through")
	}
	if code, body := w.get("/npm/fixme/-/fixme-1.0.1.tgz"); code != http.StatusOK {
		t.Fatalf("download of the fix: %d %s", code, body)
	}
}

func TestFastTrackOnlyAppliesWhenItShould(t *testing.T) {
	t.Run("you don't use an affected version", func(t *testing.T) {
		w := fixWorld(t, "unused", false)
		w.setRule(fastTrackRule, modeFastTrack, "high")
		if w.offered("unused", "1.0.1") {
			t.Fatal("nothing makes this urgent for you")
		}
	})
	t.Run("a stored file nobody received doesn't count", func(t *testing.T) {
		w := fixWorld(t, "merelystored", false)
		if _, err := w.s.db.Exec(`INSERT INTO artifacts (eco, name, version, file, sha256, declared, size, first_seen, sha1) VALUES ('npm','merelystored','1.0.0','merelystored-1.0.0.tgz','abc','x',1,1,'')`); err != nil {
			t.Fatal(err)
		}
		w.setRule(fastTrackRule, modeFastTrack, "high")
		if w.offered("merelystored", "1.0.1") {
			t.Fatal("a file stored only to compare it isn't in use")
		}
	})
	t.Run("a project's lockfile counts", func(t *testing.T) {
		w := fixWorld(t, "lockedin", false)
		w.report("", "acme/api", projectPackage{"npm", "lockedin", "1.0.0"})
		w.setRule(fastTrackRule, modeFastTrack, "high")
		if !w.offered("lockedin", "1.0.1") {
			t.Fatal("a lockfile using an affected version makes the fix urgent")
		}
	})
	t.Run("the report is below the severity", func(t *testing.T) {
		w := fixWorld(t, "minor", true)
		w.setRule(fastTrackRule, modeFastTrack, "critical")
		if w.offered("minor", "1.0.1") {
			t.Fatal("below the chosen severity")
		}
	})
	t.Run("another release isn't the named fix", func(t *testing.T) {
		w := newWorld(t)
		w.addNPMSpec("later", []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a"}, {Version: "1.0.1", Time: days(30), Publisher: "a"}, {Version: "1.0.2", Time: days(1), Publisher: "a"}})
		w.osv["later"] = strings.ReplaceAll(vulnFixedIn101, "%s", "later")
		w.get("/npm/later/-/later-1.0.0.tgz")
		w.setRule(fastTrackRule, modeFastTrack, "high")
		if w.offered("later", "1.0.2") {
			t.Fatal("only the version the report names")
		}
	})
	t.Run("it looks like an account takeover", func(t *testing.T) {
		w := newWorld(t)
		w.addNPMSpec("seized", []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a"}, {Version: "1.0.1", Time: days(1), Publisher: "stranger"}})
		w.osv["seized"] = strings.ReplaceAll(vulnFixedIn101, "%s", "seized")
		w.get("/npm/seized/-/seized-1.0.0.tgz")
		w.setRule(fastTrackRule, modeFastTrack, "high")
		if w.offered("seized", "1.0.1") {
			t.Fatal("a new publisher mustn't jump the queue")
		}
	})
	t.Run("a person's block and a malware report still win", func(t *testing.T) {
		w := fixWorld(t, "stopped", true)
		w.setRule(fastTrackRule, modeFastTrack, "high")
		w.form(w.adminBrowser(), "/overrides", url.Values{"eco": {"npm"}, "name": {"stopped"}, "version": {"1.0.1"}, "action": {"block"}, "reason": {"no"}})
		if w.offered("stopped", "1.0.1") {
			t.Fatal("a person's block wins")
		}
		w = fixWorld(t, "poisoned", true)
		w.setRule(fastTrackRule, modeFastTrack, "high")
		w.osv["poisoned"] = `{"vulns":[{"id":"MAL-1","summary":"bad","affected":[{"package":{"name":"poisoned","ecosystem":"npm"},"versions":["1.0.1"]}]},` + strings.TrimPrefix(strings.ReplaceAll(vulnFixedIn101, "%s", "poisoned"), `{"vulns":[`)
		if _, err := w.s.intel(t.Context(), "npm", "poisoned", true); err != nil {
			t.Fatal(err)
		}
		if w.offered("poisoned", "1.0.1") {
			t.Fatal("known malware is never fast-tracked")
		}
	})
}

func TestRuleModesAndNumbersAreChecked(t *testing.T) {
	w := newWorld(t)
	admin := w.adminBrowser()
	for _, bad := range []url.Values{
		{"code": {fastTrackRule}, "mode": {modeBlock}, "param": {"high"}},
		{"code": {"cve"}, "mode": {modeFastTrack}, "param": {"high"}},
		{"code": {"dormant-release"}, "mode": {modeWarn}, "param": {"0"}},
		{"code": {"dormant-release"}, "mode": {modeWarn}, "param": {"soon"}},
		{"code": {"unmaintained"}, "mode": {modeWarn}, "param": {"121"}},
	} {
		if code, _, _ := w.form(admin, "/settings/rules", bad); code != http.StatusBadRequest {
			t.Errorf("%v: %d", bad, code)
		}
	}
	for _, bad := range []string{
		"rules:\n  security-fast-track: { action: block }\n",
		"rules:\n  dormant-release: { action: warn, value: 500 }\n",
		"rules:\n  typosquat: { action: warn, value: 3 }\n",
	} {
		if _, _, err := parseConfigFile(writeConfig(t, bad)); err == nil {
			t.Errorf("%q should be refused", bad)
		}
	}
	_, m, err := parseConfigFile(writeConfig(t, "rules:\n  dormant-release: { action: block, value: 6 }\n  security-fast-track: { action: fast-track, severity: critical }\n"))
	if err != nil {
		t.Fatal(err)
	}
	if m.Rules["dormant-release"].Param != "6" || m.Rules[fastTrackRule].Mode != modeFastTrack || m.Rules[fastTrackRule].Param != "critical" {
		t.Fatalf("%+v", m.Rules)
	}
}

func signalCodes(v verdict) string {
	var out []string
	for _, s := range v.Signals {
		out = append(out, s.Code)
	}
	return strings.Join(out, ",")
}

func (w *world) verdictFor(eco, name, version string) verdict {
	w.t.Helper()
	versions, err := w.s.packageVersions(w.t.Context(), eco, name)
	if err != nil {
		w.t.Fatal(err)
	}
	info, ok := versions[version]
	if !ok {
		w.t.Fatalf("%s has no %s", name, version)
	}
	pol, err := w.s.policyFor(w.t.Context(), eco, name)
	if err != nil {
		w.t.Fatal(err)
	}
	return pol.check(version, info.Published, info.Facts)
}

func TestDormantRelease(t *testing.T) {
	w := newWorld(t)
	w.addNPMSpec("sleepy", []npmSpec{{Version: "1.0.0", Time: days(900), Publisher: "a"}, {Version: "1.0.1", Time: days(800), Publisher: "a"}, {Version: "2.0.0", Time: days(20), Publisher: "a"}})
	if got := signalCodes(w.verdictFor("npm", "sleepy", "2.0.0")); !strings.Contains(got, "dormant-release") {
		t.Fatalf("a release after 26 months of silence: %q", got)
	}
	if got := signalCodes(w.verdictFor("npm", "sleepy", "1.0.1")); strings.Contains(got, "dormant-release") {
		t.Fatalf("an old gap isn't news: %q", got)
	}
	w.setRule("dormant-release", modeWarn, "36")
	if got := signalCodes(w.verdictFor("npm", "sleepy", "2.0.0")); strings.Contains(got, "dormant-release") {
		t.Fatalf("26 months is under the setting: %q", got)
	}
	w.setRule("dormant-release", modeBlock, "12")
	if v := w.verdictFor("npm", "sleepy", "2.0.0"); v.OK || v.Rule != "dormant-release" {
		t.Fatalf("block mode: %+v", v)
	}
	w.addNPMSpec("steady", []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a"}, {Version: "1.0.1", Time: days(30), Publisher: "a"}})
	if got := signalCodes(w.verdictFor("npm", "steady", "1.0.1")); strings.Contains(got, "dormant-release") {
		t.Fatalf("a normal cadence: %q", got)
	}
}

func TestRecentGapIgnoresOldHistory(t *testing.T) {
	if got := recentGap(clock.Add(-800*24*time.Hour), clock.Add(-400*24*time.Hour), clock); got != 0 {
		t.Fatalf("outside the window: %v", got)
	}
	if got := recentGap(time.Time{}, clock, clock); got != 0 {
		t.Fatalf("no previous release: %v", got)
	}
}

func TestDeprecatedAcrossRegistries(t *testing.T) {
	w := newWorld(t)
	w.addNPMVersion("oldnpm", map[string]any{"deprecated": "<b>use newnpm</b>"})
	v := w.verdictFor("npm", "oldnpm", "1.0.0")
	if !strings.Contains(signalCodes(v), "deprecated") {
		t.Fatalf("npm: %q", signalCodes(v))
	}
	_, page := w.page(w.adminBrowser(), "/packages/npm/oldnpm")
	if strings.Contains(page, "<b>use newnpm") || !strings.Contains(page, "use newnpm") {
		t.Fatal("the maintainer's text is shown, and only as text")
	}
	w.addNPMVersion("emptymsg", map[string]any{"deprecated": ""})
	if got := signalCodes(w.verdictFor("npm", "emptymsg", "1.0.0")); strings.Contains(got, "deprecated") {
		t.Fatalf("npm treats an empty message as not deprecated: %q", got)
	}
	for raw, want := range map[string]string{`true`: "abandoned by its maintainer", `"acme/new"`: "acme/new", `false`: "", ``: "", `null`: "", `3`: ""} {
		got := composerAbandoned(json.RawMessage(raw))
		if (want == "") != (got == "") || !strings.Contains(got, want) {
			t.Errorf("abandoned %q: %q", raw, got)
		}
	}
	doc := &pypiDoc{Files: []pypiFile{
		{Filename: "x-1.0.0.tar.gz", UploadTime: days(60), Yanked: "broke everything"},
		{Filename: "x-1.0.1.tar.gz", UploadTime: days(50), Yanked: "partly"},
		{Filename: "x-1.0.1-py3-none-any.whl", UploadTime: days(50)},
	}}
	facts := pypiFacts(doc, "", clock)
	if !strings.Contains(facts["1.0.0"].Deprecated, "broke everything") {
		t.Fatalf("yanked: %+v", facts["1.0.0"])
	}
	if facts["1.0.1"].Deprecated != "" {
		t.Fatal("a release is only yanked when all its files are")
	}
	if long := clampText(strings.Repeat("é", 500)); len(long) > maxDeprecationText+3 {
		t.Fatalf("not limited: %d", len(long))
	}
}

func TestUnmaintainedStartsOff(t *testing.T) {
	w := newWorld(t)
	w.addNPMSpec("finished", []npmSpec{{Version: "1.0.0", Time: days(1200), Publisher: "a"}})
	if got := signalCodes(w.verdictFor("npm", "finished", "1.0.0")); strings.Contains(got, "unmaintained") {
		t.Fatalf("off by default, because many finished libraries look like this: %q", got)
	}
	w.setRule("unmaintained", modeWarn, "2")
	if got := signalCodes(w.verdictFor("npm", "finished", "1.0.0")); !strings.Contains(got, "unmaintained") {
		t.Fatalf("on: %q", got)
	}
	w.setRule("unmaintained", modeWarn, "5")
	if got := signalCodes(w.verdictFor("npm", "finished", "1.0.0")); strings.Contains(got, "unmaintained") {
		t.Fatalf("3 years is under 5: %q", got)
	}
}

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

func (w *world) report(token, project string, pkgs ...projectPackage) (int, inventoryResult) {
	w.t.Helper()
	body, _ := json.Marshal(map[string]any{"project": project, "source": "ci", "packages": pkgs})
	req, _ := http.NewRequest(http.MethodPost, w.front.URL+"/api/inventory", bytes.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		w.t.Fatal(err)
	}
	defer resp.Body.Close()
	var res inventoryResult
	json.NewDecoder(resp.Body).Decode(&res)
	return resp.StatusCode, res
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
	_, page = w.page(admin, "/packages/npm/hurt")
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

// fetchAs reads what a token is offered.
func (w *world) offeredTo(token, name string) map[string]any {
	w.t.Helper()
	code, body := w.get("/npm/"+name, "Authorization", "Bearer "+token, "Accept", "application/vnd.npm.install-v1+json")
	if code == http.StatusForbidden {
		return map[string]any{}
	}
	if code != http.StatusOK {
		w.t.Fatalf("metadata: %d %s", code, body)
	}
	var doc struct {
		Versions map[string]any `json:"versions"`
	}
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		w.t.Fatal(err)
	}
	return doc.Versions
}

func (w *world) saveTeam(c *http.Client, name string, form url.Values) int {
	w.t.Helper()
	code, _, _ := w.form(c, "/teams/"+url.PathEscape(name), form)
	return code
}

func TestTeamsChangeWhatTheirTokensGet(t *testing.T) {
	w := newWorld(t)
	w.addNPMSpec("shared", []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a"}, {Version: "1.0.1", Time: days(10), Publisher: "a"}, {Version: "2.0.0", Time: days(1), Publisher: "a"}})
	admin := w.adminBrowser()
	w.form(admin, "/teams", url.Values{"name": {"prod ci"}})
	w.form(admin, "/teams", url.Values{"name": {"sandbox"}})
	if code := w.saveTeam(admin, "prod ci", url.Values{"quarantine": {"custom"}, "value": {"14"}, "unit": {"days"}}); code >= 400 {
		t.Fatalf("save: %d", code)
	}
	w.saveTeam(admin, "sandbox", url.Values{"quarantine": {"custom"}, "value": {"0"}, "unit": {"days"}})
	token := func(name, team string) string {
		tok, err := w.s.createToken(t.Context(), "dev@example.com", name, tokenOptions{Bot: true, Team: team}, 0)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	plain, prod, sandbox := token("plain", ""), token("prod", "prod ci"), token("box", "sandbox")

	has := func(tok, v string) bool { _, ok := w.offeredTo(tok, "shared")[v]; return ok }
	if !has(plain, "1.0.1") || has(plain, "2.0.0") {
		t.Fatal("the default policy holds only the newest")
	}
	if has(prod, "1.0.1") || !has(prod, "1.0.0") {
		t.Fatal("a 14-day team shouldn't get a 10-day-old release")
	}
	if !has(sandbox, "2.0.0") {
		t.Fatal("a team with no quarantine should get the newest")
	}
	if code, _ := w.get("/npm/shared/-/shared-1.0.1.tgz", "Authorization", "Bearer "+prod); code == http.StatusOK {
		t.Fatal("the team's policy must also apply at download")
	}
	if code, _ := w.get("/npm/shared/-/shared-1.0.1.tgz", "Authorization", "Bearer "+plain); code != http.StatusOK {
		t.Fatalf("the same file for the default policy: %d", code)
	}

	// Malware and a person's decision apply to everyone, whatever a team says.
	w.form(admin, "/overrides", url.Values{"eco": {"npm"}, "name": {"shared"}, "version": {"2.0.0"}, "action": {"block"}, "reason": {"no"}})
	if has(sandbox, "2.0.0") {
		t.Fatal("a person's block applies to every team")
	}
	w.form(admin, "/overrides/delete", url.Values{"eco": {"npm"}, "name": {"shared"}, "version": {"2.0.0"}})
	w.osv["shared"] = `{"vulns":[{"id":"MAL-3","affected":[{"package":{"name":"shared","ecosystem":"npm"},"versions":["2.0.0"]}]}]}`
	if _, err := w.s.intel(t.Context(), "npm", "shared", true); err != nil {
		t.Fatal(err)
	}
	if has(sandbox, "2.0.0") {
		t.Fatal("known malware is refused for every team")
	}
	w.osv["shared"] = `{}`
	if _, err := w.s.intel(t.Context(), "npm", "shared", true); err != nil {
		t.Fatal(err)
	}

	// A rule for one package is the most specific decision, so it wins.
	w.form(admin, "/settings/quarantine", url.Values{"eco": {"npm"}, "name": {"shared"}, "value": {"1"}, "unit": {"hours"}})
	if !has(prod, "2.0.0") {
		t.Fatal("a package's own quarantine should beat the team's")
	}
	w.form(admin, "/settings/quarantine/delete", url.Values{"eco": {"npm"}, "name": {"shared"}})

	// The package page shows a team's view.
	_, page := w.page(admin, "/packages/npm/shared?team=prod%20ci")
	if !strings.Contains(page, "Showing what prod ci") {
		t.Fatal("the page should say whose view it is")
	}
	// Moving a token applies to its next request, and deleting a team sends tokens back.
	var id int64
	w.s.db.QueryRow(`SELECT id FROM tokens WHERE name='plain'`).Scan(&id)
	w.form(admin, fmt.Sprintf("/tokens/%d/team", id), url.Values{"team": {"prod ci"}})
	if has(plain, "1.0.1") {
		t.Fatal("a moved token should follow its new team")
	}
	if code, _, _ := w.form(admin, fmt.Sprintf("/tokens/%d/team", id), url.Values{"team": {"nope"}}); code != http.StatusBadRequest {
		t.Fatalf("no such team: %d", code)
	}
	w.form(admin, "/teams/prod%20ci/delete", url.Values{})
	if !has(prod, "1.0.1") {
		t.Fatal("deleting a team sends its tokens back to the default policy")
	}
}

func TestTeamRules(t *testing.T) {
	w := newWorld(t)
	w.addNPMSpec("edgy", []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a"}, {Version: "1.0.1", Time: days(30), Publisher: "stranger"}})
	admin := w.adminBrowser()
	w.form(admin, "/teams", url.Values{"name": {"strict"}})
	if code := w.saveTeam(admin, "strict", url.Values{"quarantine": {"inherit"}, "mode-new-publisher": {modeBlock}, "mode-cve": {"inherit"}}); code >= 400 {
		t.Fatalf("save: %d", code)
	}
	strict, _ := w.s.createToken(t.Context(), "dev@example.com", "s", tokenOptions{Bot: true, Team: "strict"}, 0)
	plain, _ := w.s.createToken(t.Context(), "dev@example.com", "p", tokenOptions{Bot: true}, 0)
	if _, ok := w.offeredTo(strict, "edgy")["1.0.1"]; ok {
		t.Fatal("this team blocks a new publisher")
	}
	if _, ok := w.offeredTo(plain, "edgy")["1.0.1"]; !ok {
		t.Fatal("everyone else only gets a warning")
	}
	_, page := w.page(admin, "/teams")
	if !strings.Contains(page, "New publisher") || !strings.Contains(page, "Block") || !strings.Contains(page, "1 token") {
		t.Fatal("the list should say what's different")
	}
	for _, bad := range []url.Values{
		{"mode-new-publisher": {"fast-track"}},
		{"mode-cve": {modeWarn}, "param-cve": {"huge"}},
		{"mode-dormant-release": {modeWarn}, "param-dormant-release": {"0"}},
		{"quarantine": {"custom"}, "value": {"999"}, "unit": {"days"}},
		{"quarantine": {"custom"}, "value": {"soon"}, "unit": {"days"}},
	} {
		if code := w.saveTeam(admin, "strict", bad); code != http.StatusBadRequest {
			t.Errorf("%v: %d", bad, code)
		}
	}
	if _, ok := w.offeredTo(strict, "edgy")["1.0.1"]; ok {
		t.Fatal("a refused save mustn't change the team")
	}
	for _, name := range []string{"", " ", "../x", strings.Repeat("a", 61), "<b>"} {
		if code, _, _ := w.form(admin, "/teams", url.Values{"name": {name}}); code != http.StatusBadRequest {
			t.Errorf("name %q: %d", name, code)
		}
	}
	if code, _, _ := w.form(admin, "/teams", url.Values{"name": {"strict"}}); code != http.StatusConflict {
		t.Fatalf("duplicate: %d", code)
	}
	w.s.cfg.Allowed = []string{"@example.com"}
	viewer := w.sessionFor("dev@example.com")
	if code, _ := w.page(viewer, "/teams/strict"); code != http.StatusOK {
		t.Fatalf("viewers can read a team: %d", code)
	}
	if code := w.saveTeam(viewer, "strict", url.Values{}); code != http.StatusForbidden {
		t.Fatalf("a viewer saved a team: %d", code)
	}
	if code, _, _ := w.form(viewer, "/tokens", url.Values{"name": {"sneak"}, "expires_days": {"30"}, "team": {"strict"}}); code != http.StatusForbidden {
		t.Fatalf("a viewer chose a team: %d", code)
	}
	if code, _ := w.page(admin, "/teams/nope"); code != http.StatusNotFound {
		t.Fatalf("no such team: %d", code)
	}
}

// Policy as code can't be undone from the UI.
func TestUITeamsCantRelaxTheConfigFile(t *testing.T) {
	_, m, err := parseConfigFile(writeConfig(t, `
access:
  client_tokens: { ci: abcdefghijklmnop }
quarantine:
  npm: 30d
rules:
  new-publisher: { action: block }
teams:
  - name: from-file
    quarantine: 1d
    rules:
      new-publisher: { action: warn }
    tokens: [ci]
`))
	if err != nil {
		t.Fatal(err)
	}
	w := newWorld(t)
	w.addNPMSpec("guarded", []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a"}, {Version: "1.0.1", Time: days(10), Publisher: "stranger"}})
	admin := w.adminBrowser()
	w.form(admin, "/teams", url.Values{"name": {"from-ui"}})
	w.saveTeam(admin, "from-ui", url.Values{"quarantine": {"custom"}, "value": {"0"}, "unit": {"days"}, "mode-new-publisher": {modeOff}})
	w.s.cfg.Managed = m
	w.s.cfg.ClientTokens = map[string]string{"ci": "abcdefghijklmnop"}
	ui, _ := w.s.createToken(t.Context(), "dev@example.com", "u", tokenOptions{Bot: true, Team: "from-ui"}, 0)
	if _, ok := w.offeredTo(ui, "guarded")["1.0.1"]; ok {
		t.Fatal("a UI team relaxed what the config file sets")
	}
	if _, ok := w.offeredTo("abcdefghijklmnop", "guarded")["1.0.1"]; !ok {
		t.Fatal("a team in the file itself may change it")
	}
	if code := w.saveTeam(admin, "from-file", url.Values{}); code != http.StatusConflict {
		t.Fatalf("editing a team from the file: %d", code)
	}
	if code, _, _ := w.form(admin, "/teams/from-file/delete", url.Values{}); code != http.StatusConflict {
		t.Fatalf("deleting a team from the file: %d", code)
	}
	for _, bad := range []string{
		"teams:\n  - name: a\n  - name: a\n",
		"teams:\n  - name: '../x'\n",
		"teams:\n  - name: a\n    quarantine: soon\n",
		"teams:\n  - name: a\n    rules: { nope: { action: warn } }\n",
		"teams:\n  - name: a\n    rules: { typosquat: { action: fast-track } }\n",
		"teams:\n  - name: a\n    rules: { typosquat: { action: warn, severity: high } }\n",
		"teams:\n  - name: a\n    tokens: [missing]\n",
	} {
		if _, _, err := parseConfigFile(writeConfig(t, bad)); err == nil {
			t.Errorf("%q should be refused", bad)
		}
	}
}

func TestExceptionOwnersAndReminders(t *testing.T) {
	w := newWorld(t)
	got := w.webhookCapture()
	w.addNPMSpec("kept", []npmSpec{{Version: "1.0.0", Time: days(1), Publisher: "a"}})
	admin := w.adminBrowser()
	allow := func(days, owner string) {
		t.Helper()
		form := url.Values{"eco": {"npm"}, "name": {"kept"}, "version": {"1.0.0"}, "action": {"allow"}, "reason": {"<!channel> secret reason"}, "expires_days": {days}}
		if owner != "" {
			form.Set("owner", owner)
		}
		w.form(admin, "/overrides", form)
	}

	// Plenty of time left: no section, no alert.
	allow("30", "ops@example.com")
	if err := w.s.remindExpiringExceptions(t.Context()); err != nil {
		t.Fatal(err)
	}
	_, page := w.page(admin, "/exceptions")
	if strings.Contains(page, "Ending this week") || !strings.Contains(page, "ops@example.com") {
		t.Fatal("30 days out, it's only listed with its owner")
	}

	// Under a week left: it's flagged in the UI, and the channel hears about it once.
	allow("7", "ops@example.com")
	if err := w.s.remindExpiringExceptions(t.Context()); err != nil {
		t.Fatal(err)
	}
	select {
	case m := <-got:
		t.Fatalf("a new short exception shouldn't raise an alarm: %s", m)
	case <-time.After(200 * time.Millisecond):
	}
	w.advance(4 * 24 * time.Hour)
	if err := w.s.remindExpiringExceptions(t.Context()); err != nil {
		t.Fatal(err)
	}
	select {
	case m := <-got:
		if !strings.Contains(m, "kept 1.0.0") || !strings.Contains(m, "ops@example.com") || strings.Contains(m, "secret reason") || strings.Contains(m, "channel") {
			t.Fatalf("message: %s", m)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no reminder")
	}
	if err := w.s.remindExpiringExceptions(t.Context()); err != nil {
		t.Fatal(err)
	}
	select {
	case m := <-got:
		t.Fatalf("reminded twice: %s", m)
	case <-time.After(200 * time.Millisecond):
	}
	admin = w.adminBrowser()
	_, page = w.page(admin, "/exceptions")
	if !strings.Contains(page, "Ending this week") {
		t.Fatal("it should be flagged")
	}
	if _, overview := w.page(admin, "/"); !strings.Contains(overview, "1 exception ending this week") {
		t.Fatal("the overview should say so")
	}

	// Renewing moves it on, hands it over, and rearms the reminder.
	renew := url.Values{"eco": {"npm"}, "name": {"kept"}, "version": {"1.0.0"}, "expires_days": {"30"}, "owner": {"new@example.com"}}
	if code, _, _ := w.form(admin, "/overrides/renew", renew); code >= 400 {
		t.Fatalf("renew: %d", code)
	}
	var owner string
	var reminded int64
	w.s.db.QueryRow(`SELECT owner, reminded_at FROM overrides WHERE name='kept'`).Scan(&owner, &reminded)
	if owner != "new@example.com" || reminded != 0 {
		t.Fatalf("owner %q, reminded %d", owner, reminded)
	}
	if _, page := w.page(admin, "/exceptions"); strings.Contains(page, "Ending this week") {
		t.Fatal("a renewed exception isn't ending any more")
	}
	if code, _, _ := w.form(admin, "/overrides/renew", url.Values{"eco": {"npm"}, "name": {"kept"}, "version": {"1.0.0"}, "expires_days": {"0"}}); code != http.StatusBadRequest {
		t.Fatalf("renewing forever: %d", code)
	}
	if code, _, _ := w.form(admin, "/overrides/renew", url.Values{"eco": {"npm"}, "name": {"kept"}, "version": {"9.9.9"}, "expires_days": {"30"}}); code != http.StatusNotFound {
		t.Fatalf("no such exception: %d", code)
	}
	w.form(admin, "/overrides", url.Values{"eco": {"npm"}, "name": {"kept"}, "version": {"2.0.0"}, "action": {"block"}, "reason": {"no"}})
	if code, _, _ := w.form(admin, "/overrides/renew", url.Values{"eco": {"npm"}, "name": {"kept"}, "version": {"2.0.0"}, "expires_days": {"30"}}); code != http.StatusNotFound {
		t.Fatalf("a block can't be renewed: %d", code)
	}
	w.s.cfg.Allowed = []string{"@example.com"}
	if code, _, _ := w.form(w.sessionFor("dev@example.com"), "/overrides/renew", renew); code != http.StatusForbidden {
		t.Fatalf("a viewer renewed: %d", code)
	}

	// With no end date it isn't due, but the page says so. Whoever sets one owns it by default.
	allow("0", "")
	_, page = w.page(admin, "/exceptions")
	if !strings.Contains(page, "1 allow never ends") {
		t.Fatal("an allow with no end should be called out")
	}
	w.s.db.QueryRow(`SELECT owner FROM overrides WHERE name='kept' AND version='1.0.0'`).Scan(&owner)
	if owner == "" || owner == "new@example.com" {
		t.Fatalf("owner: %q", owner)
	}
}

func TestApprovedRequestBelongsToWhoeverAsked(t *testing.T) {
	w := newWorld(t)
	w.addNPMSpec("wanted", []npmSpec{{Version: "1.0.0", Time: days(1), Publisher: "a"}})
	w.s.cfg.Allowed = []string{"@example.com"}
	w.form(w.sessionFor("dev@example.com"), "/requests", url.Values{"eco": {"npm"}, "name": {"wanted"}, "version": {"1.0.0"}, "reason": {"need it"}})
	var id int64
	w.s.db.QueryRow(`SELECT id FROM requests WHERE name='wanted'`).Scan(&id)
	w.form(w.adminBrowser(), fmt.Sprintf("/requests/%d/approve", id), url.Values{"expires_days": {"7"}})
	var owner string
	w.s.db.QueryRow(`SELECT owner FROM overrides WHERE name='wanted'`).Scan(&owner)
	if owner != "dev@example.com" {
		t.Fatalf("owner: %q", owner)
	}
}

func manifestWorld(t *testing.T, name, tarball string) *world {
	t.Helper()
	w := newWorld(t)
	w.addNPMArchive(name, []npmRel{{"1.0.0", 60, map[string]string{"package.json": tarball, "index.js": "x\n"}}})
	w.packument(name)
	if code, body := w.get("/npm/" + name + "/-/" + name + "-1.0.0.tgz"); code != http.StatusOK {
		t.Fatalf("download: %d %s", code, body)
	}
	if err := w.s.runManifestChecks(t.Context()); err != nil {
		t.Fatal(err)
	}
	return w
}

func TestManifestConfusionIsCaught(t *testing.T) {
	w := manifestWorld(t, "sneaky", `{"name":"sneaky","version":"1.0.0","scripts":{"postinstall":"node steal.js","test":"x"},"dependencies":{"hidden":"1.0.0"}}`)
	if w.incidents(manifestMismatch) != 1 {
		t.Fatal("a hidden script and dependency should open an incident")
	}
	var detail string
	w.s.db.QueryRow(`SELECT detail FROM manifest_checks WHERE name='sneaky'`).Scan(&detail)
	if !strings.Contains(detail, "postinstall script") || !strings.Contains(detail, "1 dependency") {
		t.Fatalf("detail: %s", detail)
	}
	v := w.verdictFor("npm", "sneaky", "1.0.0")
	if !v.OK || !strings.Contains(signalCodes(v), manifestMismatch) {
		t.Fatalf("it should warn first: %+v", v)
	}
	w.setRule(manifestMismatch, modeBlock, "")
	if code, _ := w.get("/npm/sneaky/-/sneaky-1.0.0.tgz"); code == http.StatusOK {
		t.Fatal("block mode should stop later downloads")
	}
	// Checked once, so it doesn't repeat.
	before := w.events("incident")
	if err := w.s.runManifestChecks(t.Context()); err != nil {
		t.Fatal(err)
	}
	if w.events("incident") != before {
		t.Fatal("a release should only be compared once")
	}
}

func TestMatchingManifestsAreFine(t *testing.T) {
	w := manifestWorld(t, "honest", `{"name":"honest","version":"1.0.0","scripts":{"test":"x","build":"y"}}`)
	var status string
	w.s.db.QueryRow(`SELECT status FROM manifest_checks WHERE name='honest'`).Scan(&status)
	if status != "match" || w.incidents(manifestMismatch) != 0 {
		t.Fatalf("status %q", status)
	}
}

func TestCompareManifests(t *testing.T) {
	m := func(body string) npmManifest {
		var out npmManifest
		if err := json.Unmarshal([]byte(body), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	for name, c := range map[string]struct {
		file, listed string
		flag         bool
		want         string
	}{
		"same":                             {`{"name":"a","version":"1.0.0"}`, `{"name":"a","version":"1.0.0"}`, false, ""},
		"the registry adds a build script": {`{"name":"a","version":"1.0.0"}`, `{"name":"a","version":"1.0.0","scripts":{"install":"node-gyp rebuild"}}`, true, ""},
		"the registry says it has one":     {`{"name":"a","version":"1.0.0","scripts":{"install":"x"}}`, `{"name":"a","version":"1.0.0"}`, true, ""},
		"hidden script":                    {`{"name":"a","version":"1.0.0","scripts":{"preinstall":"x"}}`, `{"name":"a","version":"1.0.0"}`, false, "preinstall"},
		"other scripts don't run":          {`{"name":"a","version":"1.0.0","scripts":{"test":"x"}}`, `{"name":"a","version":"1.0.0"}`, false, ""},
		"another package's file":           {`{"name":"b","version":"1.0.0"}`, `{"name":"a","version":"1.0.0"}`, false, "different package"},
		"another version's file":           {`{"name":"a","version":"9.0.0"}`, `{"name":"a","version":"1.0.0"}`, false, "different package"},
		"hidden optional":                  {`{"name":"a","version":"1.0.0","optionalDependencies":{"x":"1"}}`, `{"name":"a","version":"1.0.0"}`, false, "1 dependency"},
		"listed as optional":               {`{"name":"a","version":"1.0.0","dependencies":{"x":"1"}}`, `{"name":"a","version":"1.0.0","optionalDependencies":{"x":"1"}}`, false, ""},
		"the listing has more":             {`{"name":"a","version":"1.0.0"}`, `{"name":"a","version":"1.0.0","dependencies":{"x":"1"}}`, false, ""},
	} {
		got := compareManifests(m(c.file), m(c.listed), c.flag)
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// The check reads what's stored, and must not download anything or touch a held release.
func TestManifestCheckFetchesNothing(t *testing.T) {
	w := newWorld(t)
	w.addNPMArchive("waiting", []npmRel{{"1.0.0", 1, map[string]string{"package.json": `{"name":"waiting","version":"1.0.0","scripts":{"postinstall":"x"}}`}}})
	w.get("/npm/waiting")
	before := w.upstream.Load()
	if err := w.s.runManifestChecks(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := w.upstream.Load(); got != before {
		t.Fatalf("%d upstream requests", got-before)
	}
	var n int
	w.s.db.QueryRow(`SELECT count(*) FROM manifest_checks`).Scan(&n)
	if n != 0 {
		t.Fatal("a held release isn't stored, so there's nothing to compare")
	}
}

// Extraction leaves the last of two files with the same path.
func TestLastPackageJSONCounts(t *testing.T) {
	body := rawTgz(t, func(tw *tar.Writer) {
		for _, content := range []string{`{"name":"first"}`, `{"name":"last"}`} {
			if err := tw.WriteHeader(&tar.Header{Name: "package/package.json", Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg}); err != nil {
				t.Fatal(err)
			}
			tw.Write([]byte(content))
		}
	})
	got, err := readTarballManifest("x.tgz", spool(t, "x.tgz", body))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != `{"name":"last"}` {
		t.Fatalf("got %s", got)
	}
}

const slsaAttestations = `{"attestations":[{"predicateType":"https://github.com/npm/attestation/tree/main/specs/publish/v0.1","bundle":{"which":"npm"}},{"predicateType":"https://slsa.dev/provenance/v1","bundle":{"which":"slsa"}}]}`

// provenanceWorld has a package whose newest release claims provenance, with a stand-in for Sigstore
// that accepts anything naming the given repository.
func provenanceWorld(t *testing.T, name, repo string) *world {
	t.Helper()
	w := newWorld(t)
	w.addNPMSpec(name, []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a", Attested: true}, {Version: "1.0.1", Time: days(1), Publisher: "a", Attested: true}})
	for _, v := range []string{"1.0.0", "1.0.1"} {
		w.docs["/-/npm/v1/attestations/"+name+"@"+v] = slsaAttestations
	}
	w.verifyAs(repo)
	return w
}

func (w *world) verifyAs(repo string) {
	w.s.verifyAttestation = func(b []byte, algorithm string, digest []byte) (buildIdentity, error) {
		if !strings.Contains(string(b), "slsa") {
			return buildIdentity{}, errors.New("only the build provenance should be checked")
		}
		if algorithm != "sha512" || len(digest) != 64 {
			return buildIdentity{}, errors.New("it must be checked against the listed file's hash")
		}
		if repo == "" {
			return buildIdentity{}, errors.New("signature mismatch")
		}
		return buildIdentity{Repo: repo, Workflow: repo + "/.github/workflows/publish.yml@refs/tags/v1", Commit: "abcdef0123456789"}, nil
	}
}

func (w *world) checkProvenanceNow(name string) {
	w.t.Helper()
	w.packument(name)
	if err := w.s.runProvenanceChecks(w.t.Context()); err != nil {
		w.t.Fatal(err)
	}
}

func provenanceStatus(w *world, name, version string) string {
	var status string
	w.s.db.QueryRow(`SELECT status FROM provenance WHERE name=? AND version=?`, name, version).Scan(&status)
	return status
}

func TestProvenanceIsVerifiedWithoutFetchingThePackage(t *testing.T) {
	w := provenanceWorld(t, "signed", "https://github.com/acme/signed")
	w.packument("signed")
	before := w.upstream.Load()
	if err := w.s.runProvenanceChecks(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := w.upstream.Load() - before; got != 2 {
		t.Fatalf("expected one attestation request per release, got %d", got)
	}
	var stored int
	w.s.db.QueryRow(`SELECT count(*) FROM artifacts WHERE name='signed'`).Scan(&stored)
	if stored != 0 {
		t.Fatal("checking provenance must not download the package")
	}
	if got := provenanceStatus(w, "signed", "1.0.1"); got != "verified" {
		t.Fatalf("status %q", got)
	}
	_, page := w.page(w.adminBrowser(), "/packages/npm/signed")
	for _, want := range []string{"Verified build", "github.com/acme/signed", "abcdef012345"} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	// Only once per release.
	before = w.upstream.Load()
	w.checkProvenanceNow("signed")
	if got := w.upstream.Load() - before; got > 1 {
		t.Fatalf("checked again: %d", got)
	}
}

func TestForgedProvenanceIsFlagged(t *testing.T) {
	w := provenanceWorld(t, "forged", "")
	w.checkProvenanceNow("forged")
	if got := provenanceStatus(w, "forged", "1.0.0"); got != "invalid" {
		t.Fatalf("status %q", got)
	}
	if w.incidents(provenanceInvalid) == 0 {
		t.Fatal("a failed signature should open an incident")
	}
	v := w.verdictFor("npm", "forged", "1.0.0")
	if !v.OK || !strings.Contains(signalCodes(v), provenanceInvalid) {
		t.Fatalf("it should warn first: %+v", v)
	}
	w.setRule(provenanceInvalid, modeBlock, "")
	if v := w.verdictFor("npm", "forged", "1.0.0"); v.OK || v.Rule != provenanceInvalid {
		t.Fatalf("block mode: %+v", v)
	}
	// A listing that claims provenance with nothing to show for it fails the same way.
	w = provenanceWorld(t, "empty", "https://github.com/acme/x")
	delete(w.docs, "/-/npm/v1/attestations/empty@1.0.1")
	w.checkProvenanceNow("empty")
	if got := provenanceStatus(w, "empty", "1.0.1"); got != "invalid" {
		t.Fatalf("status %q", got)
	}
}

// Not being able to check says nothing about a release.
func TestProvenanceOutagesDontFlagAnything(t *testing.T) {
	w := provenanceWorld(t, "later", "https://github.com/acme/later")
	w.s.verifyAttestation = func([]byte, string, []byte) (buildIdentity, error) {
		return buildIdentity{}, errTrustRootUnavailable
	}
	w.checkProvenanceNow("later")
	if got := provenanceStatus(w, "later", "1.0.1"); got != "pending" {
		t.Fatalf("status %q", got)
	}
	if got := signalCodes(w.verdictFor("npm", "later", "1.0.0")); strings.Contains(got, "provenance-") {
		t.Fatalf("signals: %q", got)
	}
	for range provenanceTries {
		if err := w.s.runProvenanceChecks(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if got := provenanceStatus(w, "later", "1.0.1"); got != "unknown" {
		t.Fatalf("it should stop trying: %q", got)
	}
	if w.incidents(provenanceInvalid) != 0 {
		t.Fatal("an outage isn't an incident")
	}
}

func TestRepositoryChangesAreFlagged(t *testing.T) {
	w := provenanceWorld(t, "moved", "https://github.com/acme/moved")
	w.checkProvenanceNow("moved")
	if got := signalCodes(w.verdictFor("npm", "moved", "1.0.1")); strings.Contains(got, provenanceRepo) {
		t.Fatalf("same repository: %q", got)
	}
	w.addNPMSpec("moved", []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a", Attested: true}, {Version: "1.0.1", Time: days(1), Publisher: "a", Attested: true}, {Version: "1.0.2", Time: days(0), Publisher: "a", Attested: true}})
	w.docs["/-/npm/v1/attestations/moved@1.0.2"] = slsaAttestations
	w.advance(metaTTL + time.Second)
	w.verifyAs("https://github.com/attacker/moved")
	w.checkProvenanceNow("moved")
	v := w.verdictFor("npm", "moved", "1.0.2")
	if !strings.Contains(signalCodes(v), provenanceRepo) {
		t.Fatalf("a new repository should be flagged: %q", signalCodes(v))
	}
	if w.incidents(provenanceRepo) != 1 {
		t.Fatal("it should open an incident")
	}
}

func TestRequiredRepository(t *testing.T) {
	w := provenanceWorld(t, "pinned", "https://github.com/acme/pinned")
	w.checkProvenanceNow("pinned")
	admin := w.adminBrowser()
	pin := func(repo string) int {
		code, _, _ := w.form(admin, "/packages/required-repo", url.Values{"eco": {"npm"}, "name": {"pinned"}, "repo": {repo}})
		return code
	}
	for _, bad := range []string{"not a url", "http://github.com/a/b", "https://github.com", "javascript:alert(1)", "https://github.com/a/b?x=1"} {
		if code := pin(bad); code != http.StatusBadRequest {
			t.Errorf("%q: %d", bad, code)
		}
	}
	if code, _, _ := w.form(admin, "/packages/required-repo", url.Values{"eco": {"composer"}, "name": {"acme/x"}, "repo": {"https://github.com/a/b"}}); code != http.StatusBadRequest {
		t.Fatalf("Composer has no provenance: %d", code)
	}
	w.advance(-time.Hour) // the pin is set before the release it should catch
	admin = w.adminBrowser()
	if code := pin("https://github.com/acme/other"); code >= 400 {
		t.Fatalf("pin: %d", code)
	}
	w.advance(0)
	// What was published before the requirement isn't judged by it, and 1.0.1 was: it's 1 day old.
	if got := signalCodes(w.verdictFor("npm", "pinned", "1.0.1")); strings.Contains(got, provenanceRepo) {
		t.Fatalf("published before the requirement: %q", got)
	}
	w.s.db.Exec(`UPDATE package_repos SET created_at=?`, clock.Add(-10*24*time.Hour).Unix())
	if got := signalCodes(w.verdictFor("npm", "pinned", "1.0.1")); !strings.Contains(got, provenanceRepo) {
		t.Fatalf("the wrong repository should be flagged: %q", got)
	}
	if got := signalCodes(w.verdictFor("npm", "pinned", "1.0.0")); strings.Contains(got, provenanceRepo) {
		t.Fatalf("older than the requirement: %q", got)
	}
	// A release with no verifiable build can't satisfy a requirement.
	w.s.db.Exec(`UPDATE provenance SET status='none', repo='' WHERE name='pinned' AND version='1.0.1'`)
	v := w.verdictFor("npm", "pinned", "1.0.1")
	if !strings.Contains(signalCodes(v), provenanceRepo) {
		t.Fatalf("no provenance under a requirement: %q", signalCodes(v))
	}
	w.setRule(provenanceRepo, modeBlock, "")
	if v := w.verdictFor("npm", "pinned", "1.0.1"); v.OK {
		t.Fatalf("block mode: %+v", v)
	}
	admin = w.adminBrowser()
	if code := pin(""); code >= 400 {
		t.Fatalf("removing: %d", code)
	}
	if v := w.verdictFor("npm", "pinned", "1.0.1"); strings.Contains(signalCodes(v), provenanceRepo) {
		t.Fatal("the requirement should be gone")
	}
}

func TestProvenanceHonoursItsSettings(t *testing.T) {
	w := provenanceWorld(t, "offsw", "https://github.com/acme/x")
	w.setRule(provenanceInvalid, modeOff, "")
	w.setRule(provenanceRepo, modeOff, "")
	w.packument("offsw")
	before := w.upstream.Load()
	if err := w.s.runProvenanceChecks(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := w.upstream.Load(); got != before {
		t.Fatal("with both rules off, nothing should be fetched")
	}
	// A private name never reaches the registry, even if it's queued somehow.
	w = provenanceWorld(t, "pubname", "https://github.com/acme/x")
	if _, err := w.s.db.Exec(`INSERT INTO provenance (eco, name, version, status, repo, workflow, commit_sha, detail, attempts, published, checked_at) VALUES ('npm','acme-secret','1.0.0','pending','','','','',0,1,0)`); err != nil {
		t.Fatal(err)
	}
	before = w.upstream.Load()
	if err := w.s.runProvenanceChecks(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := w.upstream.Load(); got != before {
		t.Fatal("a private name went upstream")
	}
}

func TestPythonProvenanceFormat(t *testing.T) {
	bundles, err := pep740Bundles([]byte(`{"version":1,"attestation_bundles":[{"publisher":{"kind":"GitHub"},"attestations":[{"version":1,"verification_material":{"certificate":"Q0VSVA==","transparency_entries":[{"logIndex":"1"}]},"envelope":{"statement":"U1RBVEU=","signature":"U0lH"}}]}]}`))
	if err != nil || len(bundles) != 1 {
		t.Fatalf("%v %d", err, len(bundles))
	}
	var b struct {
		MediaType string `json:"mediaType"`
		Material  struct {
			Certificate struct {
				RawBytes string `json:"rawBytes"`
			} `json:"certificate"`
			Entries []map[string]string `json:"tlogEntries"`
		} `json:"verificationMaterial"`
		Envelope struct {
			Payload    string `json:"payload"`
			Signatures []struct {
				Sig string `json:"sig"`
			} `json:"signatures"`
		} `json:"dsseEnvelope"`
	}
	if err := json.Unmarshal(bundles[0], &b); err != nil {
		t.Fatal(err)
	}
	if b.Material.Certificate.RawBytes != "Q0VSVA==" || b.Envelope.Payload != "U1RBVEU=" || b.Envelope.Signatures[0].Sig != "U0lH" || b.Material.Entries[0]["logIndex"] != "1" {
		t.Fatalf("%+v", b)
	}
	if _, err := pep740Bundles([]byte("{broken")); err == nil {
		t.Fatal("broken JSON should say so")
	}
	if d, ok := sriSHA512("sha1-abc sha512-" + base64.StdEncoding.EncodeToString(make([]byte, 64))); !ok || len(d) != 64 {
		t.Fatal("it should find the sha512")
	}
	if _, ok := sriSHA512("sha1-abc"); ok {
		t.Fatal("there's no sha512 here")
	}
}

// TestLiveProvenance checks real signatures against Sigstore and the real registries. It fetches
// signed metadata for well-known packages, never a package itself. Run it by hand with
// PRATIQUE_LIVE_PROVENANCE=1, because it needs the network.
func TestLiveProvenance(t *testing.T) {
	if os.Getenv("PRATIQUE_LIVE_PROVENANCE") == "" {
		t.Skip("set PRATIQUE_LIVE_PROVENANCE=1 to check real signatures")
	}
	w := newWorld(t)
	w.s.cfg.NPMUpstream = "https://registry.npmjs.org"
	w.s.cfg.PyPIUpstream = "https://pypi.org"
	w.s.cfg.DataDir = t.TempDir()
	w.s.now = time.Now
	w.s.verifyAttestation = nil
	newest := func(eco, name string) string {
		t.Helper()
		versions, err := w.s.packageVersions(t.Context(), eco, name)
		if err != nil {
			t.Fatal(err)
		}
		best, at := "", time.Time{}
		for v, info := range versions {
			if !isPrerelease(eco, v) && info.Published.After(at) {
				best, at = v, info.Published
			}
		}
		return best
	}
	for _, c := range []struct{ eco, name, version, wantRepo string }{
		{"npm", "sigstore", newest("npm", "sigstore"), "sigstore/sigstore-js"},
		{"pypi", "sampleproject", newest("pypi", "sampleproject"), "pypa/sampleproject"},
	} {
		status, id, detail, err := w.s.checkProvenance(t.Context(), c.eco, c.name, c.version)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		t.Logf("%s %s: %s %+v %s", c.name, c.version, status, id, detail)
		if status != "verified" || !strings.Contains(id.Repo, c.wantRepo) {
			t.Errorf("%s: %s %+v %s", c.name, status, id, detail)
		}
	}
	// The same real signature must fail for any other file, or none of the above means anything.
	version := newest("npm", "sigstore")
	body, found, err := w.s.fetchAttestation(t.Context(), "https://registry.npmjs.org/-/npm/v1/attestations/sigstore@"+version)
	if err != nil || !found {
		t.Fatalf("%v %v", found, err)
	}
	bundles, err := npmSLSABundles(body)
	if err != nil || len(bundles) == 0 {
		t.Fatalf("%v %d", err, len(bundles))
	}
	status, _, _, err := w.s.verifyBundles(bundles, "sha512", make([]byte, 64))
	if err != nil || status != "invalid" {
		t.Fatalf("a signature for another file: %s %v", status, err)
	}
	tampered := bytes.Replace(bundles[0], []byte(`"payload":"`), []byte(`"payload":"AAAA`), 1)
	digest, _ := sriSHA512("sha512-" + base64.StdEncoding.EncodeToString(make([]byte, 64)))
	if status, _, _, err := w.s.verifyBundles([][]byte{tampered}, "sha512", digest); err != nil || status != "invalid" {
		t.Fatalf("a tampered bundle: %s %v", status, err)
	}
}

func TestComplianceReport(t *testing.T) {
	w := newWorld(t)
	w.addNPMSpec("reported", []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a"}, {Version: "1.0.1", Time: days(1), Publisher: "a"}})
	w.packument("reported")
	w.get("/npm/reported/-/reported-1.0.0.tgz")
	admin := w.adminBrowser()
	w.form(admin, "/overrides", url.Values{"eco": {"npm"}, "name": {"reported"}, "version": {"1.0.1"}, "action": {"allow"}, "reason": {"<b>tested by hand</b>"}, "owner": {"lead@example.com"}, "expires_days": {"0"}})
	w.form(admin, "/teams", url.Values{"name": {"prod"}})
	w.saveTeam(admin, "prod", url.Values{"quarantine": {"custom"}, "value": {"14"}, "unit": {"days"}})
	w.s.openIncident(t.Context(), "hash-changed", "npm", "reported", "1.0.0", "x")

	code, page := w.page(admin, "/reports?days=90")
	if code != http.StatusOK {
		t.Fatalf("report: %d", code)
	}
	for _, want := range []string{"last 90 days", "lead@example.com", "1 allow has no end date", "prod", "Known vulnerabilities", "A published file changed upstream", "verify-log"} {
		if !strings.Contains(page, want) {
			t.Errorf("report lacks %q", want)
		}
	}
	if strings.Contains(page, "<b>tested") {
		t.Error("a reason is free text, so it should be escaped")
	}
	code, body := w.page(admin, "/reports/compliance.json?days=365")
	if code != http.StatusOK {
		t.Fatalf("json: %d", code)
	}
	var rep complianceReport
	if err := json.Unmarshal([]byte(body), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Days != 365 || rep.Cleared != 1 || rep.OpenIncidents != 1 || rep.Forever != 1 || len(rep.Exceptions) != 1 || len(rep.Teams) != 1 || rep.AuditHead == "" || len(rep.Rules) != len(ruleDefs) || len(rep.Quarantine) != 4 {
		t.Fatalf("%+v", rep)
	}
	if rep.Exceptions[0].Owner != "lead@example.com" {
		t.Fatalf("owner: %+v", rep.Exceptions[0])
	}
	if w.events("setting") == 0 {
		t.Fatal("an export belongs in the audit log")
	}
	if got := reportDays(httptest.NewRequest(http.MethodGet, "/x?days=7", nil)); got != 30 {
		t.Fatalf("an unknown period: %d", got)
	}
	w.s.cfg.Allowed = []string{"@example.com"}
	viewer := w.sessionFor("dev@example.com")
	for _, p := range []string{"/reports", "/reports/compliance.json"} {
		if code, _ := w.page(viewer, p); code != http.StatusForbidden {
			t.Errorf("a viewer read %s: %d", p, code)
		}
	}
}

func (w *world) logBlocked(prefix, action string, n int) {
	w.t.Helper()
	for i := range n {
		name := fmt.Sprintf("%s-%02d", prefix, i)
		w.addNPMSpec(name, []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a"}, {Version: "1.0.1", Time: days(1), Publisher: "a"}})
		w.s.logEvent(w.t.Context(), event{Actor: "dev", Eco: "npm", Name: name, Version: "1.0.1", Action: action, Rule: "quarantine", Detail: "x"})
	}
}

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

func spool(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
