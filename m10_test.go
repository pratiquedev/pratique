package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/url"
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
	if !strings.Contains(page, "A project uses a package reported as malware") || !strings.Contains(page, "acme/api") || strings.Contains(page, "acme/web") {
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
