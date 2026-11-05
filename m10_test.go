package main

import (
	"encoding/json"
	"net/http"
	"net/url"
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
