package main

import (
	"encoding/csv"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// configEnvKeys are cleared around each test, because a config file fills in unset variables.
var configEnvKeys = []string{
	"PRATIQUE_AI_TRIAGE", "PRATIQUE_AI_API_KEY", "PRATIQUE_AI_MODEL", "PRATIQUE_AI_BASE_URL", "PRATIQUE_AI_DAILY_LIMIT",
	"PRATIQUE_LISTEN", "PRATIQUE_PUBLIC_URL", "PRATIQUE_DATA", "PRATIQUE_TRUST_PROXY", "PRATIQUE_ADMIN_TOKEN", "PRATIQUE_AUDIT_KEY",
	"PRATIQUE_METRICS_TOKEN", "PRATIQUE_WEBHOOK_URL", "PRATIQUE_OIDC_ISSUER", "PRATIQUE_OIDC_CLIENT_ID", "PRATIQUE_OIDC_CLIENT_SECRET",
	"PRATIQUE_OIDC_ALLOWED", "PRATIQUE_ADMINS", "PRATIQUE_OIDC_TRUST_EMAIL", "PRATIQUE_DATABASE_URL", "PRATIQUE_S3_BUCKET", "PRATIQUE_S3_ENDPOINT",
	"PRATIQUE_S3_REGION", "PRATIQUE_S3_PREFIX", "PRATIQUE_S3_ACCESS_KEY", "PRATIQUE_S3_SECRET_KEY", "PRATIQUE_S3_INSECURE", "PRATIQUE_NPM_UPSTREAM",
	"PRATIQUE_PYPI_UPSTREAM", "PRATIQUE_PYPI_FILES", "PRATIQUE_SAML_METADATA", "PRATIQUE_SAML_ENTITY_ID", "PRATIQUE_LDAP_URL", "PRATIQUE_LDAP_BIND_DN", "PRATIQUE_LDAP_BIND_PASSWORD", "PRATIQUE_LDAP_USER_BASE", "PRATIQUE_LDAP_USER_FILTER", "PRATIQUE_LDAP_EMAIL_ATTR", "PRATIQUE_LDAP_CA", "PRATIQUE_SCIM_TOKEN", "PRATIQUE_SCIM_REQUIRED", "PRATIQUE_ADMIN_GROUPS", "PRATIQUE_PACKAGIST_URL", "PRATIQUE_GO_UPSTREAM", "PRATIQUE_GO_SUMDB", "PRATIQUE_PACKAGIST_API", "PRATIQUE_COMPOSER_DIST_HOSTS",
	"PRATIQUE_REQUIRE_TOKENS", "PRATIQUE_RESERVED", "PRATIQUE_CLIENT_TOKENS", "PRATIQUE_QUARANTINE", "PRATIQUE_OSV_URL", "PRATIQUE_OSV_FEED_URL", "PRATIQUE_CONFIG",
}

func cleanConfigEnv(t *testing.T) {
	t.Helper()
	for _, k := range configEnvKeys {
		t.Setenv(k, "") // restores the original afterwards, even when a file sets it meanwhile
	}
}

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "pratique.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestExampleConfigIsValid(t *testing.T) {
	cleanConfigEnv(t)
	t.Setenv("OIDC_CLIENT_SECRET", "secret-from-the-environment")
	t.Setenv("PRATIQUE_CI_TOKEN", "ci-token-0123456789")
	t.Setenv("INTEL_KEY", "feed-key")
	t.Setenv("DATABASE_URL", "")
	f, m, err := parseConfigFile("pratique.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := applyConfigToEnv(f); err != nil {
		t.Fatal(err)
	}
	c, err := configFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	c.Managed = m
	if c.PublicURL != "https://pratique.example.com" || c.OIDCClientSecret != "secret-from-the-environment" || c.ClientTokens["ci"] != "ci-token-0123456789" {
		t.Fatalf("server settings: %+v", c)
	}
	if c.Quarantine != 7*24*time.Hour || m.Quarantine["pypi\x00"] != 3*24*time.Hour || m.Quarantine["npm\x00typescript"] != 24*time.Hour {
		t.Fatalf("quarantine: %v %v", c.Quarantine, m.Quarantine)
	}
	if m.Rules["typosquat"].Mode != modeBlock || m.Rules["cve"].Param != "critical" || m.Rules["license"].Param != "AGPL-3.0,unknown" {
		t.Fatalf("rules: %+v", m.Rules)
	}
	if len(m.Exceptions) != 3 || len(m.Feeds) != 2 || c.AllowAnonymous {
		t.Fatalf("exceptions %d, feeds %d, anonymous %v", len(m.Exceptions), len(m.Feeds), c.AllowAnonymous)
	}
	// Every rule is shown in the example, so people can find them.
	raw, _ := os.ReadFile("pratique.example.yaml")
	for _, code := range ruleCodes() {
		if !strings.Contains(string(raw), code+":") {
			t.Errorf("the example doesn't mention rule %s", code)
		}
	}
}

func TestConfigRejectsMistakes(t *testing.T) {
	cases := map[string]string{
		"misspelled key":    "quarantne:\n  default: 7d\n",
		"nested typo":       "rules:\n  cve: { acton: block }\n",
		"unknown rule":      "rules:\n  bogus: { action: block }\n",
		"bad action":        "rules:\n  cve: { action: maybe }\n",
		"bad severity":      "rules:\n  cve: { action: warn, severity: catastrophic }\n",
		"extra rule option": "rules:\n  typosquat: { action: warn, severity: high }\n",
		"bad duration":      "quarantine:\n  npm: soon\n",
		"too long":          "quarantine:\n  npm: 400d\n",
		"bad registry":      "exceptions:\n  - { registry: maven, name: a, version: '1', action: allow, reason: x }\n",
		"no reason":         "exceptions:\n  - { registry: npm, name: a, version: '1', action: allow }\n",
		"blank reason":      "exceptions:\n  - { registry: npm, name: a, version: '1', action: allow, reason: '  ' }\n",
		"bad action verb":   "exceptions:\n  - { registry: npm, name: a, version: '1', action: maybe, reason: x }\n",
		"block with expiry": "exceptions:\n  - { registry: npm, name: a, version: '1', action: block, reason: x, expires: 2030-01-01 }\n",
		"bad expiry":        "exceptions:\n  - { registry: npm, name: a, version: '1', action: allow, reason: x, expires: soon }\n",
		"bad package":       "quarantine:\n  packages:\n    - { registry: composer, name: NoSlash, hold: 1d }\n",
		"bad feed format":   "threat_feeds:\n  custom:\n    - { name: a, url: 'https://x', format: xml }\n",
		"bad feed url":      "threat_feeds:\n  custom:\n    - { name: a, url: 'ftp://x', format: osv }\n",
		"duplicate feed":    "threat_feeds:\n  custom:\n    - { name: a, url: 'https://x', format: osv }\n    - { name: a, url: 'https://y', format: osv }\n",
		"not yaml":          "{{{",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			if _, _, err := parseConfigFile(writeConfig(t, body)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	if _, _, err := parseConfigFile(writeConfig(t, "")); err != nil {
		t.Fatalf("an empty file is fine: %v", err)
	}
	if _, _, err := parseConfigFile(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Fatal("a missing file must not be ignored, or policy would silently vanish")
	}
}

func TestEnvironmentOverridesFile(t *testing.T) {
	cleanConfigEnv(t)
	t.Setenv("PRATIQUE_PUBLIC_URL", "https://from-env.example.com")
	f, _, err := parseConfigFile(writeConfig(t, "server:\n  public_url: https://from-file.example.com\n  listen: 127.0.0.1:9999\n"))
	if err != nil {
		t.Fatal(err)
	}
	applyConfigToEnv(f)
	c, err := configFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if c.PublicURL != "https://from-env.example.com" || c.Listen != "127.0.0.1:9999" {
		t.Fatalf("%s %s", c.PublicURL, c.Listen)
	}
	cleanConfigEnv(t)
	t.Setenv("PRATIQUE_REQUIRE_TOKENS", "true")
	if c, err := configFromEnv(); err != nil || c.AllowAnonymous {
		t.Fatalf("require_tokens on loopback: %v %v", c.AllowAnonymous, err)
	}
}

func TestSubstitutionCantChangeStructure(t *testing.T) {
	cleanConfigEnv(t)
	t.Setenv("EVIL", "x\nrules:\n  typosquat: { action: off }")
	f, m, err := parseConfigFile(writeConfig(t, "server:\n  webhook_url: ${EVIL}\nrules:\n  typosquat: { action: block }\n"))
	if err != nil {
		t.Fatal(err)
	}
	applyConfigToEnv(f)
	if m.Rules["typosquat"].Mode != modeBlock {
		t.Fatal("a variable's value changed the policy")
	}
}

func managedFrom(t *testing.T, body string) *managedSettings {
	t.Helper()
	_, m, err := parseConfigFile(writeConfig(t, body))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestManagedPolicyWinsAndIsReadOnly(t *testing.T) {
	w := newWorld(t)
	w.addNPM("demo", "2.0.0", map[string]string{"1.0.0": oldTime, "2.0.0": newTime})
	w.addNPM("allowed", "1.0.0", map[string]string{"1.0.0": newTime})
	w.addNPM("expiring", "1.0.0", map[string]string{"1.0.0": newTime})
	w.addNPM("banned", "1.0.0", map[string]string{"1.0.0": oldTime})
	admin := w.adminBrowser()
	// Set in the UI first, to show the file wins.
	if code, _, _ := w.form(admin, "/settings/quarantine", url.Values{"eco": {"npm"}, "value": {"30"}, "unit": {"days"}}); code != 303 {
		t.Fatal("ui rule")
	}
	w.s.cfg.Managed = managedFrom(t, `
quarantine:
  npm: 12h
rules:
  install-script: { action: block }
exceptions:
  - { registry: npm, name: allowed, version: 1.0.0, action: allow, reason: reviewed }
  - { registry: npm, name: expiring, version: 1.0.0, action: allow, reason: short, expires: 2026-05-31 }
  - { registry: npm, name: banned, version: "*", action: block, reason: legal }
`)
	if got := w.packument("demo")["dist-tags"].(map[string]any)["latest"]; got != "2.0.0" {
		t.Fatalf("a 12h window from the file clears a day-old release: %v", got)
	}
	if code, _ := w.get("/npm/allowed/-/allowed-1.0.0.tgz"); code != 200 {
		t.Fatalf("allowed in code: %d", code)
	}
	if code, _ := w.get("/npm/banned/-/banned-1.0.0.tgz"); code != 403 {
		t.Fatalf("blocked in code: %d", code)
	}
	w.s.now = func() time.Time { return clock.Add(2 * time.Hour) } // clock is June 1, past that expiry
	w.s.cfg.Managed.Quarantine = map[string]time.Duration{"npm\x00": 30 * 24 * time.Hour}
	if code, _ := w.get("/npm/expiring/-/expiring-1.0.0.tgz"); code != 403 {
		t.Fatalf("an expired exception in code must stop applying: %d", code)
	}
	w.s.now = func() time.Time { return clock }
	w.s.cfg.Managed.Quarantine = map[string]time.Duration{"npm\x00": 12 * time.Hour}

	// The UI refuses to change what the file owns, instead of pretending to.
	for _, c := range []struct {
		path string
		form url.Values
	}{
		{"/settings/quarantine", url.Values{"eco": {"npm"}, "value": {"1"}, "unit": {"days"}}},
		{"/settings/quarantine/delete", url.Values{"eco": {"npm"}}},
		{"/settings/rules", url.Values{"code": {"install-script"}, "mode": {"off"}}},
		{"/overrides", url.Values{"eco": {"npm"}, "name": {"banned"}, "version": {"*"}, "action": {"allow"}, "reason": {"x"}, "expires_days": {"0"}}},
		{"/overrides/delete", url.Values{"eco": {"npm"}, "name": {"banned"}, "version": {"*"}}},
	} {
		code, body, _ := w.form(admin, c.path, c.form)
		if code != 409 || !strings.Contains(body, "pratique.yaml") {
			t.Errorf("%s: %d", c.path, code)
		}
	}
	// What the file doesn't mention stays editable.
	if code, _, _ := w.form(admin, "/settings/rules", url.Values{"code": {"typosquat"}, "mode": {"block"}}); code != 303 {
		t.Errorf("unmanaged rule: %d", code)
	}
	if code, _, _ := w.form(admin, "/settings/quarantine", url.Values{"eco": {"pypi"}, "value": {"1"}, "unit": {"days"}}); code != 303 {
		t.Errorf("unmanaged registry: %d", code)
	}
	if code, page := w.page(admin, "/settings"); code != 200 || !strings.Contains(page, "In code") {
		t.Fatalf("settings page: %d", code)
	}
	if code, page := w.page(admin, "/packages/npm/banned"); code != 200 || !strings.Contains(page, "In code") || strings.Contains(page, `action="/overrides/delete"`) {
		t.Fatalf("package page: %d", code)
	}
	w.s.recordConfigLoad(t.Context())
	w.s.recordConfigLoad(t.Context())
	var n int
	w.s.db.QueryRow(`SELECT count(*) FROM events WHERE rule='config-file'`).Scan(&n)
	if n != 1 {
		t.Fatalf("a file's load is logged once per version of it: %d", n)
	}
}

func feedServer(t *testing.T, body *string, status *int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if *status != 200 {
			w.WriteHeader(*status)
			return
		}
		io.WriteString(w, *body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestCustomFeeds(t *testing.T) {
	w := newWorld(t)
	w.addNPM("listed", "1.0.0", map[string]string{"1.0.0": oldTime})
	w.addNPM("pulled-earlier", "1.0.0", map[string]string{"1.0.0": oldTime})
	w.addNPM("bad-one-version", "1.1.0", map[string]string{"1.0.0": oldTime, "1.1.0": oldTime})
	w.addNPM("from-osv", "1.0.0", map[string]string{"1.0.0": oldTime})
	if code, _ := w.get("/npm/pulled-earlier/-/pulled-earlier-1.0.0.tgz"); code != 200 {
		t.Fatal("pull")
	}
	list := "# our list\nnpm listed * Typosquat from incident 142\nnpm pulled-earlier * Found later\nnpm bad-one-version 1.1.0 Bad release\nnpm never-requested-here * Elsewhere\n"
	osv := `[{"id":"VEND-1","summary":"Vendor says so","affected":[{"package":{"name":"from-osv","ecosystem":"npm"},"versions":["1.0.0"]}]},
		{"id":"VEND-2","withdrawn":"2025-01-01T00:00:00Z","affected":[{"package":{"name":"listed","ecosystem":"npm"},"versions":["9.9.9"]}]}]`
	status := 200
	listSrv, osvSrv := feedServer(t, &list, &status), feedServer(t, &osv, &status)
	w.s.cfg.Managed = &managedSettings{File: "pratique.yaml", Feeds: []customFeed{
		{Name: "team", URL: listSrv.URL + "/list?key=SECRETKEY", Format: "blocklist"},
		{Name: "vendor", URL: osvSrv.URL, Format: "osv"},
	}}
	if err := w.s.syncCustomFeeds(t.Context()); err != nil {
		t.Fatal(err)
	}
	if code, body := w.get("/npm/listed/-/listed-1.0.0.tgz"); code != 403 || !strings.Contains(body, "team:listed") || !strings.Contains(body, "incident 142") {
		t.Fatalf("listed: %d %s", code, body)
	}
	if code, _ := w.get("/npm/bad-one-version/-/bad-one-version-1.1.0.tgz"); code != 403 {
		t.Fatalf("listed version: %d", code)
	}
	if code, _ := w.get("/npm/bad-one-version/-/bad-one-version-1.0.0.tgz"); code != 200 {
		t.Fatalf("other version: %d", code)
	}
	if code, body := w.get("/npm/from-osv/-/from-osv-1.0.0.tgz"); code != 403 || !strings.Contains(body, "vendor:VEND-1") {
		t.Fatalf("osv format: %d %s", code, body)
	}
	if w.incidents("malware-after-pull") != 1 {
		t.Fatal("a package pulled before it was listed needs an incident")
	}
	var queried int
	w.s.db.QueryRow(`SELECT count(*) FROM intel WHERE name='never-requested-here'`).Scan(&queried)
	if queried != 0 {
		t.Fatal("a listed package this server has never seen must cost no OSV query")
	}

	admin := w.adminBrowser()
	code, page := w.page(admin, "/feeds")
	if code != 200 || !strings.Contains(page, "OSV: npm") || !strings.Contains(page, ">team<") || !strings.Contains(page, "4 packages") {
		t.Fatalf("feeds page: %d", code)
	}
	if strings.Contains(page, "SECRETKEY") {
		t.Fatal("a feed's API key was shown")
	}

	// A failing feed reports it, and keeps protecting with the last good copy.
	status = 500
	if err := w.s.syncCustomFeeds(t.Context()); err != nil {
		t.Fatal(err)
	}
	if code, _ := w.get("/npm/listed/-/listed-1.0.0.tgz"); code != 403 {
		t.Fatalf("protection dropped when the feed failed: %d", code)
	}
	if _, page = w.page(admin, "/feeds"); !strings.Contains(page, "Failing") || !strings.Contains(page, "HTTP 500") || !strings.Contains(page, "4 packages") {
		t.Fatalf("failing feed page:\n%s", page)
	}
	// A broken file is a failure too, instead of an empty list that unblocks everything.
	status, list = 200, "npm listed\n"
	w.s.syncCustomFeeds(t.Context())
	if code, _ := w.get("/npm/listed/-/listed-1.0.0.tgz"); code != 403 {
		t.Fatalf("a malformed feed unblocked a package: %d", code)
	}
	// A package removed from a healthy list is no longer refused.
	list = "# nothing\n"
	w.s.syncCustomFeeds(t.Context())
	if code, _ := w.get("/npm/bad-one-version/-/bad-one-version-1.1.0.tgz"); code != 200 {
		t.Fatalf("removed from the list: %d", code)
	}
	if redactFeedURL("https://u:p@x.example/a?key=1") != "https://…@x.example/a?…" {
		t.Fatalf("redact: %s", redactFeedURL("https://u:p@x.example/a?key=1"))
	}
}

func TestOSVCanBeTurnedOff(t *testing.T) {
	w := newWorld(t)
	w.addNPM("hijacked", "1.0.0", map[string]string{"1.0.0": oldTime})
	w.osv["hijacked"] = `{"vulns":[{"id":"MAL-1","affected":[{"package":{"name":"hijacked","ecosystem":"npm"},"versions":["1.0.0"]}]}]}`
	if code, _ := w.get("/npm/hijacked/-/hijacked-1.0.0.tgz"); code != 403 {
		t.Fatal("on by default")
	}
	w.s.cfg.Managed = &managedSettings{File: "x", OSVDisabled: true}
	if code, _ := w.get("/npm/hijacked/-/hijacked-1.0.0.tgz"); code != 200 {
		t.Fatalf("off: %d", code)
	}
	if err := w.s.syncFeed(t.Context()); err != nil {
		t.Fatalf("the feed must not run: %v", err)
	}
	if _, page := w.page(w.adminBrowser(), "/feeds"); !strings.Contains(page, "OSV is turned off") {
		t.Fatal("the page must warn that OSV is off")
	}
}

func TestDownloadsShowWhoPulledWhat(t *testing.T) {
	w := newWorld(t)
	w.addNPM("alpha", "2.0.0", map[string]string{"1.0.0": oldTime, "2.0.0": oldTime})
	w.addNPM("beta", "1.0.0", map[string]string{"1.0.0": oldTime})
	w.s.cfg.AllowAnonymous = false
	w.s.cfg.Allowed = []string{"@example.com"}
	admin := w.adminBrowser()
	person := w.mintToken(w.sessionFor("dev@example.com"), url.Values{"name": {"laptop"}, "expires_days": {"30"}})
	bot := w.mintToken(admin, url.Values{"name": {"release-ci"}, "kind": {"bot"}, "expires_days": {"30"}})
	auth := func(t string) []string { return []string{"Authorization", "Bearer " + t} }
	w.get("/npm/alpha/-/alpha-1.0.0.tgz", auth(person)...)
	w.get("/npm/alpha/-/alpha-2.0.0.tgz", auth(bot)...)
	w.get("/npm/beta/-/beta-1.0.0.tgz", auth(bot)...)

	if code, _, _ := w.form(w.sessionFor("dev@example.com"), "/tokens", url.Values{"name": {"x"}, "kind": {"bot"}, "expires_days": {"30"}}); code != 403 {
		t.Fatalf("only admins make bot tokens: %d", code)
	}

	code, page := w.page(admin, "/activity?status=cleared")
	if code != 200 || !strings.Contains(page, "dev@example.com (laptop)") || !strings.Contains(page, "bot:release-ci") || !strings.Contains(page, "3 downloads") {
		t.Fatalf("downloads: %d\n%s", code, page)
	}
	_, page = w.page(admin, "/activity?status=cleared&actor="+url.QueryEscape("bot:release-ci"))
	if !strings.Contains(page, "2 downloads") || strings.Contains(page, `>1.0.0</td>`) && !strings.Contains(page, "beta") {
		t.Fatalf("by person:\n%s", page)
	}
	_, page = w.page(admin, "/activity?status=cleared&package=alph&version=1.0.0")
	if !strings.Contains(page, "1 download") || !strings.Contains(page, "dev@example.com") {
		t.Fatalf("by version:\n%s", page)
	}
	if _, page = w.page(admin, "/activity?status=cleared&package=nothing-like-this"); !strings.Contains(page, "No downloads match") {
		t.Fatal("empty result")
	}
	// Filters are parameters, whatever they contain.
	if code, _ := w.page(admin, "/activity?status=cleared&package="+url.QueryEscape("' OR 1=1 --")+"&actor="+url.QueryEscape("x' OR 'a'='a")); code != 200 {
		t.Fatalf("hostile search: %d", code)
	}

	resp, err := admin.Get(w.front.URL + "/activity.csv?status=cleared&package=alpha")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	rows, err := csv.NewReader(resp.Body).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 || rows[0][1] != "who" || !strings.HasPrefix(resp.Header.Get("Content-Disposition"), "attachment") {
		t.Fatalf("csv: %v", rows)
	}
	if rows[1][7] == "" || rows[1][4] != "alpha" {
		t.Fatalf("csv row: %v", rows[1])
	}
	if csvSafe("=cmd()") != "'=cmd()" || csvSafe("@scope/pkg") != "'@scope/pkg" || csvSafe("plain") != "plain" {
		t.Fatal("spreadsheet formulas must be neutralized")
	}
}

func TestExceptionsPage(t *testing.T) {
	w := newWorld(t)
	w.addNPM("heldpkg", "1.0.0", map[string]string{"1.0.0": newTime})
	w.addNPM("badpkg", "1.0.0", map[string]string{"1.0.0": oldTime})
	w.osv["badpkg"] = `{"vulns":[{"id":"MAL-5","affected":[{"package":{"name":"badpkg","ecosystem":"npm"},"versions":["1.0.0"]}]}]}`
	w.get("/npm/heldpkg/-/heldpkg-1.0.0.tgz")
	w.get("/npm/badpkg/-/badpkg-1.0.0.tgz")
	admin := w.adminBrowser()
	code, page := w.page(admin, "/exceptions")
	if code != 200 {
		t.Fatalf("page: %d", code)
	}
	for _, want := range []string{"How decisions work", "Held now", "Refused now", "heldpkg", "badpkg", "MAL-5", "No exceptions are allowing anything", "Nobody has blocked"} {
		if !strings.Contains(page, want) {
			t.Errorf("missing %q", want)
		}
	}
	w.form(admin, "/overrides", url.Values{"eco": {"npm"}, "name": {"allowme"}, "version": {"1.0.0"}, "action": {"allow"}, "reason": {"reviewed it"}, "expires_days": {"7"}})
	w.form(admin, "/overrides", url.Values{"eco": {"npm"}, "name": {"blockme"}, "version": {"*"}, "action": {"block"}, "reason": {"legal said no"}})
	w.s.cfg.Managed = managedFrom(t, "exceptions:\n  - { registry: python, name: incode, version: '*', action: allow, reason: from the file }\n")
	_, page = w.page(admin, "/exceptions")
	for _, want := range []string{"allowme", "reviewed it", "blockme", "legal said no", "All versions", "incode", "In code"} {
		if !strings.Contains(page, want) {
			t.Errorf("missing %q", want)
		}
	}
	w.s.cfg.Allowed = []string{"@example.com"}
	if code, _ := w.page(w.sessionFor("dev@example.com"), "/exceptions"); code != 200 {
		t.Fatalf("viewers can see this: %d", code)
	}
}

// The page says what's blocked now. The log says what happened, and the two drift apart.
func TestBlockedPageShowsCurrentState(t *testing.T) {
	w := newWorld(t)
	logMeta := func(name, version, action, rule string) {
		w.s.logEvent(t.Context(), event{Actor: "dev", Eco: "npm", Name: name, Version: version, Action: action, Rule: rule, Detail: "1 of 3 versions withheld from metadata. Newest: logged reason"})
	}
	// An old version withheld from metadata, while clients get a newer one: nobody is affected.
	w.addNPMSpec("oldonly", []npmSpec{{Version: "0.1.0", Time: days(900), Publisher: "a"}, {Version: "1.0.0", Time: days(30), Publisher: "a"}})
	w.s.db.Exec(`INSERT INTO overrides (eco, name, version, action, reason, actor, created_at) VALUES ('npm','oldonly','0.1.0','block','old','admin',0)`)
	logMeta("oldonly", "0.1.0", "refused", "override")
	// The same, but asked for directly: someone really wanted it.
	w.addNPMSpec("direct", []npmSpec{{Version: "0.1.0", Time: days(900), Publisher: "a"}, {Version: "1.0.0", Time: days(30), Publisher: "a"}})
	w.s.db.Exec(`INSERT INTO overrides (eco, name, version, action, reason, actor, created_at) VALUES ('npm','direct','0.1.0','block','do not use','admin',0)`)
	if code, _ := w.get("/npm/direct/-/direct-0.1.0.tgz"); code != 403 {
		t.Fatal("direct")
	}
	// An old entry with no version, from files nobody can install.
	w.addNPMSpec("noversion", []npmSpec{{Version: "1.0.0", Time: days(30), Publisher: "a"}})
	logMeta("noversion", "", "refused", "no-version")
	// Held when logged, and cleared since.
	w.addNPMSpec("clearedsince", []npmSpec{{Version: "1.0.0", Time: days(30), Publisher: "a"}})
	logMeta("clearedsince", "1.0.0", "held", "quarantine")
	// Removed upstream since.
	w.addNPMSpec("removed", []npmSpec{{Version: "1.0.0", Time: days(30), Publisher: "a"}})
	logMeta("removed", "9.9.9", "refused", "override")
	// The newest release, in quarantine, so it changes what clients get.
	w.addNPMSpec("heldnow", []npmSpec{{Version: "1.0.0", Time: days(30), Publisher: "a"}, {Version: "1.1.0", Time: days(1), Publisher: "a"}})
	logMeta("heldnow", "1.1.0", "held", "quarantine")
	// Old, but malware always counts.
	w.addNPMSpec("oldmalware", []npmSpec{{Version: "0.1.0", Time: days(900), Publisher: "a"}, {Version: "1.0.0", Time: days(30), Publisher: "a"}})
	w.osv["oldmalware"] = `{"vulns":[{"id":"MAL-44","affected":[{"package":{"name":"oldmalware","ecosystem":"npm"},"versions":["0.1.0"]}]}]}`
	logMeta("oldmalware", "0.1.0", "refused", "malware")

	code, page := w.page(w.adminBrowser(), "/exceptions")
	if code != 200 {
		t.Fatalf("page: %d", code)
	}
	// Hand-made blocks are also listed further down, so only the blocked sections are compared.
	start, end := strings.Index(page, "Refused now"), strings.Index(page, "Allowed by exception")
	if start < 0 || end < start {
		t.Fatal("page layout changed")
	}
	blocked := page[start:end]
	for _, gone := range []string{">oldonly<", ">noversion<", ">clearedsince<", ">removed<", "logged reason"} {
		if strings.Contains(blocked, gone) {
			t.Errorf("%s shouldn't be listed", gone)
		}
	}
	for _, want := range []string{">direct<", "do not use", ">heldnow<", "In quarantine until", ">oldmalware<", "MAL-44"} {
		if !strings.Contains(blocked, want) {
			t.Errorf("missing %s", want)
		}
	}
	if !strings.Contains(page, `<span class="code">1.0.0</span>`) {
		t.Error("the page must say what clients get instead")
	}
}

// The list has a limit, and hitting it must never make the page wrongly say nothing is refused.
func TestBlockedPageNeverHidesRefusalsBehindHeldReleases(t *testing.T) {
	w := newWorld(t)
	w.addNPMSpec("oldmalware", []npmSpec{{Version: "0.1.0", Time: days(900), Publisher: "a"}, {Version: "1.0.0", Time: days(30), Publisher: "a"}})
	w.osv["oldmalware"] = `{"vulns":[{"id":"MAL-44","affected":[{"package":{"name":"oldmalware","ecosystem":"npm"},"versions":["0.1.0"]}]}]}`
	w.s.logEvent(t.Context(), event{Actor: "dev", Eco: "npm", Name: "oldmalware", Version: "0.1.0", Action: "refused", Rule: "malware", Detail: "1 of 2 versions withheld from metadata. Newest: x"})
	defer func(n int) { maxBlockedPackages = n }(maxBlockedPackages)
	maxBlockedPackages = 20
	for i := range maxBlockedPackages + 5 { // logged later, so these are the most recent
		name := fmt.Sprintf("busy%d", i)
		w.addNPMSpec(name, []npmSpec{{Version: "1.0.0", Time: days(30), Publisher: "a"}, {Version: "1.0.1", Time: days(1), Publisher: "a"}})
		w.s.logEvent(t.Context(), event{Actor: "dev", Eco: "npm", Name: name, Version: "1.0.1", Action: "held", Rule: "quarantine", Detail: "1 of 2 versions withheld from metadata. Newest: x"})
	}
	code, page := w.page(w.adminBrowser(), "/exceptions")
	if code != 200 || !strings.Contains(page, "MAL-44") {
		t.Fatalf("a refusal was hidden by newer held releases: %d", code)
	}
	if !strings.Contains(page, "This covers the 20 packages") {
		t.Fatal("the page must say when it isn't showing everything")
	}
}
