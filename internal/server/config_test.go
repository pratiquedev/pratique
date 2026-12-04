package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pratiquedev/pratique/internal/policy"
)

func TestConfigFromEnv(t *testing.T) {
	clear := func() {
		for _, k := range []string{"PRATIQUE_LISTEN", "PRATIQUE_PUBLIC_URL", "PRATIQUE_CLIENT_TOKENS", "PRATIQUE_ADMIN_TOKEN", "PRATIQUE_OIDC_ISSUER", "PRATIQUE_OIDC_CLIENT_ID", "PRATIQUE_OIDC_CLIENT_SECRET", "PRATIQUE_OIDC_ALLOWED", "PRATIQUE_QUARANTINE"} {
			t.Setenv(k, "")
		}
	}
	clear()
	c, err := configFromEnv()
	if err != nil || !c.AllowAnonymous || c.PublicURL != "http://127.0.0.1:8484" {
		t.Fatalf("loopback defaults: %+v %v", c, err)
	}
	t.Setenv("PRATIQUE_LISTEN", "0.0.0.0:8484")
	if _, err := configFromEnv(); err == nil {
		t.Fatal("non-loopback without a public URL must fail")
	}
	t.Setenv("PRATIQUE_PUBLIC_URL", "https://pratique.example.com/")
	c, err = configFromEnv()
	if err != nil || c.AllowAnonymous || c.PublicURL != "https://pratique.example.com" {
		t.Fatalf("non-loopback must require tokens: %+v %v", c, err)
	}
	clear()
	t.Setenv("PRATIQUE_CLIENT_TOKENS", "ci:ci-token-0123456789")
	if c, err := configFromEnv(); err != nil || c.AllowAnonymous {
		t.Fatalf("configured tokens must disable anonymous access: %v", err)
	}
	clear()
	t.Setenv("PRATIQUE_ADMIN_TOKEN", "short")
	if _, err := configFromEnv(); err == nil {
		t.Fatal("short admin token accepted")
	}
	clear()
	t.Setenv("PRATIQUE_OIDC_ISSUER", "https://idp.example.com")
	t.Setenv("PRATIQUE_OIDC_CLIENT_ID", "x")
	t.Setenv("PRATIQUE_OIDC_CLIENT_SECRET", "y")
	if _, err := configFromEnv(); err == nil {
		t.Fatal("SSO without an allow list would admit anyone at the provider")
	}
	clear()
	t.Setenv("PRATIQUE_QUARANTINE", "9000h")
	if _, err := configFromEnv(); err == nil {
		t.Fatal("quarantine over a year accepted")
	}
}

func TestHTTPSSettings(t *testing.T) {
	t.Setenv("PRATIQUE_LISTEN", "127.0.0.1:8443")
	t.Setenv("PRATIQUE_TLS_CERT", "cert.pem")
	if _, err := configFromEnv(); err == nil || !strings.Contains(err.Error(), "PRATIQUE_TLS_KEY") {
		t.Fatalf("a certificate with no key: %v", err)
	}
	t.Setenv("PRATIQUE_TLS_KEY", "key.pem")
	c, err := configFromEnv()
	if err != nil || c.PublicURL != "https://127.0.0.1:8443" {
		t.Fatalf("%q %v", c.PublicURL, err)
	}
	t.Setenv("PRATIQUE_PUBLIC_URL", "http://pratique.example.com")
	if _, err := configFromEnv(); err == nil || !strings.Contains(err.Error(), "https://") {
		t.Fatalf("clients would be sent to plain HTTP: %v", err)
	}
	t.Setenv("PRATIQUE_PUBLIC_URL", "https://pratique.example.com")
	if _, err := configFromEnv(); err != nil {
		t.Fatal(err)
	}

	f := writeConfig(t, "server: { tls_cert: /a/cert.pem, tls_key: /a/key.pem }\n")
	if _, _, err := parseConfigFile(f); err != nil {
		t.Fatalf("the config file should accept these: %v", err)
	}

	w := newWorld(t)
	if resp, err := http.Get(w.front.URL + "/login"); err != nil || resp.Header.Get("Strict-Transport-Security") != "" {
		t.Fatalf("no HSTS over plain HTTP: %v", err)
	}
	w.s.cfg.TLSCert = "cert.pem"
	// The server was built before this was set, so check the setting's effect through a fresh handler.
	front := w.s.routes()
	rec := httptest.NewRecorder()
	req, _ := http.NewRequest(http.MethodGet, "/login", nil)
	front.ServeHTTP(rec, req)
	if !strings.Contains(rec.Header().Get("Strict-Transport-Security"), "max-age=") {
		t.Fatal("HTTPS should set HSTS")
	}
}

func TestExampleConfigIsValid(t *testing.T) {
	cleanConfigEnv(t)
	t.Setenv("OIDC_CLIENT_SECRET", "secret-from-the-environment")
	t.Setenv("PRATIQUE_CI_TOKEN", "ci-token-0123456789")
	t.Setenv("INTEL_KEY", "feed-key")
	t.Setenv("DATABASE_URL", "")
	f, m, err := parseConfigFile("../../pratique.example.yaml")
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
	if m.Rules["typosquat"].Mode != policy.ModeBlock || m.Rules["cve"].Param != "critical" || m.Rules["license"].Param != "AGPL-3.0,unknown" {
		t.Fatalf("rules: %+v", m.Rules)
	}
	if len(m.Exceptions) != 3 || len(m.Feeds) != 2 || c.AllowAnonymous {
		t.Fatalf("exceptions %d, feeds %d, anonymous %v", len(m.Exceptions), len(m.Feeds), c.AllowAnonymous)
	}
	// Every rule is shown in the example, so people can find them.
	raw, _ := os.ReadFile("../../pratique.example.yaml")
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
		"plain http feed":   "threat_feeds:\n  custom:\n    - { name: a, url: 'http://feeds.example/x', format: osv }\n",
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
	if m.Rules["typosquat"].Mode != policy.ModeBlock {
		t.Fatal("a variable's value changed the policy")
	}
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
	if code, page := w.page(admin, "/packages/npm/banned?tab=policy"); code != 200 || !strings.Contains(page, "In code") || strings.Contains(page, `action="/overrides/delete"`) {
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

func TestConfigExpansion(t *testing.T) {
	cleanConfigEnv(t)
	t.Setenv("PRATIQUE_LISTEN", "127.0.0.1:8484")
	t.Setenv("CI_TOKEN", "0123456789abcdef")
	path := writeConfig(t, "server:\n  admin_token: \"Str0ngPrefix123456$ecretTail\"\naccess:\n  client_tokens:\n    ci: ${CI_TOKEN}\n")
	if _, err := loadConfigFile(path); err != nil {
		t.Fatal(err)
	}
	c, err := configFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if c.AdminToken != "Str0ngPrefix123456$ecretTail" || c.ClientTokens["ci"] != "0123456789abcdef" {
		t.Fatalf("%q %v", c.AdminToken, c.ClientTokens)
	}

	cleanConfigEnv(t)
	t.Setenv("CI_TOKEN", "0123456789abcdef,extra:ffffffffffffffff0000")
	if _, err := loadConfigFile(path); err == nil || !strings.Contains(err.Error(), "comma") {
		t.Fatalf("comma: %v", err)
	}

	cleanConfigEnv(t)
	bad := writeConfig(t, "server:\n  webhook_url: ${SURELY_NOT_SET_ANYWHERE}\n")
	if _, err := loadConfigFile(bad); err == nil || !strings.Contains(err.Error(), "SURELY_NOT_SET_ANYWHERE") {
		t.Fatalf("unset: %v", err)
	}
	// Set in the environment, so the file's value isn't used, and nothing needs expanding.
	cleanConfigEnv(t)
	t.Setenv("PRATIQUE_WEBHOOK_URL", "https://hooks.example.com/x")
	if _, err := loadConfigFile(bad); err != nil {
		t.Fatalf("overridden: %v", err)
	}
}
