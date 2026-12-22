package server

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// An admin sets up OIDC in the UI: it applies at once, the secret is stored encrypted and never logged,
// and a restarted server on the same database has it.
func TestSettingsSavedInTheUIApplyAndPersist(t *testing.T) {
	cleanConfigEnv(t)
	w := newWorld(t)
	if w.s.secretsKey == nil { // Postgres in CI: no key file, so give it the variable's worth
		w.s.secretsKey = make([]byte, 32)
	}
	admin := w.adminBrowser()
	idp := newFakeIdP(t, "pratique-client")
	oidcForm := url.Values{"section": {"oidc"}, "oidc_issuer": {idp.srv.URL}, "oidc_client_id": {"pratique-client"}, "oidc_client_secret": {"top-secret-value"}}

	if code, body, _ := w.form(admin, "/settings/config", oidcForm); code != 400 || !strings.Contains(body, "who may sign in") {
		t.Fatalf("OIDC without an allow list: %d", code)
	}
	if code, _, _ := w.form(admin, "/settings/config", url.Values{"section": {"people"}, "allowed": {"@Example.com\n@example.com"}}); code != 303 {
		t.Fatalf("allow list: %d", code)
	}
	if got := w.s.conf().Allowed; len(got) != 1 || got[0] != "@example.com" {
		t.Fatalf("allow list is %q, want one lower-case domain", got)
	}
	if code, _, _ := w.form(admin, "/settings/config", oidcForm); code != 303 {
		t.Fatalf("OIDC: %d", code)
	}
	if c := w.s.conf(); c.OIDCIssuer != idp.srv.URL || c.OIDCClientSecret != "top-secret-value" {
		t.Fatalf("OIDC didn't apply: %q", c.OIDCIssuer)
	}
	var raw string
	w.s.db.QueryRow(`SELECT value FROM config WHERE name='oidc_client_secret'`).Scan(&raw)
	if !strings.HasPrefix(raw, sealedPrefix) || strings.Contains(raw, "top-secret") {
		t.Fatalf("the secret is stored as %q", raw)
	}
	var leaked int
	w.s.db.QueryRow(`SELECT count(*) FROM events WHERE detail LIKE '%top-secret%'`).Scan(&leaked)
	var logged int
	w.s.db.QueryRow(`SELECT count(*) FROM events WHERE rule='config' AND detail='Client secret changed'`).Scan(&logged)
	if leaked != 0 || logged != 1 {
		t.Fatalf("audit log: %d leaks, %d changes", leaked, logged)
	}
	// Saving the form again with the secret left empty keeps it.
	keep := url.Values{"section": {"oidc"}, "oidc_issuer": {idp.srv.URL}, "oidc_client_id": {"pratique-client"}}
	if code, _, _ := w.form(admin, "/settings/config", keep); code != 303 || w.s.conf().OIDCClientSecret != "top-secret-value" {
		t.Fatalf("an empty secret field changed the secret: %d", code)
	}

	again, err := newServer(w.s.base)
	if err != nil {
		t.Fatal(err)
	}
	defer again.db.Close()
	again.secretsKey = w.s.secretsKey
	if err := again.applyStored(context.Background()); err != nil {
		t.Fatal(err)
	}
	if c := again.conf(); c.OIDCIssuer != idp.srv.URL || c.OIDCClientSecret != "top-secret-value" || c.Allowed[0] != "@example.com" {
		t.Fatalf("after a restart: %q %v", c.OIDCIssuer, c.Allowed)
	}
}

// A setting from the environment wins, and the UI can't override it.
func TestSettingsFromTheEnvironmentAreReadOnly(t *testing.T) {
	cleanConfigEnv(t)
	t.Setenv("PRATIQUE_RESERVED", "@corp/*")
	w := newWorld(t)
	admin := w.adminBrowser()
	w.form(admin, "/settings/config", url.Values{"section": {"access"}, "reserved": {"other-*"}})
	var n int
	w.s.db.QueryRow(`SELECT count(*) FROM config WHERE name='reserved'`).Scan(&n)
	if n != 0 {
		t.Fatal("the UI saved a setting the environment sets")
	}
	if _, body := w.page(admin, "/settings"); !strings.Contains(body, "Set by PRATIQUE_RESERVED") {
		t.Fatal("the page doesn't say where the setting comes from")
	}
}

// An issuer Pratique can't reach isn't saved, because it would lock people out.
func TestUnreachableIssuerIsRefused(t *testing.T) {
	cleanConfigEnv(t)
	w := newWorld(t)
	admin := w.adminBrowser()
	w.form(admin, "/settings/config", url.Values{"section": {"people"}, "allowed": {"@example.com"}})
	code, body, _ := w.form(admin, "/settings/config", url.Values{"section": {"oidc"}, "oidc_issuer": {"http://127.0.0.1:1"}, "oidc_client_id": {"x"}, "oidc_client_secret": {"y"}})
	if code != 400 || !strings.Contains(body, "couldn") || w.s.conf().OIDCIssuer != "" {
		t.Fatalf("unreachable issuer: %d", code)
	}
}

func TestValidateSettings(t *testing.T) {
	for _, c := range []struct {
		cfg  Config
		want string
	}{
		{Config{AdminToken: "t"}, ""},
		{Config{}, "no way to sign in"},
		{Config{AdminToken: "t", SCIMToken: "short"}, "at least 32"},
		{Config{AdminToken: "t", SCIMRequired: true}, "nobody could ever"},
		{Config{AdminToken: "t", LDAPURL: "http://x"}, "ldaps://"},
		{Config{AdminToken: "t", WebhookURL: "http://hooks.example.com/x"}, "https"},
		{Config{AdminToken: "t", MetricsToken: "short"}, "at least 16"},
		{Config{AdminToken: "t", Reserved: []string{"["}}, "valid name pattern"},
		{Config{AdminToken: "t", LDAPCAFile: "-----BEGIN CERTIFICATE-----\nnope\n-----END CERTIFICATE-----"}, "PEM"},
	} {
		err := validateSettings(c.cfg)
		if (c.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%+v: got %v, want %q", c.cfg, err, c.want)
		}
	}
}

// With SQLite, the key is made on first start, and the backup command copies it with the database.
func TestBackupCarriesTheSecretsKey(t *testing.T) {
	cleanConfigEnv(t)
	dir := t.TempDir()
	key, err := loadSecretsKey(Config{DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	same, _ := loadSecretsKey(Config{DataDir: dir})
	if string(key) != string(same) {
		t.Fatal("the key changed between starts")
	}
	s, err := newServer(Config{DataDir: dir, AdminToken: "admin-token-0123456789"})
	if err != nil {
		t.Fatal(err)
	}
	s.db.Close()
	t.Setenv("PRATIQUE_DATA", dir)
	out := t.TempDir()
	if err := runBackup([]string{out}); err != nil {
		t.Fatal(err)
	}
	a, _ := os.ReadFile(filepath.Join(dir, secretsKeyFile))
	b, err := os.ReadFile(filepath.Join(out, secretsKeyFile))
	if err != nil || string(a) != string(b) {
		t.Fatalf("the backup has no matching secrets key: %v", err)
	}
	if k, _ := loadSecretsKey(Config{SecretsKey: strings.Repeat("k", 32), DataDir: t.TempDir()}); len(k) != 32 {
		t.Fatal("PRATIQUE_SECRETS_KEY isn't used")
	}
}

// Every setting is either on the Settings page to change, or listed there as set at startup.
func TestRegistriesAreSetInTheUI(t *testing.T) {
	cleanConfigEnv(t)
	w := newWorld(t)
	admin := w.adminBrowser()
	form := url.Values{"section": {"upstreams"}}
	for _, d := range settingDefs {
		if d.Section == "upstreams" {
			form.Set(d.Name, d.encode(&w.s.base))
		}
	}
	form.Set("npm_upstream", "http://mirror.example.com")
	if code, body, _ := w.form(admin, "/settings/config", form); code != 400 || !strings.Contains(body, "https address") {
		t.Fatalf("a plain http registry: %d", code)
	}
	form.Set("npm_upstream", "https://mirror.example.com/npm/")
	form.Set("composer_dist_hosts", "Codeload.GitHub.com")
	if code, body, _ := w.form(admin, "/settings/config", form); code != 303 {
		t.Fatalf("registries: %d %s", code, body)
	}
	if c := w.s.conf(); c.NPMUpstream != "https://mirror.example.com/npm" || !w.s.upstreamAllowed("https://mirror.example.com/x") || w.s.upstreamAllowed("https://gitlab.com/x") || c.PyPIUpstream != w.s.base.PyPIUpstream {
		t.Fatalf("the registries didn't apply: %q %q", c.NPMUpstream, c.ComposerDistHosts)
	}
	form.Set("npm_upstream", "")
	if code, _, _ := w.form(admin, "/settings/config", form); code != 303 || w.s.conf().NPMUpstream != w.s.base.NPMUpstream {
		t.Fatalf("an empty registry should go back to the default: %d %q", code, w.s.conf().NPMUpstream)
	}
	_, body := w.page(admin, "/settings")
	for _, want := range []string{"Registries and threat data", "PRATIQUE_LISTEN", "PRATIQUE_EVENTS_DAYS", "PRATIQUE_DATABASE_URL"} {
		if !strings.Contains(body, want) {
			t.Fatalf("the settings page has no %s", want)
		}
	}
}
