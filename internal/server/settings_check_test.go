package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// From the settings page the CA is the certificate itself. A path must not be opened, and the answer
// must not tell whether the path exists.
func TestDirectoryCAFromTheSettingsPageIsNeverAPath(t *testing.T) {
	cleanConfigEnv(t)
	w := newWorld(t)
	admin := w.adminBrowser()
	present := filepath.Join(t.TempDir(), "present.txt")
	if err := os.WriteFile(present, []byte("dummy"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, ca := range []string{present, present + ".missing", filepath.Dir(present)} {
		form := url.Values{"section": {"ldap"}, "ldap_url": {"ldaps://127.0.0.1:1"}, "ldap_user_base": {"dc=x"},
			"ldap_user_filter": {"(uid={login})"}, "ldap_email_attr": {"mail"}, "ldap_ca": {ca}}
		code, body, _ := w.form(admin, "/settings/config", form)
		if code != 400 || !strings.Contains(body, "PEM certificate") || strings.Contains(body, "no such file") || strings.Contains(body, "is a directory") {
			t.Errorf("ldap_ca=%s: %d, want 400 with the PEM message only", ca, code)
		}
	}
}

// The issuer check must not follow a redirect to another address or show what that address answers.
func TestIssuerCheckStaysOnTheIssuer(t *testing.T) {
	cleanConfigEnv(t)
	w := newWorld(t)
	admin := w.adminBrowser()
	hits := 0
	other := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		hits++
		http.Error(rw, "marker-from-another-address", http.StatusForbidden)
	}))
	t.Cleanup(other.Close)
	redirector := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		http.Redirect(rw, r, other.URL+"/private", http.StatusFound)
	}))
	t.Cleanup(redirector.Close)
	form := func(issuer string) url.Values {
		return url.Values{"section": {"oidc"}, "oidc_issuer": {issuer}, "oidc_client_id": {"pratique-client"}, "oidc_client_secret": {"y"}}
	}
	code, body, _ := w.form(admin, "/settings/config", form(redirector.URL))
	if code != 400 || strings.Contains(body, "marker-from-another-address") || hits != 0 {
		t.Errorf("redirecting issuer: %d, %d requests at the other address, marker shown=%v", code, hits, strings.Contains(body, "marker-from-another-address"))
	}
	if code, body, _ := w.form(admin, "/settings/config", form(other.URL+"/private?")); code != 400 || !strings.Contains(body, "without a query") || hits != 0 {
		t.Errorf("issuer with a query: %d, %d requests", code, hits)
	}
}
