package server

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/justpolidor/pratique/internal/lockfile"
)

// browser is a cookie-keeping client that doesn't follow redirects unless asked.
func (w *world) browser() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (w *world) form(c *http.Client, path string, v url.Values) (int, string, *http.Response) {
	w.t.Helper()
	resp, err := c.PostForm(w.front.URL+path, v)
	if err != nil {
		w.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp
}

func (w *world) adminBrowser() *http.Client {
	w.t.Helper()
	c := w.browser()
	if code, body, _ := w.form(c, "/login", url.Values{"token": {w.s.cfg.AdminToken}}); code != 303 {
		w.t.Fatalf("admin login: %d %s", code, body)
	}
	return c
}

// sessionFor signs a person in directly, for tests about what a role may do.
func (w *world) sessionFor(email string) *http.Client {
	w.t.Helper()
	rec := httptest.NewRecorder()
	if err := w.s.startSession(w.t.Context(), rec, email); err != nil {
		w.t.Fatal(err)
	}
	c := w.browser()
	u, _ := url.Parse(w.front.URL)
	c.Jar.SetCookies(u, rec.Result().Cookies())
	return c
}

func (w *world) page(c *http.Client, path string) (int, string) {
	w.t.Helper()
	resp, err := c.Get(w.front.URL + path)
	if err != nil {
		w.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestQuarantineRulesPrecedence(t *testing.T) {
	w := newWorld(t)
	w.addNPM("demo", "2.0.0", map[string]string{"1.0.0": oldTime, "2.0.0": newTime})
	admin := w.adminBrowser()
	set := func(eco, name, value, unit string) {
		t.Helper()
		code, body, _ := w.form(admin, "/settings/quarantine", url.Values{"eco": {eco}, "name": {name}, "value": {value}, "unit": {unit}})
		if code != 303 {
			t.Fatalf("set quarantine: %d %s", code, body)
		}
	}
	latest := func() any { return w.packument("demo")["dist-tags"].(map[string]any)["latest"] }

	if got := latest(); got != "1.0.0" {
		t.Fatalf("server default should hold 2.0.0, latest=%v", got)
	}
	set("npm", "", "12", "hours") // published a day ago, so a 12-hour window clears it
	if got := latest(); got != "2.0.0" {
		t.Fatalf("registry rule, latest=%v", got)
	}
	set("npm", "demo", "30", "days") // the package rule beats the registry rule
	if got := latest(); got != "1.0.0" {
		t.Fatalf("package rule, latest=%v", got)
	}
	set("npm", "demo", "0", "days") // zero means no quarantine, and it's not treated as unset
	if got := latest(); got != "2.0.0" {
		t.Fatalf("zero rule, latest=%v", got)
	}
	code, _, _ := w.form(admin, "/settings/quarantine/delete", url.Values{"eco": {"npm"}, "name": {"demo"}})
	if code != 303 {
		t.Fatalf("delete rule: %d", code)
	}
	set("npm", "", "30", "days")
	if got := latest(); got != "1.0.0" {
		t.Fatalf("after deleting the package rule, latest=%v", got)
	}
	// Python has its own setting.
	if q, source, _ := w.s.quarantineFor(t.Context(), "pypi", "x"); q != w.s.cfg.Quarantine || source != "default" {
		t.Fatalf("pypi inherited npm's rule: %v %s", q, source)
	}
	for _, bad := range []url.Values{
		{"eco": {"npm"}, "value": {"-1"}, "unit": {"days"}},
		{"eco": {"npm"}, "value": {"366"}, "unit": {"days"}},
		{"eco": {"npm"}, "value": {"abc"}, "unit": {"days"}},
		{"eco": {"nope"}, "value": {"1"}, "unit": {"days"}},
	} {
		if code, _, _ := w.form(admin, "/settings/quarantine", bad); code != 400 {
			t.Fatalf("%v accepted: %d", bad, code)
		}
	}
}

func TestRolesAndEmptyAdminToken(t *testing.T) {
	w := newWorld(t)
	w.s.cfg.Allowed = []string{"@example.com"}
	w.s.cfg.Admins = []string{"boss@example.com"}
	viewer := w.sessionFor("dev@example.com")

	if code, _ := w.page(viewer, "/settings"); code != 200 {
		t.Fatalf("viewer can read settings: %d", code)
	}
	for _, p := range []string{"/overrides", "/overrides/delete", "/settings/quarantine", "/settings/quarantine/delete", "/incidents/1/resolve", "/requests/1/approve", "/requests/1/deny"} {
		code, _, _ := w.form(viewer, p, url.Values{"eco": {"npm"}, "name": {"x"}, "version": {"1.0.0"}, "action": {"allow"}, "reason": {"x"}, "value": {"0"}, "expires_days": {"0"}})
		if code != 403 {
			t.Errorf("viewer POST %s: %d", p, code)
		}
	}
	if code, _, _ := w.form(viewer, "/tokens", url.Values{"name": {"x"}, "publish": {"on"}, "expires_days": {"30"}}); code != 403 {
		t.Errorf("viewer minted a publish token: %d", code)
	}

	boss := w.sessionFor("boss@example.com")
	if code, _, _ := w.form(boss, "/settings/quarantine", url.Values{"eco": {"npm"}, "value": {"1"}, "unit": {"days"}}); code != 303 {
		t.Errorf("admin email: %d", code)
	}

	// Removing someone from the allow list ends their session immediately.
	w.s.cfg.Allowed = []string{"@other.com"}
	if code, _ := w.page(viewer, "/"); code != 303 {
		t.Errorf("removed user kept access: %d", code)
	}

	// An empty admin token must never match an empty password, or a missing one.
	w.s.cfg.AdminToken = ""
	if code, _, _ := w.form(w.browser(), "/login", url.Values{"token": {""}}); code != 401 {
		t.Errorf("empty token signed in: %d", code)
	}
	req, _ := http.NewRequest("GET", w.front.URL+"/settings", nil)
	req.SetBasicAuth("x", "")
	resp, err := w.browser().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode == 200 {
		t.Error("empty Basic password got in")
	}
	rec := httptest.NewRecorder()
	if err := w.s.startSession(t.Context(), rec, adminActor); err != nil {
		t.Fatal(err)
	}
	c := w.browser()
	u, _ := url.Parse(w.front.URL)
	c.Jar.SetCookies(u, rec.Result().Cookies())
	if code, _ := w.page(c, "/settings"); code != 303 {
		t.Errorf("admin session survived removing the admin token: %d", code)
	}
}

func TestLoginBehaviour(t *testing.T) {
	w := newWorld(t)
	c := w.browser()
	resp, err := c.Get(w.front.URL + "/settings")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 303 || !strings.HasPrefix(resp.Header.Get("Location"), "/login?next=") {
		t.Fatalf("no redirect to login: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	for _, evil := range []string{"https://evil.example", "//evil.example", "/\\evil.example"} {
		_, _, r := w.form(w.browser(), "/login", url.Values{"token": {w.s.cfg.AdminToken}, "next": {evil}})
		if r.Header.Get("Location") != "/" {
			t.Errorf("open redirect via %q: %s", evil, r.Header.Get("Location"))
		}
	}
	admin := w.adminBrowser()
	if code, _ := w.page(admin, "/"); code != 200 {
		t.Fatalf("signed in: %d", code)
	}
	if code, _, _ := w.form(admin, "/logout", nil); code != 303 {
		t.Fatal("logout")
	}
	if code, _ := w.page(admin, "/"); code != 303 {
		t.Fatalf("session survived logout: %d", code)
	}
	for range maxLoginFails {
		w.form(w.browser(), "/login", url.Values{"token": {"wrong-token-wrong-token"}})
	}
	if code, _, _ := w.form(w.browser(), "/login", url.Values{"token": {w.s.cfg.AdminToken}}); code != 429 {
		t.Fatalf("login limit: %d", code)
	}
}

// fakeIdP is a real OIDC issuer, so go-oidc performs its normal signature and claim checks.
type fakeIdP struct {
	srv      *httptest.Server
	key      *rsa.PrivateKey
	claims   map[string]any // merged over the defaults
	lastAuth url.Values
	badKey   *rsa.PrivateKey
	verifier string
}

func newFakeIdP(t *testing.T, audience string) *fakeIdP {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIdP{key: key, claims: map[string]any{}}
	mux := http.NewServeMux()
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"issuer": f.srv.URL, "authorization_endpoint": f.srv.URL + "/auth", "token_endpoint": f.srv.URL + "/token",
			"jwks_uri": f.srv.URL + "/jwks", "id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/auth", func(w http.ResponseWriter, r *http.Request) {
		f.lastAuth = r.URL.Query()
		q := url.Values{"code": {"good-code"}, "state": {r.URL.Query().Get("state")}}
		http.Redirect(w, r, r.URL.Query().Get("redirect_uri")+"?"+q.Encode(), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		f.verifier = r.FormValue("code_verifier")
		claims := map[string]any{
			"iss": f.srv.URL, "aud": audience, "sub": "user-1", "exp": clock.Add(time.Hour).Unix(), "iat": clock.Unix(),
			"nonce": f.lastAuth.Get("nonce"), "email": "dev@example.com", "email_verified": true,
		}
		for k, v := range f.claims {
			claims[k] = v
		}
		signKey := f.key
		if f.badKey != nil {
			signKey = f.badKey
		}
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: signKey}, (&jose.SignerOptions{}).WithHeader("kid", "k1"))
		if err != nil {
			t.Error(err)
			return
		}
		payload, _ := json.Marshal(claims)
		jws, err := signer.Sign(payload)
		if err != nil {
			t.Error(err)
			return
		}
		raw, _ := jws.CompactSerialize()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"access_token": "at", "token_type": "Bearer", "id_token": raw})
	})
	return f
}

func TestSSO(t *testing.T) {
	w := newWorld(t)
	idp := newFakeIdP(t, "pratique-client")
	w.s.cfg.OIDCIssuer = idp.srv.URL
	w.s.cfg.OIDCClientID = "pratique-client"
	w.s.cfg.OIDCClientSecret = "secret"
	w.s.cfg.Allowed = []string{"@example.com"}
	w.s.cfg.Admins = []string{"boss@example.com"}

	// signIn walks the redirects by hand, and returns where the callback finally sends the browser.
	signIn := func(c *http.Client) string {
		t.Helper()
		next := w.front.URL + "/auth/sso?next=/settings"
		for range 5 {
			resp, err := c.Get(next)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			loc := resp.Header.Get("Location")
			if strings.Contains(next, "/auth/callback") {
				return loc
			}
			if loc == "" {
				t.Fatalf("no redirect from %s: %d", next, resp.StatusCode)
			}
			if strings.HasPrefix(loc, "/") {
				loc = w.front.URL + loc
			}
			next = loc
		}
		t.Fatal("too many redirects")
		return ""
	}

	c := w.browser()
	if got := signIn(c); got != "/settings" {
		t.Fatalf("sign-in ended at %q", got)
	}
	if idp.lastAuth.Get("code_challenge_method") != "S256" || idp.verifier == "" {
		t.Fatalf("PKCE not used: %v verifier=%q", idp.lastAuth, idp.verifier)
	}
	if code, body := w.page(c, "/settings"); code != 200 || !strings.Contains(body, "dev@example.com") || !strings.Contains(body, "Viewer") {
		t.Fatalf("signed-in page: %d", code)
	}
	if code, _, _ := w.form(c, "/settings/quarantine", url.Values{"eco": {"npm"}, "value": {"1"}, "unit": {"days"}}); code != 403 {
		t.Fatalf("SSO viewer changed a setting: %d", code)
	}

	idp.claims["email"] = "boss@example.com"
	admin := w.browser()
	signIn(admin)
	if code, _, _ := w.form(admin, "/settings/quarantine", url.Values{"eco": {"npm"}, "value": {"1"}, "unit": {"days"}}); code != 303 {
		t.Fatalf("SSO admin: %d", code)
	}

	rejected := func(name, wantErr string, setup, undo func()) {
		t.Helper()
		setup()
		defer undo()
		c := w.browser()
		if got := signIn(c); got != "/login?error="+wantErr {
			t.Errorf("%s: ended at %q", name, got)
		}
		if code, _ := w.page(c, "/"); code != 303 {
			t.Errorf("%s: got a session", name)
		}
	}
	reset := func() { idp.claims = map[string]any{}; idp.badKey = nil }
	rejected("other domain", "denied", func() { idp.claims["email"] = "someone@evil.com" }, reset)
	rejected("unverified email", "email", func() { idp.claims["email_verified"] = false }, reset)
	rejected("no verification claim", "email", func() { idp.claims["email_verified"] = nil }, reset)
	rejected("wrong audience", "sso", func() { idp.claims["aud"] = "another-app" }, reset)
	rejected("wrong issuer", "sso", func() { idp.claims["iss"] = "https://evil.example" }, reset)
	rejected("expired", "sso", func() { idp.claims["exp"] = clock.Add(-time.Hour).Unix() }, reset)
	rejected("wrong nonce", "sso", func() { idp.claims["nonce"] = "forged" }, reset)
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rejected("forged signature", "sso", func() { idp.badKey = other }, reset)

	// A callback with a state the browser didn't start is refused before any code is redeemed.
	c2 := w.browser()
	resp, err := c2.Get(w.front.URL + "/auth/sso")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	resp, err = c2.Get(w.front.URL + "/auth/callback?code=good-code&state=forged")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Header.Get("Location") != "/login?error=sso" {
		t.Errorf("forged state: %s", resp.Header.Get("Location"))
	}
}

var tokenRe = regexp.MustCompile(`prq_[0-9a-f]{48}`)

func (w *world) mintToken(c *http.Client, form url.Values) string {
	w.t.Helper()
	code, body, _ := w.form(c, "/tokens", form)
	tok := tokenRe.FindString(body)
	if code != 200 || tok == "" {
		w.t.Fatalf("mint token: %d", code)
	}
	return tok
}

func TestClientTokens(t *testing.T) {
	w := newWorld(t)
	w.addNPM("demo", "1.0.0", map[string]string{"1.0.0": oldTime})
	w.s.cfg.AllowAnonymous = false
	w.s.cfg.Allowed = []string{"@example.com"}
	dev := w.sessionFor("dev@example.com")
	tok := w.mintToken(dev, url.Values{"name": {"laptop"}, "expires_days": {"30"}})
	auth := func(t string) []string { return []string{"Authorization", "Bearer " + t} }

	if code, _ := w.get("/npm/demo"); code != 401 {
		t.Fatalf("no token: %d", code)
	}
	if code, _ := w.get("/npm/demo/-/demo-1.0.0.tgz", auth(tok)...); code != 200 {
		t.Fatalf("with token: %d", code)
	}
	var actor string
	w.s.db.QueryRow(`SELECT actor FROM events WHERE action='cleared'`).Scan(&actor)
	if actor != "dev@example.com (laptop)" {
		t.Fatalf("audit actor = %q", actor)
	}
	var stored string
	w.s.db.QueryRow(`SELECT hash FROM tokens`).Scan(&stored)
	if strings.Contains(stored, tok) || strings.Contains(tok, stored) {
		t.Fatal("token stored in plaintext")
	}
	// Expiry.
	w.s.now = func() time.Time { return clock.Add(31 * 24 * time.Hour) }
	if code, _ := w.get("/npm/demo", auth(tok)...); code != 401 {
		t.Fatalf("expired token: %d", code)
	}
	w.s.now = func() time.Time { return clock }

	// Someone else's token can't be revoked, but your own can, effective immediately.
	other := w.sessionFor("other@example.com")
	var id int64
	w.s.db.QueryRow(`SELECT id FROM tokens`).Scan(&id)
	if code, _, _ := w.form(other, fmt.Sprintf("/tokens/%d/revoke", id), nil); code != 404 {
		t.Fatalf("revoked another user's token: %d", code)
	}
	if code, _, _ := w.form(dev, fmt.Sprintf("/tokens/%d/revoke", id), nil); code != 303 {
		t.Fatal("revoke")
	}
	if code, _ := w.get("/npm/demo", auth(tok)...); code != 401 {
		t.Fatalf("revoked token: %d", code)
	}
	// A bad token is rejected even where anonymous access is allowed.
	w.s.cfg.AllowAnonymous = true
	if code, _ := w.get("/npm/demo", auth("prq_wrong")...); code != 401 {
		t.Fatalf("bad token with anonymous on: %d", code)
	}
}

func TestExceptionRequestFlow(t *testing.T) {
	w := newWorld(t)
	hooks := make(chan string, 4)
	hook := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		hooks <- string(b)
	}))
	defer hook.Close()
	w.s.cfg.WebhookURL = hook.URL
	w.s.cfg.Allowed = []string{"@example.com"}
	w.addNPM("demo", "2.0.0", map[string]string{"1.0.0": oldTime, "2.0.0": newTime})
	dev := w.sessionFor("dev@example.com")
	admin := w.adminBrowser()

	if code, body := w.get("/npm/demo/-/demo-2.0.0.tgz"); code != 403 || !strings.Contains(body, "/packages/npm/demo") {
		t.Fatalf("refusal should link to the request page: %d %s", code, body)
	}
	if code, body := w.page(dev, "/packages/npm/demo"); code != 200 || !strings.Contains(body, "Request exception") || strings.Contains(body, "Block all") {
		t.Fatalf("viewer package page: %d", code)
	}
	req := url.Values{"eco": {"npm"}, "name": {"demo"}, "version": {"2.0.0"}, "reason": {"needed for a security fix"}}
	if code, _, r := w.form(dev, "/requests", req); code != 303 || !strings.Contains(r.Header.Get("Location"), "request-sent") {
		t.Fatalf("create request: %d", code)
	}
	if _, _, r := w.form(dev, "/requests", req); !strings.Contains(r.Header.Get("Location"), "request-exists") {
		t.Fatalf("duplicate request: %s", r.Header.Get("Location"))
	}
	select {
	case body := <-hooks:
		if !strings.Contains(body, "demo@2.0.0") {
			t.Fatalf("webhook body: %s", body)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no webhook")
	}
	if code, _ := w.get("/npm/demo/-/demo-2.0.0.tgz"); code != 403 {
		t.Fatalf("a pending request must not allow anything: %d", code)
	}
	if code, body := w.page(admin, "/requests"); code != 200 || !strings.Contains(body, "needed for a security fix") {
		t.Fatalf("requests page: %d", code)
	}
	var id int64
	w.s.db.QueryRow(`SELECT id FROM requests`).Scan(&id)
	if code, _, _ := w.form(admin, fmt.Sprintf("/requests/%d/approve", id), url.Values{"expires_days": {"12345"}}); code != 400 {
		t.Fatalf("bad expiry: %d", code)
	}
	if code, _, _ := w.form(admin, fmt.Sprintf("/requests/%d/approve", id), url.Values{"expires_days": {"7"}}); code != 303 {
		t.Fatalf("approve: %d", code)
	}
	if code, _ := w.get("/npm/demo/-/demo-2.0.0.tgz"); code != 200 {
		t.Fatalf("approved version: %d", code)
	}
	if code, _, _ := w.form(admin, fmt.Sprintf("/requests/%d/approve", id), url.Values{"expires_days": {"7"}}); code != 409 {
		t.Fatalf("second decision: %d", code)
	}
	// A block ignores the expiry choice, even when the form submits one.
	blockForm := url.Values{"eco": {"npm"}, "name": {"blocked"}, "version": {"1.0.0"}, "action": {"block"}, "reason": {"bad"}, "expires_days": {"1"}}
	if code, _, _ := w.form(admin, "/overrides", blockForm); code != 303 {
		t.Fatalf("block: %d", code)
	}
	var blockExpiry any
	if err := w.s.db.QueryRow(`SELECT expires_at FROM overrides WHERE name='blocked'`).Scan(&blockExpiry); err != nil || blockExpiry != nil {
		t.Fatalf("block has an expiry: %v %v", blockExpiry, err)
	}
	// The exception ends on schedule, and the version is held again if it's still in the window.
	w.s.cfg.Quarantine = 30 * 24 * time.Hour
	w.s.now = func() time.Time { return clock.Add(8 * 24 * time.Hour) }
	if code, _ := w.get("/npm/demo/-/demo-2.0.0.tgz"); code != 403 {
		t.Fatalf("expired exception still applied: %d", code)
	}
	w.s.now = func() time.Time { return clock }

	req.Set("version", "1.0.0")
	w.form(dev, "/requests", req)
	var id2 int64
	w.s.db.QueryRow(`SELECT id FROM requests WHERE version='1.0.0'`).Scan(&id2)
	if code, _, _ := w.form(admin, fmt.Sprintf("/requests/%d/deny", id2), url.Values{"note": {"use 2.0.0"}}); code != 303 {
		t.Fatalf("deny: %d", code)
	}
	var status string
	w.s.db.QueryRow(`SELECT status FROM requests WHERE id=?`, id2).Scan(&status)
	if status != "denied" {
		t.Fatalf("status = %s", status)
	}
}

func TestPrivateNPM(t *testing.T) {
	w := newWorld(t)
	w.s.cfg.AllowAnonymous = false
	w.s.cfg.ClientTokens = map[string]string{"reader": "reader-token-0123456789"}
	publisher := w.mintToken(w.adminBrowser(), url.Values{"name": {"ci"}, "publish": {"on"}, "expires_days": {"30"}})

	put := func(name, version, tok string, tarball []byte, integrity string) int {
		t.Helper()
		dist := map[string]string{}
		if integrity != "" {
			dist["integrity"] = integrity
		}
		b, _ := json.Marshal(map[string]any{
			"name": name, "dist-tags": map[string]string{"latest": version},
			"versions":     map[string]any{version: map[string]any{"name": name, "version": version, "dist": dist}},
			"_attachments": map[string]any{"x.tgz": map[string]string{"data": base64.StdEncoding.EncodeToString(tarball)}},
		})
		req, _ := http.NewRequest("PUT", w.front.URL+"/npm/"+strings.ReplaceAll(name, "/", "%2f"), bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	body := []byte("private tarball")
	if code := put("@acme/lib", "1.0.0", "reader-token-0123456789", body, ""); code != 403 {
		t.Fatalf("read token published: %d", code)
	}
	if code := put("lodash", "99.0.0", publisher, body, ""); code != 403 {
		t.Fatalf("shadowed a public name: %d", code)
	}
	if code := put("@acme/lib", "1.0.0", publisher, body, sri([]byte("other"))); code != 400 {
		t.Fatalf("wrong integrity accepted: %d", code)
	}
	if code := put("@acme/lib", "1.0.0", publisher, body, sri(body)); code != 201 {
		t.Fatalf("publish: %d", code)
	}
	if code := put("@acme/lib", "1.0.0", publisher, []byte("changed"), ""); code != 409 {
		t.Fatalf("republish: %d", code)
	}
	before := w.upstream.Load()
	auth := []string{"Authorization", "Bearer reader-token-0123456789"}
	code, doc := w.get("/npm/@acme%2Flib", auth...)
	if code != 200 || !strings.Contains(doc, sri(body)) || !strings.Contains(doc, "/npm/@acme/lib/-/lib-1.0.0.tgz") {
		t.Fatalf("private metadata: %d %s", code, doc)
	}
	if code, got := w.get("/npm/@acme/lib/-/lib-1.0.0.tgz", auth...); code != 200 || got != string(body) {
		t.Fatalf("private tarball: %d %q", code, got)
	}
	if n := w.upstream.Load(); n != before {
		t.Fatalf("private package reached upstream %d times", n-before)
	}
	// A name stays private if its pattern is later removed, so it can't fall through to upstream.
	w.s.cfg.Reserved = nil
	if code, _ := w.get("/npm/@acme%2Flib", auth...); code != 200 {
		t.Fatalf("name fell out of private: %d", code)
	}
	if n := w.upstream.Load(); n != before {
		t.Fatal("published name reached upstream after its pattern was removed")
	}
	if code, page := w.page(w.adminBrowser(), "/packages"); code != 200 || !strings.Contains(page, "@acme/lib") {
		t.Fatalf("private package missing from the list: %d", code)
	}
	if code, page := w.page(w.adminBrowser(), "/packages/npm/@acme/lib"); code != 200 || !strings.Contains(page, "Private package published by") {
		t.Fatalf("private package page: %d", code)
	}
}

func TestPrivatePyPI(t *testing.T) {
	w := newWorld(t)
	publisher := w.mintToken(w.adminBrowser(), url.Values{"name": {"ci"}, "publish": {"on"}, "expires_days": {"30"}})
	reader := w.mintToken(w.adminBrowser(), url.Values{"name": {"dev"}, "expires_days": {"30"}})
	upload := func(tok, name, version, file string, content []byte, digest string) int {
		t.Helper()
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		for k, v := range map[string]string{":action": "file_upload", "name": name, "version": version, "sha256_digest": digest, "requires_python": ">=3.9"} {
			mw.WriteField(k, v)
		}
		fw, _ := mw.CreateFormFile("content", file)
		fw.Write(content)
		mw.Close()
		req, _ := http.NewRequest("POST", w.front.URL+"/pypi/legacy/", &buf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.SetBasicAuth("__token__", tok)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	wheel := []byte("wheel bytes")
	file := "acme_core-1.0.0-py3-none-any.whl"
	if code := upload(reader, "acme-core", "1.0.0", file, wheel, hexsum(wheel)); code != 403 {
		t.Fatalf("read token uploaded: %d", code)
	}
	if code := upload(publisher, "requests", "9.0.0", "requests-9.0.0-py3-none-any.whl", wheel, hexsum(wheel)); code != 403 {
		t.Fatalf("shadowed a public name: %d", code)
	}
	if code := upload(publisher, "acme-core", "1.0.0", "evil-1.0.0-py3-none-any.whl", wheel, hexsum(wheel)); code != 400 {
		t.Fatalf("filename for another project: %d", code)
	}
	if code := upload(publisher, "acme-core", "1.0.0", file, wheel, "deadbeef"); code != 400 {
		t.Fatalf("wrong digest: %d", code)
	}
	if code := upload(publisher, "Acme_Core", "1.0.0", file, wheel, hexsum(wheel)); code != 200 {
		t.Fatalf("upload: %d", code)
	}
	if code := upload(publisher, "acme-core", "1.0.0", file, []byte("changed"), ""); code != 409 {
		t.Fatalf("re-upload: %d", code)
	}
	code, body := w.get("/pypi/simple/acme-core/", "Accept", pypiJSON)
	var doc pypiDoc
	json.Unmarshal([]byte(body), &doc)
	if code != 200 || len(doc.Files) != 1 || doc.Files[0].Hashes["sha256"] != hexsum(wheel) || doc.Files[0].RequiresPy != ">=3.9" {
		t.Fatalf("private index: %d %s", code, body)
	}
	if code, got := w.get("/pypi/files/acme-core/" + file); code != 200 || got != string(wheel) {
		t.Fatalf("private file: %d", code)
	}
	if code, html := w.get("/pypi/simple/acme-core/", "Accept", "text/html"); code != 200 || !strings.Contains(html, file) {
		t.Fatalf("private html index: %d", code)
	}
	if n := w.upstream.Load(); n != 0 {
		t.Fatalf("private package reached upstream %d times", n)
	}
}

func TestMetadataGzipAndRevalidation(t *testing.T) {
	w := newWorld(t)
	versions := map[string]string{}
	for i := range 40 {
		versions[fmt.Sprintf("1.0.%d", i)] = oldTime
	}
	w.addNPM("big", "1.0.39", versions)
	client := &http.Client{Transport: &http.Transport{DisableCompression: true}}
	req, _ := http.NewRequest("GET", w.front.URL+"/npm/big", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.Header.Get("Content-Encoding") != "gzip" || !strings.Contains(resp.Header.Get("Vary"), "Accept-Encoding") {
		t.Fatalf("no gzip: %v", resp.Header)
	}
	zr, err := gzip.NewReader(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.NewDecoder(zr).Decode(&doc); err != nil {
		t.Fatal(err)
	}
	if doc["name"] != "big" {
		t.Fatalf("doc: %v", doc["name"])
	}
	req, _ = http.NewRequest("GET", w.front.URL+"/npm/big", nil)
	req.Header.Set("If-None-Match", resp.Header.Get("ETag"))
	r2, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	r2.Body.Close()
	if r2.StatusCode != 304 {
		t.Fatalf("revalidation: %d", r2.StatusCode)
	}
}

func TestAuditRemovesPrivateNames(t *testing.T) {
	w := newWorld(t)
	var got string
	up := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = string(b)
		io.WriteString(rw, `{"lodash":[{"id":1}]}`)
	}))
	defer up.Close()
	w.s.cfg.NPMUpstream = up.URL
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	io.WriteString(zw, `{"lodash":["4.17.15"],"@acme/secret":["1.0.0"],"acme-core":["2.0.0"]}`)
	zw.Close()
	req, _ := http.NewRequest("POST", w.front.URL+"/npm/-/npm/v1/security/advisories/bulk", &gz)
	req.Header.Set("Content-Encoding", "gzip")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(body), "lodash") {
		t.Fatalf("audit: %d %s", resp.StatusCode, body)
	}
	if strings.Contains(got, "acme") || !strings.Contains(got, "lodash") {
		t.Fatalf("forwarded body: %s", got)
	}
}

func TestOpsEndpoints(t *testing.T) {
	w := newWorld(t)
	w.addNPM("demo", "1.0.0", map[string]string{"1.0.0": oldTime})
	w.get("/npm/demo/-/demo-1.0.0.tgz")
	if code, _ := w.get("/healthz"); code != 200 {
		t.Fatal("healthz")
	}
	if code, _ := w.get("/readyz"); code != 200 {
		t.Fatal("readyz")
	}
	if code, _ := w.get("/metrics"); code != 404 {
		t.Fatalf("metrics with no token configured: %d", code)
	}
	w.s.cfg.MetricsToken = "metrics-token-0123456789"
	if code, _ := w.get("/metrics"); code != 404 {
		t.Fatalf("metrics without the token: %d", code)
	}
	code, body := w.get("/metrics", "Authorization", "Bearer metrics-token-0123456789")
	if code != 200 || !strings.Contains(body, `pratique_events_total{action="cleared"} 1`) || !strings.Contains(body, "pratique_artifacts 1") {
		t.Fatalf("metrics: %d\n%s", code, body)
	}
	// Webhooks fire when an incident opens.
	hooks := make(chan string, 1)
	hook := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		hooks <- string(b)
	}))
	defer hook.Close()
	w.s.cfg.WebhookURL = hook.URL
	w.osv["demo"] = `{"vulns":[{"id":"MAL-7","affected":[{"package":{"name":"demo","ecosystem":"npm"},"versions":["1.0.0"]}]}]}`
	if err := w.s.recheck(t.Context()); err != nil {
		t.Fatal(err)
	}
	select {
	case b := <-hooks:
		if !strings.Contains(b, "demo@1.0.0") || !strings.Contains(b, "/incidents") {
			t.Fatalf("webhook: %s", b)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no incident webhook")
	}
}

func TestBackupRestores(t *testing.T) {
	if os.Getenv(testDatabaseEnv) != "" || os.Getenv(testS3Env) != "" {
		t.Skip("backup only handles SQLite and local disk; other backends use their own tools")
	}
	w := newWorld(t)
	w.addNPM("demo", "1.0.0", map[string]string{"1.0.0": oldTime})
	w.get("/npm/demo/-/demo-1.0.0.tgz")
	t.Setenv("PRATIQUE_DATA", w.s.cfg.DataDir)
	dst := filepath.Join(t.TempDir(), "backup")
	if err := runBackup([]string{dst}); err != nil {
		t.Fatal(err)
	}
	if err := runBackup([]string{dst}); err != nil {
		t.Fatalf("second backup: %v", err)
	}
	cfg := w.s.cfg
	cfg.DataDir = dst
	restored, err := newServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.db.Close()
	var sum string
	if err := restored.db.QueryRow(`SELECT sha256 FROM artifacts WHERE name='demo'`).Scan(&sum); err != nil {
		t.Fatal(err)
	}
	rc, _, err := restored.store.Open(t.Context(), sum)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	b, _ := io.ReadAll(rc)
	if string(b) != "tarball demo1.0.0" {
		t.Fatalf("restored blob: %q", b)
	}
}

func TestMigratesExistingDatabase(t *testing.T) {
	if os.Getenv(testDatabaseEnv) != "" {
		t.Skip("exercises SQLite's upgrade path")
	}
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := openDB(path) // brings it fully up to date, then rewinds to the M1 shape
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	old := filepath.Join(t.TempDir(), "m1.db")
	migrationsSaved := migrations
	migrations = migrations[:1]
	db, err = openDB(old)
	migrations = migrationsSaved
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO overrides (eco, name, version, action, reason, actor, created_at) VALUES ('npm','x','*','allow','kept','admin',1)`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	db, err = openDB(old)
	if err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	defer db.Close()
	var reason string
	var expires any
	if err := db.QueryRow(`SELECT reason, expires_at FROM overrides`).Scan(&reason, &expires); err != nil || reason != "kept" || expires != nil {
		t.Fatalf("existing data: %q %v %v", reason, expires, err)
	}
	if _, err := db.Exec(`SELECT count(*) FROM tokens`); err != nil {
		t.Fatal(err)
	}
}

func TestLockcheck(t *testing.T) {
	const host = "pratique.example.com"
	cases := []struct {
		file, content string
		want          []string
	}{
		{"package-lock.json", `{"packages":{"node_modules/a":{"resolved":"https://pratique.example.com/npm/a/-/a-1.0.0.tgz"},
			"node_modules/b":{"resolved":"https://registry.npmjs.org/b/-/b-1.0.0.tgz"},
			"node_modules/c":{"resolved":"git+ssh://git@github.com/x/c.git#abc"},
			"node_modules/d":{"resolved":"file:../d"}}}`,
			[]string{"registry.npmjs.org", "git+ssh://REDACTED@github.com"}},
		{"yarn.lock", "a@1:\n  version \"1\"\n  resolved \"https://registry.yarnpkg.com/a/-/a-1.tgz#abc\"\n", []string{"registry.yarnpkg.com"}},
		{"pnpm-lock.yaml", "  a@1:\n    resolution: {tarball: https://evil.example/a.tgz}\n  b@1:\n    resolution: {integrity: sha512-x}\n", []string{"evil.example"}},
		{"uv.lock", "source = { registry = \"https://pypi.org/simple\" }\nwheels = [{ url = \"https://files.pythonhosted.org/a.whl\", hash = \"x\" }]\nsource = { git = \"https://github.com/x/y\" }\nsource = { registry = \"https://pratique.example.com/pypi/simple/\" }\n",
			[]string{"pypi.org", "files.pythonhosted.org", "github.com"}},
		{"poetry.lock", "[package.source]\nurl = \"https://evil.example/simple\"\n", []string{"evil.example"}},
		{"requirements.txt", "# a comment with https://ignored.example\n--index-url https://user:secret@pypi.org/simple\n--extra-index-url https://evil.example/simple\nflask==3.0\nfoo @ https://evil.example/foo.whl\ngit+https://github.com/x/y\n-i https://pratique.example.com/pypi/simple/\n",
			[]string{"REDACTED@pypi.org", "evil.example", "evil.example/foo.whl", "github.com/x/y"}},
	}
	for _, c := range cases {
		t.Run(c.file, func(t *testing.T) {
			got, err := lockfile.Scan(strings.NewReader(c.content), c.file, host)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(c.want) {
				t.Fatalf("got %+v, want %d findings", got, len(c.want))
			}
			for i, w := range c.want {
				if !strings.Contains(got[i].Source, w) {
					t.Errorf("finding %d = %q, want %q", i, got[i].Source, w)
				}
				if strings.Contains(got[i].Source, "secret") {
					t.Errorf("credentials leaked: %s", got[i].Source)
				}
			}
		})
	}

	dir := t.TempDir()
	write := func(p, content string) {
		t.Helper()
		full := filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	reg := "--registry=https://" + host
	if err := runLockcheck([]string{reg, dir}); err == nil {
		t.Fatal("an empty directory checked nothing, and must not pass")
	}
	write("node_modules/x/package-lock.json", `"resolved":"https://evil.example/x.tgz"`)
	write("package-lock.json", `"resolved":"https://pratique.example.com/npm/a.tgz"`)
	if err := runLockcheck([]string{reg, dir}); err != nil {
		t.Fatalf("clean tree, skipping node_modules: %v", err)
	}
	write("app/requirements.txt", "--extra-index-url https://pypi.org/simple\n")
	if err := runLockcheck([]string{reg, dir}); err == nil {
		t.Fatal("a bypass passed")
	}
}
