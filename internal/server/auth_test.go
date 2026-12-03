package server

import (
	"bytes"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestAuthAndUI(t *testing.T) {
	w := newWorld(t)
	w.addNPM("demo", "2.0.0", map[string]string{"1.0.0": oldTime, "2.0.0": newTime})
	w.packument("demo")
	w.get("/npm/demo/-/demo-1.0.0.tgz")

	admin := func(method, path string, form url.Values, hdr ...string) (int, string) {
		req, _ := http.NewRequest(method, w.front.URL+path, strings.NewReader(form.Encode()))
		req.SetBasicAuth("x", w.s.cfg.AdminToken)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	for _, p := range []string{"/", "/packages", "/packages/npm/demo", "/activity", "/activity?status=held", "/activity?status=admin", "/incidents", "/requests", "/tokens", "/settings", "/connect"} {
		if code, body := admin("GET", p, nil); code != 200 {
			t.Fatalf("%s: %d\n%s", p, code, body)
		}
	}
	if code, _ := w.get("/assets/style.css"); code != 200 {
		t.Fatalf("login page styles must load before sign-in: %d", code)
	}
	if code, _ := w.get("/login"); code != 200 {
		t.Fatalf("login page: %d", code)
	}
	form := url.Values{"eco": {"npm"}, "name": {"demo"}, "version": {"2.0.0"}, "action": {"allow"}, "reason": {"urgent fix"}}
	if code, _ := admin("POST", "/overrides", form, "Sec-Fetch-Site", "cross-site"); code != 403 {
		t.Fatalf("cross-site POST: %d", code)
	}
	form.Del("reason")
	if code, _ := admin("POST", "/overrides", form); code != 400 {
		t.Fatalf("missing reason: %d", code)
	}
	form.Set("reason", "urgent fix")
	if code, _ := admin("POST", "/overrides", form); code != 303 {
		t.Fatalf("set override: %d", code)
	}
	if code, _ := w.get("/npm/demo/-/demo-2.0.0.tgz"); code != 200 {
		t.Fatalf("override not applied: %d", code)
	}

	w.s.cfg.AllowAnonymous = false
	w.s.cfg.ClientTokens = map[string]string{"ci": "ci-token-0123456789"}
	if code, _ := w.get("/npm/demo"); code != 401 {
		t.Fatalf("no client token: %d", code)
	}
	if code, _ := w.get("/npm/demo", "Authorization", "Bearer ci-token-0123456789"); code != 200 {
		t.Fatalf("client token: %d", code)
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

func TestSafeNext(t *testing.T) {
	for in, want := range map[string]string{
		"/settings": "/settings", "/packages/npm/x?a=1": "/packages/npm/x?a=1", "": "/",
		"//evil.example": "/", "/\\evil.example": "/", "https://evil.example": "/", "evil.example": "/",
		"/\t/evil.example": "/", "/\n/evil.example": "/", "\t//evil.example": "/", "javascript:alert(1)": "/",
	} {
		if got := safeNext(in); got != want {
			t.Errorf("safeNext(%q) = %q", in, got)
		}
	}
}

// A browser keeps resending Basic credentials it saved for this address, which must not lock the
// person out of the login page or break the session they get from it.
func TestStaleBrowserCredentials(t *testing.T) {
	w := newWorld(t)
	get := func(c *http.Client, path, accept string) *http.Response {
		t.Helper()
		req, _ := http.NewRequest("GET", w.front.URL+path, nil)
		req.SetBasicAuth("x", "an-old-password-from-before")
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp
	}
	const html = "text/html,application/xhtml+xml"
	c := w.browser()
	if r := get(c, "/", html); r.StatusCode != 303 || !strings.HasPrefix(r.Header.Get("Location"), "/login") {
		t.Fatalf("browser: %d %s", r.StatusCode, r.Header.Get("Location"))
	}
	if r := get(c, "/login", html); r.StatusCode != 200 {
		t.Fatalf("login page: %d", r.StatusCode)
	}
	if r := get(c, "/", "application/json"); r.StatusCode != 401 {
		t.Fatalf("a script with a wrong token must get a 401: %d", r.StatusCode)
	}
	if code, _, _ := w.form(c, "/login", url.Values{"token": {w.s.cfg.AdminToken}}); code != 303 {
		t.Fatalf("sign in: %d", code)
	}
	if r := get(c, "/", html); r.StatusCode != 200 {
		t.Fatalf("signed in with stale credentials still being sent: %d", r.StatusCode)
	}
	if r := get(c, "/login", html); r.StatusCode != 303 {
		t.Fatalf("a signed-in visit to the login page should move on: %d", r.StatusCode)
	}
	// Admin rights never come from a wrong token: this session has them only because it signed in.
	w.s.cfg.Allowed = []string{"@example.com"}
	viewer := w.sessionFor("dev@example.com")
	req, _ := http.NewRequest("POST", w.front.URL+"/settings/quarantine", strings.NewReader(url.Values{"eco": {"npm"}, "value": {"1"}, "unit": {"days"}}.Encode()))
	req.SetBasicAuth("x", "an-old-password-from-before")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := viewer.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("a viewer with a stale header: %d", resp.StatusCode)
	}
}

func TestLoginBodyIsLimited(t *testing.T) {
	w := newWorld(t)
	post := func(pad int) int {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		mw.WriteField("token", w.s.cfg.AdminToken)
		part, _ := mw.CreateFormFile("x", "x")
		part.Write(make([]byte, pad))
		mw.Close()
		req, _ := http.NewRequest("POST", w.front.URL+"/login", &buf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	// The right token proves the small one was read, and that the large one's parsing was cut off.
	if got := post(1000); got != 303 {
		t.Fatalf("small form: %d", got)
	}
	if got := post(2 * maxFormBytes); got != 401 {
		t.Fatalf("large form: %d", got)
	}
}

func TestSlowBodiesAreCutOffButSlowHandlersArent(t *testing.T) {
	old := bodyTimeout
	bodyTimeout = 200 * time.Millisecond
	defer func() { bodyTimeout = old }()
	var cancelled atomic.Bool
	srv := httptest.NewServer(limitBodies(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.ReadAll(r.Body); err != nil {
			http.Error(w, "slow", http.StatusRequestTimeout)
			return
		}
		time.Sleep(3 * bodyTimeout)
		cancelled.Store(r.Context().Err() != nil)
		io.WriteString(w, "done")
	})))
	defer srv.Close()

	// A body that never finishes.
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\nx")
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	reply := make([]byte, 64)
	n, err := conn.Read(reply)
	if err != nil || !strings.Contains(string(reply[:n]), "408") {
		t.Fatalf("slow body: %q %v", reply[:n], err)
	}

	// A complete body whose handler takes longer than the limit, and one with no body at all.
	for _, send := range []func() (*http.Response, error){
		func() (*http.Response, error) {
			return http.Post(srv.URL+"/login", "text/plain", strings.NewReader("ok"))
		},
		func() (*http.Response, error) { return http.Get(srv.URL + "/npm/x") },
	} {
		resp, err := send()
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(body) != "done" || cancelled.Load() {
			t.Fatalf("slow handler: %q, cancelled %v", body, cancelled.Load())
		}
	}
}

func TestAnonymousAccessOnlyWhenTrulyLocal(t *testing.T) {
	for _, c := range []struct {
		publicURL, trustProxy string
		want                  bool
	}{
		{"", "", true},
		{"http://localhost:8484", "", true},
		{"https://pratique.example.com", "", false},
		{"", "true", false},
		{"https://pratique.example.com", "true", false},
	} {
		cleanConfigEnv(t)
		t.Setenv("PRATIQUE_LISTEN", "127.0.0.1:8484")
		t.Setenv("PRATIQUE_PUBLIC_URL", c.publicURL)
		t.Setenv("PRATIQUE_TRUST_PROXY", c.trustProxy)
		cfg, err := configFromEnv()
		if err != nil {
			t.Fatal(err)
		}
		if cfg.AllowAnonymous != c.want {
			t.Errorf("%+v: anonymous is %v", c, cfg.AllowAnonymous)
		}
	}
}

func TestLoginLimitCoversTheAuthorizationHeader(t *testing.T) {
	w := newWorld(t)
	for range maxLoginFails {
		if code, _ := w.get("/settings", "Authorization", "Bearer guess-guess-guess-guess", "Accept", "application/json"); code != 401 {
			t.Fatal(code)
		}
	}
	if code, _ := w.get("/settings", "Authorization", "Bearer "+w.s.cfg.AdminToken); code != 401 {
		t.Fatalf("limit not applied: %d", code)
	}
	w.advance(loginFailWindow + time.Second)
	if code, _ := w.get("/settings", "Authorization", "Bearer "+w.s.cfg.AdminToken); code != 200 {
		t.Fatalf("after the window: %d", code)
	}
}

// A proxy can add its own X-Forwarded-For line instead of extending the client's one.
func TestClientIPReadsEveryForwardedLine(t *testing.T) {
	w := newWorld(t)
	w.s.cfg.TrustProxy = true
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Add("X-Forwarded-For", "203.0.113.7")
	r.Header.Add("X-Forwarded-For", "198.51.100.2")
	if got := w.s.clientIP(r); got != "198.51.100.2" {
		t.Fatalf("got %s", got)
	}
}

// A former admin's personal tokens lose publish access when they sign in. Bot tokens keep it.
func TestSignInRemovesPublishFromFormerAdmins(t *testing.T) {
	w := newWorld(t)
	w.s.cfg.Allowed = []string{"@example.com"}
	for i, bot := range []int{0, 1} {
		if _, err := w.s.db.Exec(`INSERT INTO tokens (hash, name, owner, publish, bot, created_at) VALUES (?,?,?,?,?,0)`, fmt.Sprint("h", i), fmt.Sprint("t", i), "bob@example.com", true, bot); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.s.startSessionAs(t.Context(), httptest.NewRecorder(), "bob@example.com", false); err != nil {
		t.Fatal(err)
	}
	var personal, bot bool
	w.s.db.QueryRow(`SELECT publish FROM tokens WHERE bot=0`).Scan(&personal)
	w.s.db.QueryRow(`SELECT publish FROM tokens WHERE bot=1`).Scan(&bot)
	if personal || !bot {
		t.Fatalf("personal can publish %t, bot can publish %t", personal, bot)
	}
}

// A personal publish token must expire within 90 days.
func TestPersonalPublishTokensExpire(t *testing.T) {
	w := newWorld(t)
	if code, _, _ := w.form(w.adminBrowser(), "/tokens", url.Values{"name": {"laptop"}, "publish": {"on"}, "expires_days": {"0"}}); code != 400 {
		t.Fatalf("a publish token that never expires: %d", code)
	}
	w.mintToken(w.adminBrowser(), url.Values{"name": {"laptop"}, "publish": {"on"}, "expires_days": {"90"}})
	w.mintToken(w.adminBrowser(), url.Values{"name": {"ci"}, "kind": {"bot"}, "publish": {"on"}, "expires_days": {"0"}})
}
