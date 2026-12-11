package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func (w *world) deviceCall(path, token string, form url.Values) (int, map[string]any) {
	w.t.Helper()
	req, _ := http.NewRequest("POST", w.front.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		w.t.Fatal(err)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func (w *world) deviceStart() (device, user string) {
	w.t.Helper()
	code, out := w.deviceCall("/connect/device/start", "", url.Values{"name": {"laptop <b>"}})
	if code != 200 {
		w.t.Fatalf("start: %d %v", code, out)
	}
	return out["device_code"].(string), out["user_code"].(string)
}

func (w *world) devicePoll(device string) (int, map[string]any) {
	return w.deviceCall("/connect/device/token", "", url.Values{"device_code": {device}})
}

func TestDeviceSignIn(t *testing.T) {
	w := newWorld(t)
	w.s.cfg.Allowed = []string{"@acme.test"}
	device, user := w.deviceStart()
	if _, out := w.devicePoll(device); out["error"] != "authorization_pending" {
		t.Fatalf("before approval: %v", out)
	}
	dev := w.sessionFor("dev@acme.test")
	// Looking at the code mints nothing; only the approve button does.
	if code, page := w.page(dev, "/connect/device"); code != 200 || !strings.Contains(page, "Code shown in your terminal") {
		t.Fatalf("device page: %d", code)
	}
	code, page, _ := w.form(dev, "/connect/device", url.Values{"code": {strings.ToLower(strings.ReplaceAll(user, "-", ""))}})
	if code != 200 || !strings.Contains(page, "laptop b") || strings.Contains(page, "<b>") {
		t.Fatalf("check: %d, should name the device without markup", code)
	}
	if _, out := w.devicePoll(device); out["error"] != "authorization_pending" {
		t.Fatalf("checking the code must not approve it: %v", out)
	}
	if code, page, _ := w.form(dev, "/connect/device/decide", url.Values{"code": {user}, "decision": {"approve"}}); code != 200 || !strings.Contains(page, "Device signed in") {
		t.Fatalf("approve: %d", code)
	}
	code, out := w.devicePoll(device)
	tok, _ := out["token"].(string)
	if code != 200 || !strings.HasPrefix(tok, "prq_") {
		t.Fatalf("token: %d %v", code, out)
	}
	if _, again := w.devicePoll(device); again["error"] != "expired_token" {
		t.Fatalf("a code must work once: %v", again)
	}
	var publish, bot bool
	var exp int64
	if err := w.s.db.QueryRow(`SELECT publish, bot, expires_at FROM tokens WHERE hash=?`, hashSecret(tok)).Scan(&publish, &bot, &exp); err != nil {
		t.Fatal(err)
	}
	if publish || bot || exp != clock.Add(deviceTokenTTL).Unix() {
		t.Fatalf("a device token is a plain personal token for 90 days: publish %t bot %t expires %d", publish, bot, exp)
	}
	req, _ := http.NewRequest("GET", w.front.URL+"/connect/device/whoami", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var who map[string]any
	json.NewDecoder(resp.Body).Decode(&who)
	resp.Body.Close()
	if who["actor"] != "dev@acme.test (connect: laptop b)" {
		t.Fatalf("whoami: %v", who)
	}
	if code, _ := w.deviceCall("/connect/device/revoke", tok, nil); code != 204 {
		t.Fatalf("revoke: %d", code)
	}
	if code, _ := w.deviceCall("/connect/device/revoke", tok, nil); code != 404 {
		t.Fatalf("second revoke: %d", code)
	}
}

func TestDeviceSignInRefusals(t *testing.T) {
	w := newWorld(t)
	w.s.cfg.Allowed = []string{"@acme.test"}
	dev := w.sessionFor("dev@acme.test")
	if code, _, _ := w.form(dev, "/connect/device", url.Values{"code": {"BBBB-BBBB"}}); code != 404 {
		t.Fatalf("unknown code: %d", code)
	}
	device, user := w.deviceStart()
	w.form(dev, "/connect/device/decide", url.Values{"code": {user}, "decision": {"deny"}})
	if _, out := w.devicePoll(device); out["error"] != "expired_token" {
		t.Fatalf("refused code: %v", out)
	}
	device, user = w.deviceStart()
	w.s.now = func() time.Time { return clock.Add(deviceCodeTTL + time.Second) }
	if code, _, _ := w.form(dev, "/connect/device/decide", url.Values{"code": {user}, "decision": {"approve"}}); code != 404 {
		t.Fatalf("approving an expired code: %d", code)
	}
	if _, out := w.devicePoll(device); out["error"] != "expired_token" {
		t.Fatalf("expired code: %v", out)
	}
	if _, out := w.devicePoll("not-a-code"); out["error"] != "expired_token" {
		t.Fatalf("made-up code: %v", out)
	}
	// Approving takes a signed-in person.
	if code, _, _ := w.form(w.browser(), "/connect/device/decide", url.Values{"code": {user}, "decision": {"approve"}}); code != 401 {
		t.Fatalf("anonymous approve: %d", code)
	}
	// A bot token can't be revoked through the device route.
	bot := w.mintToken(w.adminBrowser(), url.Values{"name": {"ci"}, "kind": {"bot"}, "expires_days": {"30"}})
	if code, _ := w.deviceCall("/connect/device/revoke", bot, nil); code != 404 {
		t.Fatalf("bot revoke: %d", code)
	}
}

func TestDeviceDownloads(t *testing.T) {
	w := newWorld(t)
	if code, _ := w.get("/connect/download/pratique-connect-linux-amd64"); code != 404 {
		t.Fatalf("no builds configured: %d", code)
	}
	w.s.cfg.ClientsDir = t.TempDir()
	os.WriteFile(filepath.Join(w.s.cfg.ClientsDir, "pratique-connect-linux-amd64"), []byte("binary"), 0o644)
	os.WriteFile(filepath.Join(w.s.cfg.ClientsDir, "secret"), []byte("no"), 0o644)
	if code, body := w.get("/connect/download/pratique-connect-linux-amd64"); code != 200 || body != "binary" {
		t.Fatalf("download: %d %q", code, body)
	}
	for _, bad := range []string{"secret", "..%2Fsecret", "pratique-connect-linux-amd64.exe"} {
		if code, _ := w.get("/connect/download/" + bad); code != 404 {
			t.Fatalf("%s: %d", bad, code)
		}
	}
	if code, body := w.get("/connect/install.sh"); code != 200 || !strings.Contains(body, w.front.URL+"/connect/download/pratique-connect-$os-$arch") {
		t.Fatalf("install script: %d\n%s", code, body)
	}
}

func TestDeviceStartIsCappedPerAddress(t *testing.T) {
	w := newWorld(t)
	for i := 0; i < deviceMaxPendingPerIP; i++ {
		w.deviceStart()
	}
	if code, out := w.deviceCall("/connect/device/start", "", url.Values{"name": {"one too many"}}); code != 429 || out["error"] != "slow_down" {
		t.Fatalf("over the cap: %d %v", code, out)
	}
}

// SCIM removal ends an approved device code too: a poll after it must not give a token.
func TestDeviceCodeEndsWhenSCIMRemovesThePerson(t *testing.T) {
	const email = "leaver@example.com"
	for _, how := range []string{"PUT", "DELETE"} {
		t.Run(how, func(t *testing.T) {
			w := newWorld(t)
			w.s.cfg.SCIMToken = testSCIMToken
			w.s.cfg.Allowed = []string{"@example.com"}
			w.s.cfg.AllowAnonymous = false
			id := w.scimUser(email)
			device, user := w.deviceStart()
			if code, _, _ := w.form(w.sessionFor(email), "/connect/device/decide", url.Values{"code": {user}, "decision": {"approve"}}); code != 200 {
				t.Fatalf("approve: %d", code)
			}
			if how == "DELETE" {
				if st, out := w.scim(http.MethodDelete, "/Users/"+id, ""); st != 204 {
					t.Fatalf("delete: %d %v", st, out)
				}
			} else if st, out := w.scim(http.MethodPut, "/Users/"+id, `{"userName":"`+email+`","active":false}`); st != 200 {
				t.Fatalf("deactivate: %d %v", st, out)
			}
			st, out := w.devicePoll(device)
			var tokens int
			w.s.db.QueryRow(`SELECT count(*) FROM tokens WHERE owner=?`, email).Scan(&tokens)
			if st != 400 || out["token"] != nil || tokens != 0 {
				t.Errorf("poll after removal: %d %v, %d tokens; want 400 and no token", st, out, tokens)
			}
		})
	}
}
