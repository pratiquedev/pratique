package server

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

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

func TestPendingRequestsAreCapped(t *testing.T) {
	w := newWorld(t)
	w.s.cfg.Allowed = []string{"@example.com"}
	viewer := w.sessionFor("dev@example.com")
	send := func(i int) int {
		code, _, _ := w.form(viewer, "/requests", url.Values{"eco": {"npm"}, "name": {"demo"}, "version": {fmt.Sprintf("1.0.%d", i)}, "reason": {"needed"}})
		return code
	}
	for i := range maxPendingRequests {
		if got := send(i); got != 303 {
			t.Fatalf("request %d: %d", i, got)
		}
	}
	if got := send(maxPendingRequests); got != 429 {
		t.Fatalf("over the cap: %d", got)
	}
}

// An approver sees the decision and who already has the version, the allow covers the rest of a
// quarantine, and whoever asked hears the outcome.
func TestRequestsCarryTheirContext(t *testing.T) {
	w := newWorld(t)
	got := w.webhookCapture()
	w.addNPMSpec("waits", []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a", License: "MIT"}, {Version: "1.1.0", Time: days(1), Publisher: "a", License: "MIT"}})
	w.s.cfg.Allowed = []string{"@example.com"}
	dev := w.sessionFor("dev@example.com")
	w.form(dev, "/requests", url.Values{"eco": {"npm"}, "name": {"waits"}, "version": {"1.1.0"}, "reason": {"needed"}})
	<-got // the request itself
	admin := w.adminBrowser()
	_, page := w.page(admin, "/requests")
	for _, want := range []string{"Decision now", "In quarantine until", "No client has it yet", `<option value="7" selected>`, `formaction="/requests/1/deny"`} {
		if !strings.Contains(page, want) {
			t.Fatalf("the request card lacks %q", want)
		}
	}
	if code, _, _ := w.form(admin, "/requests/1/approve", url.Values{"expires_days": {"7"}, "note": {"until it clears"}}); code >= 400 {
		t.Fatalf("approve: %d", code)
	}
	select {
	case m := <-got:
		if !strings.Contains(m, "approved") || !strings.Contains(m, "until it clears") {
			t.Fatalf("the webhook should say so: %s", m)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no webhook for the decision")
	}
	_, page = w.page(dev, "/packages/npm/waits?version=1.1.0")
	if !strings.Contains(page, "Request approved") || !strings.Contains(page, "until it clears") {
		t.Fatal("whoever asked should see the outcome on the version")
	}
}

// An incident quotes the report, names where downloads came from, and keeps what was done about it.
func TestIncidentsCarryWhatResponseNeeds(t *testing.T) {
	w := newWorld(t)
	w.addNPMSpec("tainted", []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a", License: "MIT"}})
	if code, _ := w.get("/npm/tainted/-/tainted-1.0.0.tgz"); code != 200 {
		t.Fatal(code)
	}
	w.osv["tainted"] = `{"vulns":[{"id":"MAL-42","summary":"Steals tokens","affected":[{"package":{"name":"tainted","ecosystem":"npm"},"versions":["1.0.0"]}]}]}`
	if err := w.s.recheck(t.Context()); err != nil {
		t.Fatal(err)
	}
	admin := w.adminBrowser()
	_, page := w.page(admin, "/incidents")
	for _, want := range []string{"MAL-42", "Steals tokens", "https://osv.dev/vulnerability/MAL-42", "from 127.0.0.1", "Every event for it", "No project lockfile or build record"} {
		if !strings.Contains(page, want) {
			t.Fatalf("the incident lacks %q", want)
		}
	}
	if code, _, _ := w.form(admin, "/incidents/1/resolve", url.Values{"note": {"Rotated the CI token"}}); code >= 400 {
		t.Fatalf("resolve: %d", code)
	}
	if _, page := w.page(admin, "/incidents"); !strings.Contains(page, "Rotated the CI token") || !strings.Contains(page, "Resolved by admin") {
		t.Fatal("the resolution should be kept")
	}
}
