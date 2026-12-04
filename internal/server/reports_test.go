package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pratiquedev/pratique/internal/policy"
)

func TestComplianceReport(t *testing.T) {
	w := newWorld(t)
	w.addNPMSpec("reported", []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a"}, {Version: "1.0.1", Time: days(1), Publisher: "a"}})
	w.packument("reported")
	w.get("/npm/reported/-/reported-1.0.0.tgz")
	admin := w.adminBrowser()
	w.form(admin, "/overrides", url.Values{"eco": {"npm"}, "name": {"reported"}, "version": {"1.0.1"}, "action": {"allow"}, "reason": {"<b>tested by hand</b>"}, "owner": {"lead@example.com"}, "expires_days": {"0"}})
	w.form(admin, "/teams", url.Values{"name": {"prod"}})
	w.saveTeam(admin, "prod", url.Values{"quarantine": {"custom"}, "value": {"14"}, "unit": {"days"}})
	w.s.openIncident(t.Context(), "hash-changed", "npm", "reported", "1.0.0", "x")

	code, page := w.page(admin, "/reports?days=90")
	if code != http.StatusOK {
		t.Fatalf("report: %d", code)
	}
	for _, want := range []string{"last 90 days", "lead@example.com", "1 allow has no end date", "prod", "Known vulnerabilities", "A published file changed upstream", "verify-log"} {
		if !strings.Contains(page, want) {
			t.Errorf("report lacks %q", want)
		}
	}
	if strings.Contains(page, "<b>tested") {
		t.Error("a reason is free text, so it should be escaped")
	}
	code, body := w.page(admin, "/reports/compliance.json?days=365")
	if code != http.StatusOK {
		t.Fatalf("json: %d", code)
	}
	var rep complianceReport
	if err := json.Unmarshal([]byte(body), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Days != 365 || rep.Cleared != 1 || rep.OpenIncidents != 1 || rep.Forever != 1 || len(rep.Exceptions) != 1 || len(rep.Teams) != 1 || rep.AuditHead == "" || len(rep.Rules) != len(policy.RuleDefs) || len(rep.Quarantine) != 4 {
		t.Fatalf("%+v", rep)
	}
	if rep.Exceptions[0].Owner != "lead@example.com" {
		t.Fatalf("owner: %+v", rep.Exceptions[0])
	}
	if w.events("setting") == 0 {
		t.Fatal("an export belongs in the audit log")
	}
	if got := reportDays(httptest.NewRequest(http.MethodGet, "/x?days=7", nil)); got != 30 {
		t.Fatalf("an unknown period: %d", got)
	}
	w.s.cfg.Allowed = []string{"@example.com"}
	viewer := w.sessionFor("dev@example.com")
	for _, p := range []string{"/reports", "/reports/compliance.json"} {
		if code, _ := w.page(viewer, p); code != http.StatusForbidden {
			t.Errorf("a viewer read %s: %d", p, code)
		}
	}
}

func TestThreatsOnlyClaimWhatEventsProve(t *testing.T) {
	w := newWorld(t)
	at := func(d int) int64 { return clock.Add(-time.Duration(d) * 24 * time.Hour).Unix() }
	stamp := days
	event := func(ts int64, actor, name, version, file, action, rule string) {
		t.Helper()
		if _, err := w.s.db.Exec(`INSERT INTO events (ts, actor, ip, eco, name, version, file, action, rule, detail) VALUES (?,?,'','npm',?,?,?,?,?,'')`,
			ts, actor, name, version, file, action, rule); err != nil {
			t.Fatal(err)
		}
	}
	report := func(name, id, published string) {
		w.osv[name] = `{"vulns":[{"id":"` + id + `","summary":"Steals tokens","published":"` + published + `","affected":[{"package":{"name":"` + name + `","ecosystem":"npm"},"versions":["1.0.0"]}]}]}`
	}
	specs := []npmSpec{{Version: "1.0.0", Time: days(30), Publisher: "a", License: "MIT"}, {Version: "2.0.0", Time: days(20), Publisher: "a", License: "MIT"}}
	for _, name := range []string{"caught", "listed", "escaped", "undated", "clean", "othervers", "ancient"} {
		w.addNPMSpec(name, specs)
	}

	// Requested while held, two days before the report.
	report("caught", "MAL-caught", stamp(8))
	event(at(10), "ci-web", "caught", "1.0.0", "caught-1.0.0.tgz", "held", "quarantine")
	event(at(9), "ci-web", "caught", "1.0.0", "caught-1.0.0.tgz", "held", "quarantine")
	event(at(9), "alice", "caught", "1.0.0", "caught-1.0.0.tgz", "held", "quarantine")
	// Only hidden from a listing, and already reported: no margin, and nobody requested it.
	report("listed", "MAL-listed", stamp(400))
	event(at(5), "ci-api", "listed", "1.0.0", "", "refused", "malware")
	// Held at first, then downloaded anyway, so it was not stopped.
	report("escaped", "MAL-escaped", stamp(3))
	event(at(6), "ci-web", "escaped", "1.0.0", "escaped-1.0.0.tgz", "held", "quarantine")
	event(at(4), "ci-web", "escaped", "1.0.0", "escaped-1.0.0.tgz", "cleared", "age")
	// A report with no date can't support a margin.
	report("undated", "MAL-undated", "")
	event(at(3), "bob", "undated", "1.0.0", "undated-1.0.0.tgz", "refused", "malware")
	// Blocked with no report, a report on a different version, and blocked outside the window.
	event(at(3), "ci-web", "clean", "1.0.0", "clean-1.0.0.tgz", "held", "quarantine")
	report("othervers", "MAL-other", stamp(1))
	event(at(3), "ci-web", "othervers", "2.0.0", "othervers-2.0.0.tgz", "held", "quarantine")
	report("ancient", "MAL-ancient", stamp(200))
	event(at(300), "ci-web", "ancient", "1.0.0", "ancient-1.0.0.tgz", "held", "quarantine")
	w.s.openIncident(context.Background(), "malware-after-pull", "npm", "escaped", "1.0.0", "MAL-escaped: cached")

	rep, err := w.s.threats(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, row := range rep.Rows {
		got = append(got, row.Name)
	}
	if want := []string{"undated", "listed", "caught"}; !slices.Equal(got, want) {
		t.Fatalf("stopped releases, newest first: got %v, want %v", got, want)
	}
	if rep.Before != 1 || rep.Requested != 2 || rep.Reached != 1 || rep.Checked != 6 || rep.Unchecked != 0 {
		t.Fatalf("%+v", rep)
	}
	byName := map[string]threatRow{}
	for _, row := range rep.Rows {
		byName[row.Name] = row
	}
	if r := byName["caught"]; r.Margin != "2 days" || !r.Requested || r.How != "Quarantine" || !r.ReportLink {
		t.Fatalf("caught: %+v", r)
	}
	if r := byName["listed"]; r.Margin != "" || r.Requested || r.How != "Known malware" {
		t.Fatalf("listed: %+v", r)
	}
	if r := byName["undated"]; r.Margin != "" || !r.Reported.IsZero() {
		t.Fatalf("undated: %+v", r)
	}
	if len(rep.Actors) == 0 || rep.Actors[0].Label != "ci-web" || rep.Actors[0].N != 2 {
		t.Fatalf("actors: %+v", rep.Actors)
	}
	// caught was released 30 days ago and reported 8 days ago, so 22 days old at the report. listed was
	// reported before its release date here, so it can't say anything about quarantine.
	if rep.DatedRelease != 1 || rep.Quarantines[3].N != 0 || rep.Quarantines[4].N != 1 {
		t.Fatalf("quarantines: %d %+v", rep.DatedRelease, rep.Quarantines)
	}

	_, page := w.page(w.adminBrowser(), "/threats")
	for _, want := range []string{"Threats stopped", `href="https://osv.dev/vulnerability/MAL-caught"`, "2 days early", "Hidden from a listing", "Already reported", "1 of 1"} {
		if !strings.Contains(page, want) {
			t.Fatalf("missing %q: %s", want, page)
		}
	}
	for _, bad := range []string{"MAL-escaped", "MAL-ancient", "MAL-other"} {
		if strings.Contains(page, bad) {
			t.Fatalf("should not list %q", bad)
		}
	}
	// With no date, the page can't say the report came first.
	if !strings.Contains(page, `data-label="Margin"><span class="muted">Unknown</span>`) {
		t.Fatalf("an undated report's margin should be unknown: %s", page)
	}
}

func TestThreatsEmptyStateDoesNotClaimSafety(t *testing.T) {
	w := newWorld(t)
	_, page := w.page(w.adminBrowser(), "/threats")
	if !strings.Contains(page, "hasn't blocked anything") {
		t.Fatalf("nothing blocked: %s", page)
	}
	w.addNPMSpec("clean", []npmSpec{{Version: "1.0.0", Time: days(30), Publisher: "a", License: "MIT"}})
	if _, err := w.s.db.Exec(`INSERT INTO events (ts, actor, ip, eco, name, version, file, action, rule, detail) VALUES (?,'a','','npm','clean','1.0.0','f.tgz','held','quarantine','')`, clock.Add(-24*time.Hour).Unix()); err != nil {
		t.Fatal(err)
	}
	_, page = w.page(w.adminBrowser(), "/threats")
	if !strings.Contains(page, "None of the 1 release") || !strings.Contains(page, "proof they were safe") {
		t.Fatalf("blocked but unreported: %s", page)
	}
}

func TestComplianceReportSaysWhenAListIsCut(t *testing.T) {
	w := newWorld(t)
	admin := w.adminBrowser()
	if _, page := w.page(admin, "/reports"); strings.Contains(page, "Only the newest") {
		t.Fatal("a complete report claimed to be cut")
	}
	for i := range maxReportIncidents + 1 {
		if _, err := w.s.db.Exec(`INSERT INTO incidents (ts, kind, eco, name, version, detail) VALUES (?,?,?,?,?,?)`, clock.Unix(), "malware-after-pull", "npm", fmt.Sprintf("p%d", i), "1.0.0", "x"); err != nil {
			t.Fatal(err)
		}
	}
	rep, err := w.s.buildReport(t.Context(), 30)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.IncidentsTruncated || len(rep.Incidents) != maxReportIncidents {
		t.Fatalf("truncated=%v with %d incidents", rep.IncidentsTruncated, len(rep.Incidents))
	}
	if _, page := w.page(admin, "/reports"); !strings.Contains(page, "Only the newest 1000 incidents") {
		t.Fatal("the page didn't say the list was cut")
	}
	_, body := w.page(admin, "/reports/compliance.json")
	var got struct {
		Truncated bool `json:"incidents_truncated"`
	}
	if err := json.Unmarshal([]byte(body), &got); err != nil || !got.Truncated {
		t.Fatalf("the JSON didn't say the list was cut: %v", err)
	}
}
