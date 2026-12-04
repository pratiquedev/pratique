package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/pratiquedev/pratique/internal/policy"
)

func TestTeamsChangeWhatTheirTokensGet(t *testing.T) {
	w := newWorld(t)
	w.addNPMSpec("shared", []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a"}, {Version: "1.0.1", Time: days(10), Publisher: "a"}, {Version: "2.0.0", Time: days(1), Publisher: "a"}})
	admin := w.adminBrowser()
	w.form(admin, "/teams", url.Values{"name": {"prod ci"}})
	w.form(admin, "/teams", url.Values{"name": {"sandbox"}})
	if code := w.saveTeam(admin, "prod ci", url.Values{"quarantine": {"custom"}, "value": {"14"}, "unit": {"days"}}); code >= 400 {
		t.Fatalf("save: %d", code)
	}
	w.saveTeam(admin, "sandbox", url.Values{"quarantine": {"custom"}, "value": {"0"}, "unit": {"days"}})
	token := func(name, team string) string {
		tok, err := w.s.createToken(t.Context(), "dev@example.com", name, tokenOptions{Bot: true, Team: team}, 0)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	plain, prod, sandbox := token("plain", ""), token("prod", "prod ci"), token("box", "sandbox")

	has := func(tok, v string) bool { _, ok := w.offeredTo(tok, "shared")[v]; return ok }
	if !has(plain, "1.0.1") || has(plain, "2.0.0") {
		t.Fatal("the default policy holds only the newest")
	}
	if has(prod, "1.0.1") || !has(prod, "1.0.0") {
		t.Fatal("a 14-day team shouldn't get a 10-day-old release")
	}
	if !has(sandbox, "2.0.0") {
		t.Fatal("a team with no quarantine should get the newest")
	}
	if code, _ := w.get("/npm/shared/-/shared-1.0.1.tgz", "Authorization", "Bearer "+prod); code == http.StatusOK {
		t.Fatal("the team's policy must also apply at download")
	}
	if code, _ := w.get("/npm/shared/-/shared-1.0.1.tgz", "Authorization", "Bearer "+plain); code != http.StatusOK {
		t.Fatalf("the same file for the default policy: %d", code)
	}

	// Malware and a person's decision apply to everyone, whatever a team says.
	w.form(admin, "/overrides", url.Values{"eco": {"npm"}, "name": {"shared"}, "version": {"2.0.0"}, "action": {"block"}, "reason": {"no"}})
	if has(sandbox, "2.0.0") {
		t.Fatal("a person's block applies to every team")
	}
	w.form(admin, "/overrides/delete", url.Values{"eco": {"npm"}, "name": {"shared"}, "version": {"2.0.0"}})
	w.osv["shared"] = `{"vulns":[{"id":"MAL-3","affected":[{"package":{"name":"shared","ecosystem":"npm"},"versions":["2.0.0"]}]}]}`
	if _, err := w.s.intel(t.Context(), "npm", "shared", true); err != nil {
		t.Fatal(err)
	}
	if has(sandbox, "2.0.0") {
		t.Fatal("known malware is refused for every team")
	}
	w.osv["shared"] = `{}`
	if _, err := w.s.intel(t.Context(), "npm", "shared", true); err != nil {
		t.Fatal(err)
	}

	// A rule for one package is the most specific decision, so it wins.
	w.form(admin, "/settings/quarantine", url.Values{"eco": {"npm"}, "name": {"shared"}, "value": {"1"}, "unit": {"hours"}})
	if !has(prod, "2.0.0") {
		t.Fatal("a package's own quarantine should beat the team's")
	}
	w.form(admin, "/settings/quarantine/delete", url.Values{"eco": {"npm"}, "name": {"shared"}})

	// The package page shows a team's view.
	_, page := w.page(admin, "/packages/npm/shared?team=prod%20ci")
	if !strings.Contains(page, "Showing what prod ci") {
		t.Fatal("the page should say whose view it is")
	}
	// Moving a token applies to its next request, and deleting a team sends tokens back.
	var id int64
	w.s.db.QueryRow(`SELECT id FROM tokens WHERE name='plain'`).Scan(&id)
	w.form(admin, fmt.Sprintf("/tokens/%d/team", id), url.Values{"team": {"prod ci"}})
	if has(plain, "1.0.1") {
		t.Fatal("a moved token should follow its new team")
	}
	if code, _, _ := w.form(admin, fmt.Sprintf("/tokens/%d/team", id), url.Values{"team": {"nope"}}); code != http.StatusBadRequest {
		t.Fatalf("no such team: %d", code)
	}
	w.form(admin, "/teams/prod%20ci/delete", url.Values{})
	if !has(prod, "1.0.1") {
		t.Fatal("deleting a team sends its tokens back to the default policy")
	}
}

func TestTeamRules(t *testing.T) {
	w := newWorld(t)
	w.addNPMSpec("edgy", []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a"}, {Version: "1.0.1", Time: days(30), Publisher: "stranger"}})
	admin := w.adminBrowser()
	w.form(admin, "/teams", url.Values{"name": {"strict"}})
	if code := w.saveTeam(admin, "strict", url.Values{"quarantine": {"inherit"}, "mode-new-publisher": {policy.ModeBlock}, "mode-cve": {"inherit"}}); code >= 400 {
		t.Fatalf("save: %d", code)
	}
	strict, _ := w.s.createToken(t.Context(), "dev@example.com", "s", tokenOptions{Bot: true, Team: "strict"}, 0)
	plain, _ := w.s.createToken(t.Context(), "dev@example.com", "p", tokenOptions{Bot: true}, 0)
	if _, ok := w.offeredTo(strict, "edgy")["1.0.1"]; ok {
		t.Fatal("this team blocks a new publisher")
	}
	if _, ok := w.offeredTo(plain, "edgy")["1.0.1"]; !ok {
		t.Fatal("everyone else only gets a warning")
	}
	_, page := w.page(admin, "/teams")
	if !strings.Contains(page, "New publisher") || !strings.Contains(page, "Block") || !strings.Contains(page, "1 token") {
		t.Fatal("the list should say what's different")
	}
	for _, bad := range []url.Values{
		{"mode-new-publisher": {"fast-track"}},
		{"mode-cve": {policy.ModeWarn}, "param-cve": {"huge"}},
		{"mode-dormant-release": {policy.ModeWarn}, "param-dormant-release": {"0"}},
		{"quarantine": {"custom"}, "value": {"999"}, "unit": {"days"}},
		{"quarantine": {"custom"}, "value": {"soon"}, "unit": {"days"}},
	} {
		if code := w.saveTeam(admin, "strict", bad); code != http.StatusBadRequest {
			t.Errorf("%v: %d", bad, code)
		}
	}
	if _, ok := w.offeredTo(strict, "edgy")["1.0.1"]; ok {
		t.Fatal("a refused save mustn't change the team")
	}
	for _, name := range []string{"", " ", "../x", strings.Repeat("a", 61), "<b>"} {
		if code, _, _ := w.form(admin, "/teams", url.Values{"name": {name}}); code != http.StatusBadRequest {
			t.Errorf("name %q: %d", name, code)
		}
	}
	if code, _, _ := w.form(admin, "/teams", url.Values{"name": {"strict"}}); code != http.StatusConflict {
		t.Fatalf("duplicate: %d", code)
	}
	w.s.cfg.Allowed = []string{"@example.com"}
	viewer := w.sessionFor("dev@example.com")
	if code, _ := w.page(viewer, "/teams/strict"); code != http.StatusOK {
		t.Fatalf("viewers can read a team: %d", code)
	}
	if code := w.saveTeam(viewer, "strict", url.Values{}); code != http.StatusForbidden {
		t.Fatalf("a viewer saved a team: %d", code)
	}
	if code, _, _ := w.form(viewer, "/tokens", url.Values{"name": {"sneak"}, "expires_days": {"30"}, "team": {"strict"}}); code != http.StatusForbidden {
		t.Fatalf("a viewer chose a team: %d", code)
	}
	if code, _ := w.page(admin, "/teams/nope"); code != http.StatusNotFound {
		t.Fatalf("no such team: %d", code)
	}
}

// Policy as code can't be undone from the UI.
func TestUITeamsCantRelaxTheConfigFile(t *testing.T) {
	_, m, err := parseConfigFile(writeConfig(t, `
access:
  client_tokens: { ci: abcdefghijklmnop }
quarantine:
  npm: 30d
rules:
  new-publisher: { action: block }
teams:
  - name: from-file
    quarantine: 1d
    rules:
      new-publisher: { action: warn }
    tokens: [ci]
`))
	if err != nil {
		t.Fatal(err)
	}
	w := newWorld(t)
	w.addNPMSpec("guarded", []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a"}, {Version: "1.0.1", Time: days(10), Publisher: "stranger"}})
	admin := w.adminBrowser()
	w.form(admin, "/teams", url.Values{"name": {"from-ui"}})
	w.saveTeam(admin, "from-ui", url.Values{"quarantine": {"custom"}, "value": {"0"}, "unit": {"days"}, "mode-new-publisher": {policy.ModeOff}})
	w.s.cfg.Managed = m
	w.s.cfg.ClientTokens = map[string]string{"ci": "abcdefghijklmnop"}
	ui, _ := w.s.createToken(t.Context(), "dev@example.com", "u", tokenOptions{Bot: true, Team: "from-ui"}, 0)
	if _, ok := w.offeredTo(ui, "guarded")["1.0.1"]; ok {
		t.Fatal("a UI team relaxed what the config file sets")
	}
	if _, ok := w.offeredTo("abcdefghijklmnop", "guarded")["1.0.1"]; !ok {
		t.Fatal("a team in the file itself may change it")
	}
	if code := w.saveTeam(admin, "from-file", url.Values{}); code != http.StatusConflict {
		t.Fatalf("editing a team from the file: %d", code)
	}
	if code, _, _ := w.form(admin, "/teams/from-file/delete", url.Values{}); code != http.StatusConflict {
		t.Fatalf("deleting a team from the file: %d", code)
	}
	for _, bad := range []string{
		"teams:\n  - name: a\n  - name: a\n",
		"teams:\n  - name: '../x'\n",
		"teams:\n  - name: a\n    quarantine: soon\n",
		"teams:\n  - name: a\n    rules: { nope: { action: warn } }\n",
		"teams:\n  - name: a\n    rules: { typosquat: { action: fast-track } }\n",
		"teams:\n  - name: a\n    rules: { typosquat: { action: warn, severity: high } }\n",
		"teams:\n  - name: a\n    tokens: [missing]\n",
	} {
		if _, _, err := parseConfigFile(writeConfig(t, bad)); err == nil {
			t.Errorf("%q should be refused", bad)
		}
	}
}

func TestGroupsPutPeopleAndTheirTokensInTeams(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	w.mapTeam("payments", "pay-devs")
	w.mapTeam("growth", "growth-devs")
	alice, bob := w.teamToken("alice@example.com", "laptop", "", false), w.teamToken("bob@example.com", "laptop", "", false)
	carol := w.teamToken("carol@example.com", "laptop", "", false)
	pkg := projectPackage{"npm", "somepkg", "1.0.0"}
	remember := func(email string, groups ...string) {
		t.Helper()
		if err := w.s.rememberGroups(ctx, email, groups); err != nil {
			t.Fatal(err)
		}
	}

	// A sign-in's groups, in whatever case the provider uses, make a token act for the team at once.
	remember("alice@example.com", "Pay-Devs", "not-a-team")
	remember("bob@example.com", "pay-devs")
	if code, _ := w.report(alice, "acme/pay", pkg); code != 200 || w.ownerOf("acme/pay") != "team:payments" {
		t.Fatalf("%d %q", code, w.ownerOf("acme/pay"))
	}
	if code, _ := w.report(bob, "acme/pay", pkg); code != 200 {
		t.Fatalf("a teammate with their own token: %d", code)
	}
	if code, _ := w.report(carol, "acme/pay"); code != 403 {
		t.Fatalf("someone outside the group: %d", code)
	}

	// Leaving the group ends it, at the next sign-in that says so, and a sign-in with no groups counts.
	remember("bob@example.com")
	if code, _ := w.report(bob, "acme/pay"); code != 403 || w.packagesOf("acme/pay") != 1 {
		t.Fatalf("someone who left must be refused: %d", code)
	}

	// SCIM counts too, and only for someone active.
	for _, q := range []string{
		`INSERT INTO people (id, email, external_id, name, active, created_at, updated_at) VALUES ('p1','carol@example.com','','Carol',1,1,1)`,
		`INSERT INTO people_groups (id, name, external_id) VALUES ('g1','Pay-Devs','')`,
		`INSERT INTO people_group_members (group_id, person_id) VALUES ('g1','p1')`,
	} {
		if _, err := w.s.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if code, _ := w.report(carol, "acme/pay", pkg); code != 200 {
		t.Fatalf("a SCIM group: %d", code)
	}
	if _, err := w.s.db.Exec(`UPDATE people SET active=0 WHERE id='p1'`); err != nil {
		t.Fatal(err)
	}
	if code, _ := w.report(carol, "acme/pay"); code != 403 {
		t.Fatalf("someone SCIM switched off: %d", code)
	}

	// In two teams, a token can't guess, so it stays out until its owner chooses.
	remember("dan@example.com", "pay-devs", "growth-devs")
	dan := w.teamToken("dan@example.com", "laptop", "", false)
	if code, _ := w.report(dan, "acme/pay"); code != 403 {
		t.Fatalf("no team chosen: %d", code)
	}
	danPay := w.teamToken("dan@example.com", "pay", "payments", false)
	if code, _ := w.report(danPay, "acme/pay", pkg); code != 200 {
		t.Fatalf("the chosen team: %d", code)
	}

	// A token an admin put in a team stays, unless that team is run by groups and its owner has left them.
	w.teamToken("eve@example.com", "x", "", false)
	eve := w.teamToken("eve@example.com", "laptop", "payments", false)
	if code, _ := w.report(eve, "acme/pay"); code != 403 {
		t.Fatalf("a team run by groups overrules the token: %d", code)
	}
	w.mapTeam("adhoc")
	frank := w.teamToken("frank@example.com", "laptop", "adhoc", false)
	if code, _ := w.report(frank, "acme/adhoc", pkg); code != 200 || w.ownerOf("acme/adhoc") != "team:adhoc" {
		t.Fatalf("a team with no groups keeps its tokens: %d %q", code, w.ownerOf("acme/adhoc"))
	}
	// A bot belongs to no person, so nobody's groups change it.
	bot := w.teamToken("alice@example.com", "ci", "growth", true)
	if code, _ := w.report(bot, "acme/growth", pkg); code != 200 || w.ownerOf("acme/growth") != "team:growth" {
		t.Fatalf("%d %q", code, w.ownerOf("acme/growth"))
	}
}

func TestChoosingATeamForAToken(t *testing.T) {
	w := newWorld(t)
	w.s.cfg.Allowed = []string{"@example.com"}
	w.mapTeam("payments", "pay-devs")
	w.mapTeam("growth", "growth-devs")
	w.mapTeam("secret", "secret-devs")
	if err := w.s.rememberGroups(context.Background(), "dev@example.com", []string{"pay-devs", "growth-devs"}); err != nil {
		t.Fatal(err)
	}
	dev := w.sessionFor("dev@example.com")
	_, page := w.page(dev, "/tokens")
	if !strings.Contains(page, `<option value="payments">`) || !strings.Contains(page, `<option value="growth">`) || strings.Contains(page, "secret") {
		t.Fatalf("offer only their own teams: %s", page)
	}
	make := func(team string) int {
		code, _, _ := w.form(dev, "/tokens", url.Values{"name": {"t" + team}, "expires_days": {"30"}, "team": {team}})
		return code
	}
	if code := make("payments"); code != 200 {
		t.Fatalf("their own team: %d", code)
	}
	if code := make("secret"); code != 403 {
		t.Fatalf("someone else's team: %d", code)
	}
}

func TestATeamsGroupsAreSavedAndCleared(t *testing.T) {
	w := newWorld(t)
	w.mapTeam("payments")
	admin := w.adminBrowser()
	if code, _, _ := w.form(admin, "/teams/payments", url.Values{"quarantine": {"inherit"}, "groups": {"Pay-Devs, pay-leads,pay-devs"}}); code != 303 {
		t.Fatalf("%d", code)
	}
	got, err := w.s.loadTeam(context.Background(), "payments")
	if err != nil || strings.Join(got.Groups, ",") != "pay-devs,pay-leads" {
		t.Fatalf("%+v %v", got, err)
	}
	if _, page := w.page(admin, "/teams/payments"); !strings.Contains(page, "pay-devs, pay-leads") {
		t.Fatalf("the page shows them: %s", page)
	}
	if code, _, _ := w.form(admin, "/teams/payments/delete", url.Values{}); code != 303 {
		t.Fatalf("%d", code)
	}
	if mapping, err := w.s.groupTeams(context.Background()); err != nil || len(mapping) != 0 {
		t.Fatalf("deleting a team removes its groups: %v %v", mapping, err)
	}
}

func TestManagedTeamsListGroups(t *testing.T) {
	_, m, err := parseConfigFile(writeConfig(t, "access:\n  claim_needs_team: true\nteams:\n  - name: payments\n    groups: [Pay-Devs]\n"))
	if err != nil || len(m.Teams) != 1 || m.Teams[0].Groups[0] != "Pay-Devs" {
		t.Fatalf("%+v %v", m, err)
	}
	w := newWorld(t)
	w.s.cfg.Managed = m
	mapping, err := w.s.groupTeams(context.Background())
	if err != nil || len(mapping["pay-devs"]) != 1 {
		t.Fatalf("%v %v", mapping, err)
	}
}

func TestGroupsClaimAcceptsAnyShape(t *testing.T) {
	for raw, want := range map[string]int{`{"groups":["a","b"]}`: 2, `{"groups":"a"}`: 1, `{"groups":null}`: 0, `{"groups":{"odd":1}}`: 0, `{"groups":[1,2]}`: 0, `{}`: 0} {
		var c struct {
			Groups oidcGroups `json:"groups"`
		}
		if err := json.Unmarshal([]byte(raw), &c); err != nil || len(c.Groups) != want {
			t.Errorf("%s: %v %v", raw, c.Groups, err)
		}
	}
}
