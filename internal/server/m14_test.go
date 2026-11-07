package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func (w *world) teamToken(owner, name, team string, bot bool) string {
	w.t.Helper()
	plain, err := w.s.createToken(context.Background(), owner, name, tokenOptions{Team: team, Bot: bot}, 0)
	if err != nil {
		w.t.Fatal(err)
	}
	return plain
}

func (w *world) packagesOf(project string) int {
	w.t.Helper()
	var n int
	if err := w.s.db.QueryRow(`SELECT count(*) FROM project_packages p JOIN projects r ON r.id=p.project_id WHERE r.name=?`, project).Scan(&n); err != nil {
		w.t.Fatal(err)
	}
	return n
}

func (w *world) ownerOf(name string) string {
	w.t.Helper()
	owner, _, err := nameOwner(context.Background(), w.s.db, name)
	if err != nil {
		w.t.Fatal(err)
	}
	return owner
}

func TestAnotherTeamCantRewriteARecord(t *testing.T) {
	w := newWorld(t)
	a1, a2 := w.teamToken("x@example.com", "ci-1", "payments", true), w.teamToken("x@example.com", "ci-2", "payments", true)
	b := w.teamToken("y@example.com", "ci", "growth", true)
	pkg := projectPackage{"npm", "somepkg", "1.0.0"}
	other := projectPackage{"npm", "otherpkg", "1.0.0"}

	if code, _ := w.report(a1, "acme/pay", pkg); code != 200 {
		t.Fatalf("the first report claims it: %d", code)
	}
	if got := w.ownerOf("acme/pay"); got != "team:payments" {
		t.Fatalf("owner: %q", got)
	}
	if code, _ := w.report(a2, "acme/pay", pkg, other); code != 200 || w.packagesOf("acme/pay") != 2 {
		t.Fatalf("another token in the team may report: %d", code)
	}

	// Emptying a project is the attack: it hides a bad package from alerts and cleanup.
	if code, _ := w.report(b, "acme/pay"); code != 403 {
		t.Fatalf("another team must be refused: %d", code)
	}
	if n := w.packagesOf("acme/pay"); n != 2 {
		t.Fatalf("a refused report must change nothing: %d packages", n)
	}
	var logged int
	if err := w.s.db.QueryRow(`SELECT count(*) FROM events WHERE action='write-refused' AND rule='project'`).Scan(&logged); err != nil || logged != 1 {
		t.Fatalf("the attempt should be in the audit log: %d %v", logged, err)
	}

	// Builds share the name, and a new number mustn't get around it.
	if code, _ := w.recordBuild(b, buildInput{Name: "acme/pay", Number: "999", Status: "success"}); code != 403 {
		t.Fatalf("another team's build must be refused: %d", code)
	}
	var builds int
	if err := w.s.db.QueryRow(`SELECT count(*) FROM builds WHERE name='acme/pay'`).Scan(&builds); err != nil || builds != 0 {
		t.Fatalf("a refused build must not be saved: %d %v", builds, err)
	}
	if code, _ := w.recordBuild(a1, buildInput{Name: "acme/pay", Number: "1", Status: "success"}); code != 200 {
		t.Fatalf("the owner's build: %d", code)
	}
	// A build first, then a project under the same name.
	if code, _ := w.recordBuild(a1, buildInput{Name: "acme/only-builds", Number: "1"}); code != 200 {
		t.Fatalf("%d", code)
	}
	if code, _ := w.report(b, "acme/only-builds", pkg); code != 403 {
		t.Fatalf("a build's owner also owns the project name: %d", code)
	}
	// Replacing an existing build by its number is refused too.
	if code, _ := w.recordBuild(b, buildInput{Name: "acme/pay", Number: "1", Status: "failure"}); code != 403 {
		t.Fatalf("%d", code)
	}
}

func TestSomeoneWithNoTeamOwnsWhatTheyReport(t *testing.T) {
	w := newWorld(t)
	alice, alice2 := w.teamToken("alice@example.com", "laptop", "", false), w.teamToken("alice@example.com", "desktop", "", false)
	bob := w.teamToken("bob@example.com", "laptop", "", false)
	pkg := projectPackage{"npm", "somepkg", "1.0.0"}

	if code, _ := w.report(alice, "alice/app", pkg); code != 200 {
		t.Fatalf("%d", code)
	}
	if code, _ := w.report(alice2, "alice/app", pkg); code != 200 {
		t.Fatalf("a person's other token is still them: %d", code)
	}
	if code, _ := w.report(bob, "alice/app"); code != 403 || w.packagesOf("alice/app") != 1 {
		t.Fatalf("someone else must be refused: %d", code)
	}
	// A record from before ownership names the token, and still belongs to that person, not to a lookalike.
	if _, err := w.s.db.Exec(`UPDATE projects SET owner='actor:alice@example.com (old laptop)' WHERE name='alice/app'`); err != nil {
		t.Fatal(err)
	}
	if code, _ := w.report(bob, "alice/app"); code != 403 {
		t.Fatalf("%d", code)
	}
	if code, _ := w.report(alice2, "alice/app", pkg); code != 200 {
		t.Fatalf("an older record is still hers: %d", code)
	}
	lookalike := w.teamToken("alice@example.com.evil.example", "laptop", "", false)
	if code, _ := w.report(lookalike, "alice/app"); code != 403 {
		t.Fatalf("a longer email isn't the same person: %d", code)
	}

	// Moving a token into a team brings what it owns, and then the person's other tokens are outsiders.
	if _, err := w.s.db.Exec(`UPDATE tokens SET team='payments' WHERE name='laptop' AND owner='alice@example.com'`); err != nil {
		t.Fatal(err)
	}
	if code, _ := w.report(alice, "alice/app", pkg); code != 200 || w.ownerOf("alice/app") != "team:payments" {
		t.Fatalf("%d %q", code, w.ownerOf("alice/app"))
	}
	if code, _ := w.report(alice2, "alice/app", pkg); code != 403 {
		t.Fatalf("once it's the team's, a token outside it is refused: %d", code)
	}
}

func TestSignedInViewersAndAdminsFollowTheSameRule(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	a := w.teamToken("x@example.com", "ci", "payments", true)
	if code, _ := w.report(a, "acme/pay", projectPackage{"npm", "somepkg", "1.0.0"}); code != 200 {
		t.Fatalf("%d", code)
	}
	// Uploading a lockfile in the browser goes through the same save.
	_, err := w.s.saveInventory(ctx, principal{Actor: "dev@example.com"}, "acme/pay", "Uploaded", nil)
	var refused ownerError
	if !errors.As(err, &refused) || w.packagesOf("acme/pay") != 1 {
		t.Fatalf("a viewer must be refused: %v", err)
	}
	// An admin can write without taking it over, so the team isn't locked out afterwards.
	if _, err := w.s.saveInventory(ctx, principal{Actor: "sec@example.com", Admin: true}, "acme/pay", "Uploaded", []projectPackage{{"npm", "fixed", "1.0.0"}}); err != nil {
		t.Fatal(err)
	}
	if got := w.ownerOf("acme/pay"); got != "team:payments" {
		t.Fatalf("an admin's write mustn't change the owner: %q", got)
	}
	if code, _ := w.report(a, "acme/pay"); code != 200 {
		t.Fatalf("%d", code)
	}
}

func TestOnlyAnAdminChangesAnOwner(t *testing.T) {
	w := newWorld(t)
	w.s.cfg.Allowed = []string{"@example.com"}
	a, b := w.teamToken("x@example.com", "ci", "payments", true), w.teamToken("y@example.com", "ci", "growth", true)
	pkg := projectPackage{"npm", "somepkg", "1.0.0"}
	if code, _ := w.report(a, "acme/pay", pkg); code != 200 {
		t.Fatalf("%d", code)
	}
	if code, _ := w.recordBuild(a, buildInput{Name: "acme/pay", Number: "1"}); code != 200 {
		t.Fatalf("%d", code)
	}
	if _, err := w.s.db.Exec(`INSERT INTO teams (name, actor, updated_at) VALUES ('growth','t',1)`); err != nil {
		t.Fatal(err)
	}
	set := func(c *http.Client, team string) int {
		code, _, _ := w.form(c, "/ownership", url.Values{"name": {"acme/pay"}, "team": {team}})
		return code
	}
	if code := set(w.sessionFor("dev@example.com"), "growth"); code != 403 {
		t.Fatalf("a viewer can't hand a name to their team: %d", code)
	}
	if got := w.ownerOf("acme/pay"); got != "team:payments" {
		t.Fatalf("%q", got)
	}
	if code := set(w.adminBrowser(), "no-such-team"); code != 400 {
		t.Fatalf("%d", code)
	}
	if code := set(w.adminBrowser(), "growth"); code != 303 {
		t.Fatalf("%d", code)
	}
	if code, _ := w.report(a, "acme/pay", pkg); code != 403 {
		t.Fatalf("the old owner is out: %d", code)
	}
	if code, _ := w.recordBuild(a, buildInput{Name: "acme/pay", Number: "2"}); code != 403 {
		t.Fatalf("for builds too: %d", code)
	}
	if code, _ := w.report(b, "acme/pay", pkg); code != 200 {
		t.Fatalf("the new owner is in: %d", code)
	}
	// Freeing it lets the rightful owner claim it.
	if code := set(w.adminBrowser(), ""); code != 303 {
		t.Fatalf("%d", code)
	}
	if code, _ := w.report(a, "acme/pay", pkg); code != 200 || w.ownerOf("acme/pay") != "team:payments" {
		t.Fatalf("%d %q", code, w.ownerOf("acme/pay"))
	}
	var project, build int64
	if err := w.s.db.QueryRow(`SELECT (SELECT id FROM projects WHERE name='acme/pay'), (SELECT id FROM builds WHERE name='acme/pay' LIMIT 1)`).Scan(&project, &build); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{fmt.Sprintf("/projects/%d", project), fmt.Sprintf("/builds/%d", build)} {
		code, page := w.page(w.adminBrowser(), path)
		if code != 200 || !strings.Contains(page, "Belongs to team payments") || !strings.Contains(page, "Change owner") {
			t.Fatalf("%s: %d %s", path, code, page)
		}
		if _, page := w.page(w.sessionFor("dev@example.com"), path); !strings.Contains(page, "Belongs to team payments") || strings.Contains(page, "Change owner") {
			t.Fatalf("%s: a viewer sees the owner, not the form: %s", path, page)
		}
	}
}

func (w *world) mapTeam(team string, groups ...string) {
	w.t.Helper()
	if _, err := w.s.db.Exec(`INSERT INTO teams (name, actor, updated_at) VALUES (?,'t',1) ON CONFLICT DO NOTHING`, team); err != nil {
		w.t.Fatal(err)
	}
	for _, g := range groups {
		if _, err := w.s.db.Exec(`INSERT INTO team_groups (team, name) VALUES (?,?)`, team, g); err != nil {
			w.t.Fatal(err)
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

func TestClaimNeedsTeam(t *testing.T) {
	w := newWorld(t)
	w.s.cfg.ClaimNeedsTeam = true
	pkg := projectPackage{"npm", "somepkg", "1.0.0"}
	alone, inTeam := w.teamToken("a@example.com", "laptop", "", false), w.teamToken("b@example.com", "ci", "payments", true)
	if code, _ := w.report(alone, "acme/new", pkg); code != 403 || w.packagesOf("acme/new") != 0 {
		t.Fatalf("someone with no team claims a new name: %d", code)
	}
	if code, _ := w.recordBuild(alone, buildInput{Name: "acme/new", Number: "1"}); code != 403 {
		t.Fatalf("or a build: %d", code)
	}
	if code, _ := w.report(inTeam, "acme/new", pkg); code != 200 {
		t.Fatalf("a team can: %d", code)
	}
	if _, err := w.s.saveInventory(context.Background(), principal{Actor: "sec@example.com", Admin: true}, "acme/admins", "x", nil); err != nil {
		t.Fatalf("an admin can: %v", err)
	}
	// What someone already owns from before stays theirs.
	if _, err := w.s.db.Exec(`INSERT INTO projects (name, source, updated_by, updated_at, owner) VALUES ('acme/old','x','a@example.com',1,'actor:a@example.com')`); err != nil {
		t.Fatal(err)
	}
	if code, _ := w.report(alone, "acme/old", pkg); code != 200 {
		t.Fatalf("%d", code)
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
