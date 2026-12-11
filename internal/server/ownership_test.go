package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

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

// After an admin frees a private name, the first publisher must become the only owner.
func TestFreedPrivateNameBelongsToTheNextPublisher(t *testing.T) {
	w := newWorld(t)
	admin := w.adminBrowser()
	bot := func(n string) string {
		return w.mintToken(admin, url.Values{"name": {n}, "kind": {"bot"}, "publish": {"on"}, "expires_days": {"30"}})
	}
	a, b, c := bot("bot-a"), bot("bot-b"), bot("bot-c")
	data := []byte("dummy wheel")
	up := func(tok, name, file string) int {
		v := pypiVersion(file)
		return w.pypiUpload(tok, name, v, file, data, hexsum(data))
	}
	// Control: a name that was never freed refuses a different owner.
	if got := up(a, "acme-ctl", "acme_ctl-1.0.0-py3-none-any.whl"); got != 200 {
		t.Fatalf("control first publish: %d", got)
	}
	w.advance(10 * time.Minute)
	if got := up(c, "acme-ctl", "acme_ctl-1.1.0-py3-none-any.whl"); got != 403 {
		t.Fatalf("control: a different owner published to a name that was never freed: %d", got)
	}

	// Subject name.
	if got := up(a, "acme-core", "acme_core-1.0.0-py3-none-any.whl"); got != 200 {
		t.Fatalf("first publish: %d", got)
	}
	w.advance(20 * time.Minute)
	if got := up(b, "acme-core", "acme_core-1.1.0-py3-none-any.whl"); got != 403 {
		t.Fatalf("before the free, bot b published: %d", got)
	}
	if code, _, _ := w.form(admin, "/ownership", url.Values{"name": {"acme-core"}, "eco": {"pypi"}, "team": {""}}); code != 303 {
		t.Fatalf("admin free: %d", code)
	}
	w.advance(time.Hour)
	if got := up(b, "acme-core", "acme_core-1.1.0-py3-none-any.whl"); got != 200 {
		t.Fatalf("after the free, bot b could not claim: %d", got)
	}
	w.advance(2 * time.Hour)
	gotC := up(c, "acme-core", "acme_core-1.2.0-py3-none-any.whl")
	w.advance(3 * time.Hour)
	gotA := up(a, "acme-core", "acme_core-1.3.0-py3-none-any.whl")
	t.Logf("RESULT bot a (former owner) publish after b claimed: %d (intended 403)", gotA)
	if gotC != 403 || gotA != 403 {
		t.Errorf("a token that is not the new owner published to the freed name (c=%d a=%d)", gotC, gotA)
	}
}

// A project and a private package can share a name. An owner change made for the project must leave the package alone.
func TestProjectOwnerChangeLeavesAPrivatePackageAlone(t *testing.T) {
	w := newWorld(t)
	w.s.cfg.AllowAnonymous = false
	w.mapTeam("payments")
	w.mapTeam("growth")
	ctx := context.Background()
	mk := func(name string, o tokenOptions) string {
		plain, err := w.s.createToken(ctx, "admin", name, o, 0)
		if err != nil {
			t.Fatal(err)
		}
		return plain
	}
	payCI := mk("pay-ci", tokenOptions{Bot: true, Publish: true, Team: "payments"})
	growthCI := mk("growth-ci", tokenOptions{Bot: true, Publish: true, Team: "growth"})
	growthDev := mk("growth-dev", tokenOptions{Bot: true}) // client token, no team, no publish
	wheel := []byte("wheel bytes")
	up := func(tok, name, version string) int {
		return w.pypiUpload(tok, name, version, strings.ReplaceAll(name, "-", "_")+"-"+version+"-py3-none-any.whl", wheel, hexsum(wheel))
	}
	pkgOwner := func(name string) string {
		var o string
		if err := w.s.db.QueryRow(`SELECT owner FROM private_files WHERE eco='pypi' AND name=? ORDER BY published_at LIMIT 1`, name).Scan(&o); err != nil {
			t.Fatal(err)
		}
		return o
	}

	// Team payments owns two private packages.
	for _, n := range []string{"acme-core", "acme-other"} {
		if code := up(payCI, n, "1.0.0"); code != 200 {
			t.Fatalf("first publish of %s: %d", n, code)
		}
	}
	// Intended behaviour: another team cannot publish, with either of its tokens.
	if code := up(growthCI, "acme-core", "1.1.0"); code != 403 {
		t.Fatalf("control: growth publish before = %d, want 403", code)
	}
	if code := up(growthDev, "acme-core", "1.1.0"); code == 200 {
		t.Fatalf("control: a token with no publish access published: %d", code)
	}
	if o := pkgOwner("acme-core"); o != "team:payments" {
		t.Fatalf("package owner before = %q", o)
	}

	// The no-team client token claims two project names. One equals the package name.
	for _, n := range []string{"acme-core", "unrelated-project"} {
		if code, _ := w.report(growthDev, n, projectPackage{"npm", "left-pad", "1.0.0"}); code != 200 {
			t.Fatalf("project claim %s: %d", n, code)
		}
	}
	if o := pkgOwner("acme-core"); o != "team:payments" {
		t.Fatalf("the claim alone changed the package owner: %q", o)
	}

	admin := w.adminBrowser()

	if code, _, _ := w.form(admin, "/ownership", url.Values{"name": {"acme-core"}, "team": {"growth"}}); code != 303 {
		t.Fatalf("owner change for the project: %d", code)
	}
	if w.ownerOf("acme-core") != "team:growth" || pkgOwner("acme-core") != "team:payments" {
		t.Errorf("after the project's owner change: project=%q package=%q, want team:growth and team:payments", w.ownerOf("acme-core"), pkgOwner("acme-core"))
	}
	if code := up(growthCI, "acme-core", "1.1.0"); code != 403 {
		t.Errorf("growth publish after the project's owner change: %d, want 403", code)
	}
}
