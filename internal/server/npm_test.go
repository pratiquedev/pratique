package server

import (
	"strings"
	"testing"
	"time"
)

func TestNPMQuarantineRepointsLatestAndHardStops(t *testing.T) {
	w := newWorld(t)
	w.addNPM("demo", "2.0.0", map[string]string{"1.0.0": oldTime, "1.1.0": oldTime, "2.0.0": newTime})

	doc := w.packument("demo")
	if got := doc["dist-tags"].(map[string]any)["latest"]; got != "1.1.0" {
		t.Fatalf("latest = %v, want 1.1.0", got)
	}
	vs := doc["versions"].(map[string]any)
	// A held version is listed but marked, so npm explains it rather than saying it doesn't exist.
	held, _ := vs["2.0.0"].(map[string]any)
	if d, _ := held["deprecated"].(string); !strings.Contains(d, "Pratique: held, in quarantine until") || !strings.Contains(d, "/packages/npm/demo?version=2.0.0#why") {
		t.Fatalf("held version should be marked: %v", held["deprecated"])
	}
	v := vs["1.1.0"].(map[string]any)
	if _, ok := v["readme"]; ok {
		t.Fatal("abbreviated metadata kept readme")
	}
	tarball := v["dist"].(map[string]any)["tarball"].(string)
	if !strings.HasPrefix(tarball, w.front.URL+"/npm/demo/-/") {
		t.Fatalf("tarball not rewritten: %s", tarball)
	}

	if code, body := w.get("/npm/demo/-/demo-1.1.0.tgz"); code != 200 || body != "tarball demo1.1.0" {
		t.Fatalf("cleared download: %d %q", code, body)
	}
	// A lockfile pointing straight at the held version must still be refused.
	code, body := w.get("/npm/demo/-/demo-2.0.0.tgz")
	if code != 403 || !strings.Contains(body, "quarantine") {
		t.Fatalf("held download: %d %q", code, body)
	}
	if w.events("cleared") != 1 || w.events("held") != 2 {
		t.Fatalf("audit: cleared=%d held=%d", w.events("cleared"), w.events("held"))
	}
	// Once the window passes the version clears, without any new upstream data.
	w.s.now = func() time.Time { return clock.Add(8 * 24 * time.Hour) }
	if code, _ := w.get("/npm/demo/-/demo-2.0.0.tgz"); code != 200 {
		t.Fatalf("after quarantine: %d", code)
	}
}

func TestNPMScopedAndAllBlocked(t *testing.T) {
	w := newWorld(t)
	w.addNPM("@scope/pkg", "1.0.0", map[string]string{"1.0.0": oldTime})
	w.addNPM("fresh", "1.0.0", map[string]string{"1.0.0": newTime})
	if doc := w.packument("@scope/pkg"); doc["name"] != "@scope/pkg" {
		t.Fatalf("scoped: %v", doc["name"])
	}
	if code, _ := w.get("/npm/@scope/pkg/-/pkg-1.0.0.tgz"); code != 200 {
		t.Fatalf("scoped tarball: %d", code)
	}
	code, body := w.get("/npm/fresh")
	if code != 403 || !strings.Contains(body, "no version of fresh is cleared") {
		t.Fatalf("all blocked: %d %s", code, body)
	}
}

// Leaving an ancient version out isn't news, so it mustn't look like someone was refused.
func TestOnlyMeaningfulWithholdingIsLogged(t *testing.T) {
	cases := []struct {
		name, want string
		versions   []npmSpec
		osv        string
	}{
		{name: "oldversiononly", want: "", versions: []npmSpec{
			{Version: "0.1.0", Time: days(900), Publisher: "a", Scripts: false},
			{Version: "1.0.0", Time: days(30), Publisher: "a"},
		}, osv: `{}`},
		{name: "malwareinold", want: "refused", versions: []npmSpec{
			{Version: "0.1.0", Time: days(900), Publisher: "a"},
			{Version: "1.0.0", Time: days(30), Publisher: "a"},
		}, osv: `{"vulns":[{"id":"MAL-1","affected":[{"package":{"name":"malwareinold","ecosystem":"npm"},"versions":["0.1.0"]}]}]}`},
		{name: "newestheld", want: "held", versions: []npmSpec{
			{Version: "1.0.0", Time: days(30), Publisher: "a"},
			{Version: "1.0.1", Time: days(1), Publisher: "a"},
		}, osv: `{}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			w.addNPMSpec(c.name, c.versions)
			w.osv[c.name] = c.osv
			if c.name == "oldversiononly" {
				if _, err := w.s.db.Exec(`INSERT INTO overrides (eco, name, version, action, reason, actor, created_at) VALUES ('npm',?,'0.1.0','block','old','admin',0)`, c.name); err != nil {
					t.Fatal(err)
				}
			}
			w.packument(c.name)
			var action string
			w.s.db.QueryRow(`SELECT action FROM events WHERE name=? AND action IN ('held','refused')`, c.name).Scan(&action)
			if action != c.want {
				t.Fatalf("logged %q, want %q", action, c.want)
			}
		})
	}
	// A direct attempt at a withheld version is always recorded, however old it is.
	w := newWorld(t)
	w.addNPMSpec("direct", []npmSpec{{Version: "0.1.0", Time: days(900), Publisher: "a"}, {Version: "1.0.0", Time: days(30), Publisher: "a"}})
	w.s.db.Exec(`INSERT INTO overrides (eco, name, version, action, reason, actor, created_at) VALUES ('npm','direct','0.1.0','block','old','admin',0)`)
	if code, _ := w.get("/npm/direct/-/direct-0.1.0.tgz"); code != 403 {
		t.Fatalf("direct: %d", code)
	}
	if w.events("refused") != 1 {
		t.Fatal("a direct attempt must be logged")
	}
}
