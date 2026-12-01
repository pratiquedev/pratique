package server

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestDiffAlgorithm(t *testing.T) {
	a := strings.Split("a b c d e f g h i j k l", " ")
	b := strings.Split("a b X d e f g h i j k l Y", " ")
	ops := lineOps(a, b)
	lines, added, removed := renderOps(ops, a, b)
	if added != 2 || removed != 1 {
		t.Fatalf("+%d -%d", added, removed)
	}
	var text []string
	for _, l := range lines {
		text = append(text, l.Kind+":"+l.Text)
	}
	got := strings.Join(text, " ")
	if !strings.Contains(got, "del:c") || !strings.Contains(got, "add:X") || !strings.Contains(got, "add:Y") || !strings.Contains(got, "gap:") {
		t.Fatalf("%s", got)
	}
	if ops := lineOps(a, a); len(ops) != len(a) {
		t.Fatal("identical input")
	}
	if ops := lineOps(nil, []string{"x"}); len(ops) != 1 || ops[0].kind != '+' {
		t.Fatalf("all new: %+v", ops)
	}
	big := make([]string, 3000)
	other := make([]string, 3000)
	for i := range big {
		big[i], other[i] = fmt.Sprint("a", i), fmt.Sprint("b", i)
	}
	if lineOps(big, other) != nil {
		t.Fatal("a huge rewrite must not build a huge table")
	}
}

func TestPreviousVersionForBackports(t *testing.T) {
	at := func(d int) time.Time { return clock.Add(-time.Duration(d) * 24 * time.Hour) }
	versions := map[string]versionInfo{
		"15.5.1": {Published: at(30)}, "16.0.0": {Published: at(20)}, "16.1.0-rc.1": {Published: at(15)}, "16.1.0": {Published: at(10)}, "15.5.2": {Published: at(5)}, "16.1.1": {Published: at(1)},
	}
	for version, want := range map[string]string{"15.5.2": "15.5.1", "16.1.1": "16.1.0", "16.1.0": "16.0.0", "15.5.1": ""} {
		if got := previousVersion("npm", versions, version, versions[version].Published); got != want {
			t.Errorf("previous of %s = %q, want %q", version, got, want)
		}
	}
}

func TestDiffPage(t *testing.T) {
	w := newWorld(t)
	w.addNPMArchive("demo", []npmRel{
		{"1.0.0", 60, map[string]string{"package.json": `{"name":"demo","version":"1.0.0"}`, "index.js": "one\ntwo\nthree\n", "old.js": "gone\n", "same.js": "same\n"}},
		{"1.0.1", 30, map[string]string{"package.json": `{"name":"demo","version":"1.0.1"}`, "index.js": "one\n<script>alert('xss')</script>\nthree\n", "new.js": `eval(atob("x"))` + "\n", "same.js": "same\n"}},
	})
	admin := w.adminBrowser()
	code, page := w.page(admin, "/diff/npm/demo?to=1.0.1")
	if code != 200 {
		t.Fatalf("diff: %d\n%s", code, page)
	}
	for _, want := range []string{"since 1.0.0", "index.js", "old.js", "new.js", "line-add", "line-del"} {
		if !strings.Contains(page, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(page, "same.js") {
		t.Error("unchanged files shouldn't be listed")
	}
	// Package contents are attacker-controlled, and appear only as text.
	if strings.Contains(page, "<script>alert") || !strings.Contains(page, "&lt;script&gt;alert") {
		t.Error("package contents weren't escaped")
	}
	w.s.cfg.Allowed = []string{"@example.com"}
	if code, _ := w.page(w.sessionFor("dev@example.com"), "/diff/npm/demo?to=1.0.1"); code != 200 {
		t.Fatalf("viewers can compare: %d", code)
	}
	for path, want := range map[string]int{
		"/diff/npm/demo?to=9.9.9":            404,
		"/diff/npm/demo?to=1.0.1&from=9.9.9": 404,
		"/diff/npm/UPPER%20bad?to=1":         404,
		"/diff/nope/demo?to=1":               404,
	} {
		if code, _ := w.page(admin, path); code != want {
			t.Errorf("%s: %d", path, code)
		}
	}
	// Comparisons are expensive, so too many at once get a clear answer instead of more memory.
	diffSlots <- struct{}{}
	diffSlots <- struct{}{}
	busyCode, busyPage := w.page(admin, "/diff/npm/demo?to=1.0.1")
	<-diffSlots
	<-diffSlots
	if busyCode != 503 || !strings.Contains(busyPage, "busy") {
		t.Errorf("busy: %d", busyCode)
	}
	if code, _ := w.page(w.browser(), "/diff/npm/demo?to=1.0.1"); code != 303 {
		t.Errorf("comparison needs a sign-in: %d", code)
	}
}

// Files that run during install come first in a diff, because that's where to look first.
func TestInstallFilesComeFirstInDiff(t *testing.T) {
	to := map[string]treeEntry{"a.js": {SHA: "1"}, "package.json": {SHA: "2"}, "lib/x.pth": {SHA: "3"}}
	var got []string
	for _, d := range diffTrees(map[string]treeEntry{}, to) {
		got = append(got, d.Path)
	}
	if strings.Join(got, ",") != "lib/x.pth,package.json,a.js" {
		t.Fatalf("order: %v", got)
	}
}
