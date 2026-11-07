package server

import (
	"strings"
	"testing"
)

func TestPolicyPreview(t *testing.T) {
	w := newWorld(t)
	w.addNPMSpec("scripty", []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a", License: "GPL-3.0", Scripts: true}})
	w.addNPMSpec("plain", []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a", License: "MIT"}})
	w.addNPMSpec("reported", []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a", License: "MIT"}})
	token := func(name string) {
		w.s.cfg.ClientTokens[name] = name + "-token-0123456789"
	}
	token("alice")
	token("bob")
	w.s.cfg.AllowAnonymous = false
	pull := func(who, path string) {
		t.Helper()
		if code, _ := w.get(path, "Authorization", "Bearer "+who+"-token-0123456789"); code != 200 {
			t.Fatalf("pull: %d", code)
		}
	}
	pull("alice", "/npm/scripty/-/scripty-1.0.0.tgz")
	pull("bob", "/npm/scripty/-/scripty-1.0.0.tgz")
	pull("alice", "/npm/plain/-/plain-1.0.0.tgz")
	admin := w.adminBrowser()

	settings := func() string { _, s := w.page(admin, "/settings"); return s }
	before := settings()

	code, page := w.page(admin, "/simulate?code=install-script&mode=block")
	if code != 200 {
		t.Fatalf("preview: %d", code)
	}
	if !strings.Contains(page, "scripty") || strings.Contains(page, `>plain<`) || !strings.Contains(page, "bot:alice, bot:bob") {
		t.Fatalf("rule preview:\n%s", page)
	}
	code, page = w.page(admin, "/simulate?code=license&mode=block&param=GPL-3.0")
	if code != 200 || !strings.Contains(page, "scripty") {
		t.Fatalf("license preview: %d", code)
	}
	if _, page = w.page(admin, "/simulate?code=install-script&mode=warn"); !strings.Contains(page, "Only blocking stops downloads") {
		t.Fatal("warn preview")
	}
	if code, _ := w.page(admin, "/simulate?code=nope"); code != 400 {
		t.Fatalf("unknown rule: %d", code)
	}

	// Nothing was saved by any of those.
	if settings() != before {
		t.Fatal("a preview changed a setting")
	}
	if code, _ := w.get("/npm/scripty/-/scripty-1.0.0.tgz", "Authorization", "Bearer alice-token-0123456789"); code != 200 {
		t.Fatalf("a preview affected policy: %d", code)
	}

	// Quarantine is judged by age at the time of the pull, which here was 60 days.
	_, page = w.page(admin, "/simulate?eco=npm&value=30&unit=days")
	if strings.Contains(page, "scripty") {
		t.Fatal("a 30-day window wouldn't have held a 60-day-old release")
	}
	_, page = w.page(admin, "/simulate?eco=npm&value=90&unit=days")
	if !strings.Contains(page, "scripty") || !strings.Contains(page, "Pulled 60 days after release") {
		t.Fatalf("a 90-day window would have held it:\n%s", page)
	}
	if _, page = w.page(admin, "/simulate?eco=pypi&value=90&unit=days"); strings.Contains(page, "scripty") {
		t.Fatal("a Python preview must only look at Python")
	}

	// Later malware reports show what a longer window would have saved.
	w.osv["plain"] = `{"vulns":[{"id":"MAL-77","affected":[{"package":{"name":"plain","ecosystem":"npm"},"versions":["1.0.0"]}]}]}`
	if err := w.s.recheckPackage(t.Context(), "npm", "plain"); err != nil {
		t.Fatal(err)
	}
	if _, page = w.page(admin, "/simulate?eco=npm&value=90&unit=days"); !strings.Contains(page, "MAL-77") || !strings.Contains(page, "later reported as malware") {
		t.Fatalf("malware callout:\n%s", page)
	}
	for _, bad := range []string{"/simulate?eco=nope&value=1&unit=days", "/simulate?eco=npm&value=-1&unit=days", "/simulate?eco=npm&value=9999&unit=days"} {
		if code, _ := w.page(admin, bad); code != 400 {
			t.Errorf("%s: %d", bad, code)
		}
	}
	w.s.cfg.Allowed = []string{"@example.com"}
	if code, _ := w.page(w.sessionFor("dev@example.com"), "/simulate?code=cve&mode=block"); code != 200 {
		t.Fatalf("viewers can preview: %d", code)
	}
}
