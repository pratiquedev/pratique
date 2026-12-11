package server

import (
	"net/url"
	"strings"
	"testing"
)

// Who blocked a version is identifying, so every tool hides it from a token without the who-pulled permission.
func TestAgentToolsHideWhoBlockedAVersion(t *testing.T) {
	const email = "boss@example.com"
	w := newWorld(t)
	w.s.cfg.Allowed = []string{"@example.com"}
	w.s.cfg.Admins = []string{email}
	w.addNPMSpec("blockme", []npmSpec{{Version: "1.0.0", Time: days(90), Publisher: "a"}, {Version: "1.0.1", Time: days(60), Publisher: "a"}})
	boss := w.sessionFor(email)
	if code, body, _ := w.form(boss, "/overrides", url.Values{"eco": {"npm"}, "name": {"blockme"}, "version": {"1.0.1"}, "action": {"block"}, "reason": {"verify dummy reason"}}); code != 303 {
		t.Fatalf("setup block: %d %s", code, body)
	}
	if code, _ := w.get("/npm/blockme/-/blockme-1.0.1.tgz"); code != 403 {
		t.Fatalf("setup: the blocked version should be refused: %d", code)
	}

	weak := w.agent(w.agentToken(url.Values{"name": {"weak"}}))
	strong := w.agent(w.agentToken(url.Values{"name": {"strong"}, "who_pulled": {"on"}}))
	for _, tool := range []string{"get_release", "diff_release"} {
		if out, _ := toolText(t, weak, tool, rel("blockme", "1.0.1")); strings.Contains(out, email) {
			t.Errorf("%s shows the address to a token without who_pulled: %s", tool, out)
		}
	}
	if out := callOK(t, weak, "list_triage_queue", map[string]any{}); strings.Contains(out, email) || !strings.Contains(out, "blocked by a person") {
		t.Errorf("list_triage_queue for a token without who_pulled: %s", out)
	}
	if out := callOK(t, strong, "list_triage_queue", map[string]any{}); !strings.Contains(out, "blocked by "+email) {
		t.Errorf("list_triage_queue for a token with who_pulled: %s", out)
	}
}
