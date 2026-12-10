package policy

import (
	"testing"
	"time"
)

// The order of the checks is the policy, so it's pinned here without a server.
func TestCheckOrder(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	old, fresh := now.Add(-30*24*time.Hour), now.Add(-24*time.Hour)
	malware := []Advisory{{ID: "MAL-1", Summary: "Malicious code", Versions: []string{"1.0.0"}}}
	base := func() *Policy {
		return &Policy{Now: func() time.Time { return now }, Quarantine: 7 * 24 * time.Hour, Rules: map[string]Rule{}, Overrides: map[string]Override{}}
	}
	cases := []struct {
		name    string
		setup   func(*Policy)
		version string
		at      time.Time
		facts   Facts
		ok      bool
		rule    string
	}{
		{"an old clean release is cleared", nil, "1.0.0", old, Facts{}, true, "age"},
		{"a new release is held", nil, "1.0.0", fresh, Facts{}, false, "quarantine"},
		{"malware is refused however old", func(p *Policy) { p.Malware = malware }, "1.0.0", old, Facts{}, false, "malware"},
		{"a person's block beats everything", func(p *Policy) {
			p.Overrides["1.0.0"] = Override{Version: "1.0.0", Action: "block", Actor: "alice", Reason: "no"}
		}, "1.0.0", old, Facts{}, false, "override"},
		{"a block covers another spelling of the version", func(p *Policy) {
			p.Overrides["1.0.0"] = Override{Version: "1.0.0", Action: "block", Actor: "alice", Reason: "no"}
		}, "1.0", old, Facts{}, false, "override"},
		{"an allow doesn't cover another spelling", func(p *Policy) {
			p.Malware = []Advisory{{ID: "MAL-2", Summary: "Malicious code", Versions: []string{"1.0"}}}
			p.Overrides["1.0.0"] = Override{Version: "1.0.0", Action: "allow", Actor: "alice", Reason: "false positive"}
		}, "1.0", old, Facts{}, false, "malware"},
		{"allowing a version beats malware", func(p *Policy) {
			p.Malware = malware
			p.Overrides["1.0.0"] = Override{Version: "1.0.0", Action: "allow", Actor: "alice", Reason: "false positive"}
		}, "1.0.0", old, Facts{}, true, "override"},
		{"allowing the whole package doesn't beat malware", func(p *Policy) {
			p.Malware = malware
			p.Overrides["*"] = Override{Version: "*", Action: "allow", Actor: "alice", Reason: "trusted"}
		}, "1.0.0", old, Facts{}, false, "malware"},
		{"a changed file is refused", nil, "1.0.0", old, Facts{Refuse: "the registry changed it"}, false, "changed-upstream"},
		{"no version is refused", nil, "", old, Facts{}, false, "no-version"},
		{"no publish time is refused", nil, "1.0.0", time.Time{}, Facts{}, false, "no-publish-time"},
	}
	for _, c := range cases {
		p := base()
		if c.setup != nil {
			c.setup(p)
		}
		v := p.Check(c.version, c.at, c.facts)
		if v.OK != c.ok || v.Rule != c.rule {
			t.Errorf("%s: got ok=%v rule=%q (%s)", c.name, v.OK, v.Rule, v.Reason)
		}
	}
}

// The explanation names the step that decided, and nothing after it ran.
func TestExplainMarksTheDecidingStep(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	p := &Policy{Now: func() time.Time { return now }, Quarantine: 7 * 24 * time.Hour, Rules: map[string]Rule{}, Overrides: map[string]Override{},
		Malware: []Advisory{{ID: "MAL-9", Versions: []string{"2.0.0"}}}}
	for _, c := range []struct {
		version string
		at      time.Time
		step    string
	}{
		{"2.0.0", now.Add(-30 * 24 * time.Hour), "Known malware in OSV"},
		{"1.0.0", now.Add(-time.Hour), "Quarantine"},
		{"1.0.0", time.Time{}, "Publish time known"},
	} {
		v, steps := p.Explain(c.version, c.at, Facts{})
		if got := p.Check(c.version, c.at, Facts{}); got.Rule != v.Rule || got.OK != v.OK || got.Reason != v.Reason {
			t.Fatal("Explain and Check must agree")
		}
		decided := 0
		after := false
		for _, s := range steps {
			switch {
			case s.Result == "decided":
				decided++
				if s.Name != c.step {
					t.Errorf("%s: decided at %q, want %q", c.version, s.Name, c.step)
				}
				after = true
			case after && s.Result != "skip":
				t.Errorf("%s: %q ran after the decision", c.version, s.Name)
			case !after && s.Result != "pass":
				t.Errorf("%s: %q before the decision is %q", c.version, s.Name, s.Result)
			}
		}
		if decided != 1 {
			t.Errorf("%s: %d deciding steps", c.version, decided)
		}
	}
}

// A release of a pinned package isn't cleared until its build has been checked.
func TestRequiredRepoWaitsForTheCheck(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	old := now.Add(-30 * 24 * time.Hour)
	p := &Policy{Now: func() time.Time { return now }, Quarantine: 7 * 24 * time.Hour, Overrides: map[string]Override{},
		Rules: map[string]Rule{ProvenanceRepo: {Mode: ModeBlock}}, RequiredRepo: "https://github.com/acme/widget", RequiredSince: old.Add(-time.Hour),
		Provenance: map[string]Provenance{"1.0.0": {Status: "pending"}, "1.1.0": {Status: "verified", Repo: "https://github.com/acme/widget"}}}
	for version, ok := range map[string]bool{"1.0.0": false, "2.0.0-rc.1": false, "1.1.0": true} {
		if v := p.Check(version, old, Facts{}); v.OK != ok {
			t.Errorf("%s: got %+v", version, v)
		}
	}
	p.RequiredSince = now // releases from before the pin aren't held
	if v := p.Check("2.0.0-rc.1", old, Facts{}); !v.OK {
		t.Errorf("a release from before the pin: %+v", v)
	}
}
