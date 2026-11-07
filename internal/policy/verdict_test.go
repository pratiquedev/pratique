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
