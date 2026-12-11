// Package policy decides whether a release may be installed: held, refused or cleared, and why.
// It reads no network or database. The server gathers the facts and asks.
package policy

import (
	"strconv"
	"strings"
	"time"
)

// Verdict is the outcome for one version. Until is set only while a version is held.
type Verdict struct {
	OK      bool
	Rule    string
	Reason  string
	Until   time.Time
	Signals []Signal
}

// Status is the word used across the log and UI: cleared, held or refused.
func (v Verdict) Status() string {
	switch {
	case v.OK:
		return "cleared"
	case !v.Until.IsZero():
		return "held"
	}
	return "refused"
}

type Advisory struct {
	ID       string
	Summary  string
	Severity string   `json:",omitempty"`
	CVEs     []string `json:",omitempty"` // CVE ids OSV lists as the same issue
	Reported string   `json:",omitempty"` // when OSV published the report, RFC 3339
	Versions []string
	Ranges   []malRange
	All      bool // the record names no versions at all, so it covers the whole package
}

// malRange is one affected span. An empty end means every later version too.
type malRange struct {
	Introduced, Fixed, LastAffected string
}

func (m Advisory) Matches(version string) bool {
	if m.All {
		return true
	}
	for _, v := range m.Versions {
		if strings.EqualFold(trimV(v), trimV(version)) || samePEP440(v, version) {
			return true
		}
	}
	for _, r := range m.Ranges {
		if r.Contains(version) {
			return true
		}
	}
	return false
}

// samePEP440 lets a Python malware report written as 1.0.0-beta1 match the file version 1.0.0b1. An
// Advisory doesn't know its ecosystem, so this runs for all of them. It only ever adds matches.
func samePEP440(a, b string) bool {
	ca, ok := pep440Canonical(strings.ToLower(a))
	if !ok {
		return false
	}
	cb, ok := pep440Canonical(strings.ToLower(b))
	return ok && ca == cb
}

// trimV drops the v that Composer versions often carry, so v2.0.1 matches 2.0.1.
func trimV(v string) string {
	if len(v) > 1 && (v[0] == 'v' || v[0] == 'V') && v[1] >= '0' && v[1] <= '9' {
		return v[1:]
	}
	return v
}

func (r malRange) Contains(v string) bool {
	if cmp, ok := CompareVersions(v, r.Introduced); !ok {
		return true
	} else if cmp < 0 {
		return false
	}
	if r.LastAffected != "" {
		if cmp, ok := CompareVersions(v, r.LastAffected); ok && cmp > 0 {
			return false
		}
	}
	if r.Fixed != "" {
		if cmp, ok := CompareVersions(v, r.Fixed); ok && (cmp > 0 || strings.EqualFold(trimV(v), trimV(r.Fixed))) {
			return false
		}
	}
	return true
}

// CompareVersions orders by the leading numeric release, for both semver and PEP 440. Versions
// differing only in a suffix (1.0.0-rc1, 1.0.post1) compare equal, so range checks include them
// and uncertainty resolves to blocking. ok is false when a version can't be read, such as a
// PEP 440 epoch.
func CompareVersions(a, b string) (int, bool) {
	x, okA := releaseNumbers(a)
	y, okB := releaseNumbers(b)
	if !okA || !okB {
		return 0, false
	}
	for i := 0; i < max(len(x), len(y)); i++ {
		var p, q int
		if i < len(x) {
			p = x[i]
		}
		if i < len(y) {
			q = y[i]
		}
		if p != q {
			if p < q {
				return -1, true
			}
			return 1, true
		}
	}
	return 0, true
}

func releaseNumbers(v string) ([]int, bool) {
	v = trimV(v)
	if strings.Contains(v, "!") {
		return nil, false
	}
	end := strings.IndexFunc(v, func(c rune) bool { return c != '.' && (c < '0' || c > '9') })
	if end >= 0 {
		v = v[:end]
	}
	v = strings.TrimRight(v, ".")
	if v == "" {
		return nil, false
	}
	var out []int
	for _, part := range strings.Split(v, ".") {
		n, err := strconv.Atoi(part)
		if err != nil {
			return nil, false
		}
		out = append(out, n)
	}
	return out, true
}

type Override struct {
	Eco, Name, Version, Action, Reason, Actor string
	Owner                                     string // who answers for it, if not whoever set it
	CreatedAt, ExpiresAt                      time.Time
	Managed                                   bool // set in the config file
}

type Policy struct {
	Now         func() time.Time
	Quarantine  time.Duration
	Malware     []Advisory
	Vulns       []Advisory
	Rules       map[string]Rule
	TyposquatOf string
	Overrides   map[string]Override
	InUse       map[string]bool   // versions already stored, which is what makes a fix urgent for you
	Manifest    map[string]string // versions whose file doesn't match the registry's listing
	Provenance  map[string]Provenance
	// RequiredRepo is the repository a package must be built from, for releases published since
	// RequiredSince. A release with no finished provenance check doesn't satisfy it yet.
	RequiredRepo  string
	RequiredSince time.Time
}

// aiHold reports whether an override is a hold placed by an AI agent, and not a person's decision.
// takeoverSignals look like someone else publishing, which is exactly when a release shouldn't jump
// the queue, even if it's named as a fix.
var takeoverSignals = map[string]bool{"new-publisher": true, "install-script-added": true, "provenance-dropped": true, "dormant-release": true, "remote-dependency": true, ManifestMismatch: true, ProvenanceInvalid: true, ProvenanceRepo: true}

// overrideFor finds the exception for one version. A block also covers each PEP 440 spelling of that
// version, as a malware report does. An allow stays an exact match, so this can't widen one.
// Order: a person's block in any spelling, then the exact row, then an AI hold in another spelling.
func (p *Policy) overrideFor(version string) (Override, bool) {
	exact, ok := p.Overrides[version]
	var hold *Override
	for k, c := range p.Overrides {
		if k == "*" || c.Action != "block" || (k != version && !samePEP440(k, version)) {
			continue
		}
		if !c.AIHold() {
			return c, true
		}
		if k != version {
			hold = &c
		}
	}
	if !ok && hold != nil {
		return *hold, true
	}
	return exact, ok
}

// lateFile is how long after a version's first file another file still counts as part of that release.
const lateFile = 24 * time.Hour

// SecurityFix returns the vulnerability that makes this held release urgent, if there is one: a report
// at the rule's severity names it as the fix, and you already use a version that report affects.
func (p *Policy) SecurityFix(version string, signals []Signal) string {
	r := p.Rules[FastTrackRule]
	if r.Mode != ModeFastTrack || version == "" {
		return ""
	}
	for _, sig := range signals {
		if takeoverSignals[sig.Code] {
			return ""
		}
	}
	min := SeverityRank[r.Param]
	for _, v := range p.Vulns {
		if SeverityRank[strings.ToLower(v.Severity)] < min || v.Matches(version) {
			continue
		}
		named := false
		for _, rng := range v.Ranges {
			if rng.Fixed == "" {
				continue
			}
			if c, ok := CompareVersions(version, rng.Fixed); ok && c == 0 {
				named = true
			}
		}
		if !named {
			continue
		}
		for used := range p.InUse {
			if v.Matches(used) {
				return v.ID
			}
		}
	}
	return ""
}

func (o Override) AIHold() bool {
	return strings.HasPrefix(o.Actor, BotPrefix) && strings.HasPrefix(o.Reason, AIHoldPrefix)
}

// Check applies the rule order documented in PLAN.md.
func (p *Policy) Check(version string, published time.Time, facts Facts) Verdict {
	v, _ := p.Explain(version, published, facts)
	return v
}

// Step is one check in the order the policy runs them, with what it found.
type Step struct {
	Name   string
	Result string // pass: it didn't apply. decided: this step made the decision. skip: never reached.
	Detail string
}

// Explain makes the same decision as Check, and records each check on the way, so a page can show why.
// Check calls it, so the explanation can't drift from what clients get.
func (p *Policy) Explain(version string, published time.Time, facts Facts) (Verdict, []Step) {
	steps := []Step{
		{Name: "Blocked by a person, this version"},
		{Name: "Blocked by a person, whole package"},
		{Name: "Allowed by a person, this version"},
		{Name: "Known malware in OSV"},
		{Name: "File changed upstream"},
		{Name: "Allowed by a person, whole package"},
		{Name: "Version known"},
		{Name: "Publish time known"},
		{Name: "Risk rules set to block"},
		{Name: "Quarantine"},
	}
	at := 0
	pass := func(detail string) {
		steps[at].Result, steps[at].Detail = "pass", detail
		at++
	}
	decide := func(v Verdict, detail string) (Verdict, []Step) {
		steps[at].Result, steps[at].Detail = "decided", detail
		for i := at + 1; i < len(steps); i++ {
			steps[i].Result = "skip"
		}
		return v, steps
	}
	signals := p.SignalsFor(version, facts)
	if p.RequiredRepo != "" && !published.Before(p.RequiredSince) && p.Rules[ProvenanceRepo].Mode != ModeOff {
		if row, ok := p.Provenance[version]; !ok || row.Status == "pending" {
			signals = append(signals, Signal{Code: ProvenanceRepo, Detail: "this package must be built from a required repository, and this release's build hasn't been checked yet. Try again in a few minutes"})
		}
	}
	exact, hasExact := p.overrideFor(version)
	wild, hasWild := p.Overrides["*"]
	// A person's whole-package allow outranks an AI hold, because an AI can't override a person.
	if hasExact && exact.Action == "block" && !(exact.AIHold() && hasWild && wild.Action == "allow") {
		return decide(Verdict{Rule: "override", Reason: "blocked by " + exact.Actor + ": " + exact.Reason}, exact.Actor)
	}
	pass("none")
	if hasWild && wild.Action == "block" {
		return decide(Verdict{Rule: "override", Reason: "package blocked by " + wild.Actor + ": " + wild.Reason}, wild.Actor)
	}
	pass("none")
	if hasExact && exact.Action == "allow" {
		return decide(Verdict{OK: true, Rule: "override", Reason: "allowed by " + exact.Actor + ": " + exact.Reason, Signals: signals}, exact.Actor)
	}
	pass("none")
	for _, m := range p.Malware {
		if m.Matches(version) {
			reason := "known malware (" + m.ID + ")"
			if m.Summary != "" {
				reason += ": " + m.Summary
			}
			return decide(Verdict{Rule: "malware", Reason: reason}, m.ID)
		}
	}
	pass("none")
	if facts.Refuse != "" {
		return decide(Verdict{Rule: "changed-upstream", Reason: facts.Refuse}, "changed")
	}
	pass("no")
	if hasWild && wild.Action == "allow" {
		return decide(Verdict{OK: true, Rule: "override", Reason: "package allowed by " + wild.Actor + ": " + wild.Reason, Signals: signals}, wild.Actor)
	}
	pass("none")
	if version == "" {
		return decide(Verdict{Rule: "no-version", Reason: "could not determine the version from the filename"}, "no")
	}
	pass("yes")
	if published.IsZero() {
		return decide(Verdict{Rule: "no-publish-time", Reason: "the registry gives no publish time, so its age cannot be verified"}, "no")
	}
	pass("yes")
	for _, sig := range signals {
		if p.Rules[sig.Code].Mode == ModeBlock {
			return decide(Verdict{Rule: sig.Code, Reason: "blocked by the " + strings.ToLower(RuleLabel(sig.Code)) + " rule: " + sig.Detail, Signals: signals}, sig.Code)
		}
	}
	pass("none")
	if until := published.Add(p.Quarantine); p.Now().Before(until) {
		late := !facts.FirstFile.IsZero() && published.After(facts.FirstFile.Add(lateFile))
		if id := p.SecurityFix(version, signals); id != "" && !late {
			return decide(Verdict{OK: true, Rule: FastTrackRule, Reason: "fast-tracked out of quarantine as the fix for " + id, Signals: signals}, "fast-tracked")
		}
		return decide(Verdict{Rule: "quarantine", Until: until, Reason: "in quarantine until " + until.UTC().Format("2006-01-02 15:04 UTC"), Signals: signals}, "until "+until.UTC().Format("2 Jan 15:04"))
	}
	return decide(Verdict{OK: true, Rule: "age", Reason: "past the quarantine window with no malware reports", Signals: signals}, "served")
}

// Sev is the severity as people read it, or nothing if the report doesn't give one.
func (e Advisory) Sev() string { return strings.ToLower(e.Severity) }

// BotPrefix marks a token for a CI system or service, so the record names the system, not whoever
// happened to create its token.
const BotPrefix = "bot:"

const AIHoldPrefix = "AI hold: "

// ReportedAt is when a report was published, or zero if it doesn't say or can't be read.
func (e Advisory) ReportedAt() time.Time {
	t, err := time.Parse(time.RFC3339, e.Reported)
	if err != nil {
		return time.Time{}
	}
	return t
}
