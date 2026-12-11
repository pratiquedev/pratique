package policy

import (
	"bufio"
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Signal is a risk found in a version. Depending on its rule, it's ignored, shown or blocking.
type Signal struct {
	Code   string
	Detail string
}

// Facts is what a registry's metadata says about one version, beyond its age.
type Facts struct {
	License string
	Signals []Signal
	Refuse  string // a registry-level finding that blocks regardless of rules
	// Established means a long release history. Typosquats are nearly always new, while an old,
	// busy package that happens to be one edit from another isn't imitating it.
	Established bool
	ReleaseGap  time.Duration // since the version before it, for a recent release
	Idle        time.Duration // since the package's newest release
	Deprecated  string        // what the maintainer says, if they've deprecated it
	// FirstFile is when the version's first file was published, where a version has several (PyPI).
	// A file added to a version long after that isn't the fix a report named.
	FirstFile time.Time
}

// establishedAge and EstablishedReleases define a long history for typosquat checks.
const (
	establishedAge      = 365 * 24 * time.Hour
	EstablishedReleases = 5
)

func IsEstablished(first time.Time, releases int, now time.Time) bool {
	return !first.IsZero() && releases >= EstablishedReleases && now.Sub(first) > establishedAge
}

// WorthLogging decides whether withholding versions from metadata goes in the audit log. Nobody needs
// to hear that a 2016 release of a package was left out. It matters when it changes what clients get,
// because the withheld version is newer than anything offered, or when it's reported malware.
func WorthLogging(v Verdict, withheldAt, newestOffered time.Time) bool {
	return v.Rule == "malware" || newestOffered.IsZero() || !withheldAt.Before(newestOffered)
}

const (
	ModeOff   = "off"
	ModeWarn  = "warn"
	ModeBlock = "block"
	// ModeFastTrack is only for the rule that shortens quarantine.
	ModeFastTrack = "fast-track"
	FastTrackRule = "security-fast-track"
)

// SignalWindow limits history-based signals to recent releases. A maintainer change from three
// years ago isn't an attack in progress, and flagging it would bury the ones that might be.
const SignalWindow = 90 * 24 * time.Hour

type RuleDef struct {
	Code, Label, Help string
	Applies           string
	ParamLabel        string // empty when the rule takes no parameter
	DefaultParam      string
	DefaultMode       string   // warn unless a rule says otherwise
	ParamKind         string   // severity, number or empty for free text
	ParamUnit         string   // what a number counts
	Modes             []string // what it can be set to, if not off, warn or block
	Quarantine        bool     // it changes quarantine, so it's shown there and not among the risk rules
	Group             string   // the heading it's under on the Settings page
}

func (d RuleDef) ModeList() []string {
	if d.Modes != nil {
		return d.Modes
	}
	return []string{ModeOff, ModeWarn, ModeBlock}
}

func (d RuleDef) ValidMode(mode string) bool { return slices.Contains(d.ModeList(), mode) }

// ValidParam says what's wrong with a rule's parameter, or nothing.
func (d RuleDef) ValidParam(param string) string {
	switch d.ParamKind {
	case "severity":
		if _, ok := SeverityRank[param]; !ok || param == "medium" {
			return "Choose a severity of low, moderate, high or critical."
		}
	case "number":
		if n, err := strconv.Atoi(param); err != nil || n < 1 || n > 120 {
			return "Enter a whole number from 1 to 120."
		}
	}
	return ""
}

// ParamNumber is a number rule's setting, falling back to its default if an old value is unusable.
func (r Rule) ParamNumber() int {
	if n, err := strconv.Atoi(r.Param); err == nil && n > 0 {
		return n
	}
	n, _ := strconv.Atoi(r.DefaultParam)
	return n
}

// RuleGroupOrder is the order of the Settings page: most certain first.
var RuleGroupOrder = []string{"Known risks", "Signs of a takeover", "Code that runs at install", "Package health"}

var RuleDefs = []RuleDef{
	{Code: "remote-dependency", Group: "Known risks", Label: "Remote dependencies", Help: "The package depends on a URL or Git repository. npm fetches those directly, skipping every check here, which is why this rule starts on block.",
		Applies: "npm", DefaultMode: ModeBlock},
	{Code: "cve", Group: "Known risks", Label: "Known vulnerabilities", Help: "The version is affected by a published vulnerability at or above this severity. Blocking steers installs to a patched version, but refuses lockfiles pinned to an affected one.",
		Applies: "npm, Python, Composer", ParamLabel: "Minimum severity", DefaultParam: "high", ParamKind: "severity"},
	{Code: "dormant-release", Group: "Signs of a takeover", Label: "Sudden release after silence", Help: "A recent version arrived after a long gap since the one before it. Hijacked accounts often wake up old packages, though a maintainer returning looks the same.",
		Applies: "npm, Python, Composer", ParamLabel: "Silent for at least", DefaultParam: "12", ParamKind: "number", ParamUnit: "months"},
	{Code: "deprecated", Group: "Package health", Label: "Deprecated or abandoned", Help: "The maintainer has marked this version deprecated or yanked, or the whole package abandoned.",
		Applies: "npm, Python, Composer"},
	{Code: "unmaintained", Group: "Package health", Label: "Unmaintained", Help: "The package has had no release for a long time. Many finished libraries look like this, so this rule starts off.",
		Applies: "npm, Python, Composer", ParamLabel: "No release for", DefaultParam: "2", ParamKind: "number", ParamUnit: "years", DefaultMode: ModeOff},
	{Code: FastTrackRule, Label: "Fast-track security fixes", Help: "A held release skips the rest of its quarantine if a vulnerability report names it as the fix, at or above this severity, and you already use an affected version. It doesn't skip anything else, and a release that looks like an account takeover still waits.",
		Applies: "npm, Python, Composer", ParamLabel: "Minimum severity", DefaultParam: "high", ParamKind: "severity", DefaultMode: ModeOff, Modes: []string{ModeOff, ModeFastTrack}, Quarantine: true},
	{Code: ProvenanceInvalid, Group: "Signs of a takeover", Label: "Provenance doesn't verify", Help: "A release claims a signed record of where it was built, and the signature fails or doesn't cover this file. Honest releases should never do this, so consider blocking.",
		Applies: "npm, Python"},
	{Code: ProvenanceRepo, Group: "Signs of a takeover", Label: "Built from another repository", Help: "A verified release was built from a different repository than the one before it, or than the one you've required on the package's page.",
		Applies: "npm, Python"},
	{Code: ManifestMismatch, Group: "Signs of a takeover", Label: "Manifest mismatch", Help: "A downloaded file has something the registry's listing hides, such as an install script or a dependency. Pratique checks after a client's first download, so blocking stops later downloads, not the first.",
		Applies: "npm"},
	{Code: "install-script", Group: "Code that runs at install", Label: "Install scripts", Help: "The package runs code during install. Many legitimate packages do this, and so does most npm malware.",
		Applies: "npm"},
	{Code: "install-script-added", Group: "Signs of a takeover", Label: "Install script newly added", Help: "A recent version runs code during install, and the version before it didn't.",
		Applies: "npm"},
	{Code: "composer-plugin", Group: "Code that runs at install", Label: "Composer plugins", Help: "The package is a plugin, which runs code during install. Scripts in dependencies never run, so plugins are the risk to watch.",
		Applies: "Composer"},
	{Code: "new-publisher", Group: "Signs of a takeover", Label: "New publisher", Help: "A recent version was published by an account that hasn't published this package before.",
		Applies: "npm"},
	{Code: "provenance-dropped", Group: "Signs of a takeover", Label: "Provenance dropped", Help: "A recent version has no build provenance, and the version before it did. Stolen tokens often publish this way.",
		Applies: "npm, Python"},
	{Code: "typosquat", Group: "Known risks", Label: "Possible typosquat", Help: "The package name is one small edit from a popular package.",
		Applies: "npm, Python, Composer"},
	{Code: "license", Group: "Known risks", Label: "License deny list", Help: "The license is on your list. Separate entries with commas, such as AGPL-3.0, GPL-3.0. Add \"unknown\" to include packages with no license. Python uses the newest release's license for every version.",
		Applies: "npm, Python, Composer", ParamLabel: "Denied licenses"},
}

func RuleLabel(code string) string {
	for _, d := range RuleDefs {
		if d.Code == code {
			return d.Label
		}
	}
	return code
}

type Rule struct {
	RuleDef
	Mode    string
	Param   string
	Actor   string
	Saved   bool
	Managed bool // set in the config file, so read-only in the UI
}

var SeverityRank = map[string]int{"low": 1, "moderate": 2, "medium": 2, "high": 3, "critical": 4}

// VulnHits lists the reports that affect a version at or above the rule's severity, worst first.
func (p *Policy) VulnHits(version string) []Advisory {
	r := p.Rules["cve"]
	if r.Mode == ModeOff {
		return nil
	}
	min := SeverityRank[r.Param]
	var hits []Advisory
	for _, v := range p.Vulns {
		if SeverityRank[v.Sev()] >= min && v.Matches(version) {
			hits = append(hits, v)
		}
	}
	sort.SliceStable(hits, func(i, j int) bool { return SeverityRank[hits[i].Sev()] > SeverityRank[hits[j].Sev()] })
	return hits
}

// SignalsFor adds the signals that depend on policy, and drops those whose rule is off.
func (p *Policy) SignalsFor(version string, facts Facts) []Signal {
	all := slices.Clone(facts.Signals)
	if r := p.Rules["dormant-release"]; r.Mode != ModeOff {
		if months := r.ParamNumber(); facts.ReleaseGap >= time.Duration(months)*30*24*time.Hour {
			all = append(all, Signal{Code: "dormant-release", Detail: fmt.Sprintf("released after %d months of silence", int(facts.ReleaseGap/(30*24*time.Hour)))})
		}
	}
	if r := p.Rules["unmaintained"]; r.Mode != ModeOff {
		if years := r.ParamNumber(); facts.Idle >= time.Duration(years)*365*24*time.Hour {
			all = append(all, Signal{Code: "unmaintained", Detail: fmt.Sprintf("no release for %d years", int(facts.Idle/(365*24*time.Hour)))})
		}
	}
	if row, ok := p.Provenance[version]; ok {
		all = append(all, provenanceSignals(row, p.Rules)...)
	}
	if detail := p.Manifest[version]; detail != "" && p.Rules[ManifestMismatch].Mode != ModeOff {
		all = append(all, Signal{Code: ManifestMismatch, Detail: detail})
	}
	if p.Rules["deprecated"].Mode != ModeOff && facts.Deprecated != "" {
		all = append(all, Signal{Code: "deprecated", Detail: facts.Deprecated})
	}
	if hits := p.VulnHits(version); len(hits) > 0 {
		detail := fmt.Sprintf("%s (%s): %s", hits[0].ID, hits[0].Sev(), hits[0].Summary)
		if len(hits) > 1 {
			detail += fmt.Sprintf(", and %d more", len(hits)-1)
		}
		all = append(all, Signal{Code: "cve", Detail: detail})
	}
	if r := p.Rules["license"]; r.Param != "" && LicenseDenied(facts.License, r.Param) {
		license := facts.License
		if license == "" {
			license = "unknown"
		}
		all = append(all, Signal{Code: "license", Detail: "the license is " + license})
	}
	if p.TyposquatOf != "" && !facts.Established {
		all = append(all, Signal{Code: "typosquat", Detail: "the name is very close to the popular package " + p.TyposquatOf})
	}
	out := all[:0]
	for _, sig := range all {
		if p.Rules[sig.Code].Mode != ModeOff {
			out = append(out, sig)
		}
	}
	return out
}

var licenseSplit = regexp.MustCompile(`(?i)\s+or\s+`)

// LicenseDenied reads an SPDX-style expression. With "A OR B" the user may choose either, so it's
// denied only when every alternative is. Matching by prefix covers GPL-3.0 and GPL-3.0-only, and
// doesn't confuse GPL-3.0 with AGPL-3.0.
func LicenseDenied(license, denyList string) bool {
	var deny []string
	for _, d := range csvList(strings.ToLower(denyList)) {
		deny = append(deny, d)
	}
	license = strings.ToLower(strings.TrimSpace(license))
	if license == "" {
		return slices.Contains(deny, "unknown")
	}
	for _, alt := range licenseSplit.Split(license, -1) {
		denied := false
		for _, tok := range strings.FieldsFunc(alt, func(c rune) bool { return c == ' ' || c == '(' || c == ')' }) {
			if tok == "and" || tok == "with" {
				continue
			}
			for _, d := range deny {
				denied = denied || strings.HasPrefix(tok, d)
			}
		}
		if !denied {
			return false
		}
	}
	return true
}

//go:embed popular.txt
var PopularData string

var (
	popularOnce sync.Once
	popular     map[string][]string
	popularSet  map[string]bool
)

func loadPopular() {
	popular, popularSet = map[string][]string{}, map[string]bool{}
	sc := bufio.NewScanner(strings.NewReader(PopularData))
	for sc.Scan() {
		eco, name, ok := strings.Cut(sc.Text(), " ")
		if ok {
			popular[eco] = append(popular[eco], name)
			popularSet[eco+" "+name] = true
		}
	}
}

// TyposquatTarget returns the popular package a name imitates, if any. Very short names are
// skipped, because too many legitimate packages sit one edit away from them.
func TyposquatTarget(eco, name string) string {
	popularOnce.Do(loadPopular)
	if popularSet[eco+" "+name] {
		return ""
	}
	squashed := squashName(name)
	for _, p := range popular[eco] {
		if len(p) < 5 {
			continue
		}
		if squashName(p) == squashed || WithinOneEdit(name, p) {
			return p
		}
	}
	return ""
}

// squashName catches react_dom and reactdom, which imitate react-dom.
func squashName(s string) string {
	return strings.NewReplacer("-", "", "_", "", ".", "").Replace(s)
}

// WithinOneEdit is true for one insertion, deletion, replacement or adjacent swap.
func WithinOneEdit(a, b string) bool {
	if a == b {
		return true
	}
	la, lb := len(a), len(b)
	if la > lb {
		a, b, la, lb = b, a, lb, la
	}
	if lb-la > 1 {
		return false
	}
	i := 0
	for i < la && a[i] == b[i] {
		i++
	}
	if la == lb {
		if a[i+1:] == b[i+1:] {
			return true
		}
		return i+1 < la && a[i] == b[i+1] && a[i+1] == b[i] && a[i+2:] == b[i+2:]
	}
	return a[i:] == b[i+1:]
}

// RecentGap is how long a recent release's package had been silent. An old gap isn't news.
func RecentGap(previous, at, now time.Time) time.Duration {
	if previous.IsZero() || at.IsZero() || now.Sub(at) >= SignalWindow {
		return 0
	}
	return at.Sub(previous)
}

const MaxDeprecationText = 200

// NPMDeprecated reads a version's deprecation message, which its author wrote. npm treats an empty
// string as not deprecated.
func NPMDeprecated(raw json.RawMessage) string {
	var msg string
	if json.Unmarshal(raw, &msg) != nil || strings.TrimSpace(msg) == "" {
		return ""
	}
	return ClampText(msg)
}

func ClampText(msg string) string {
	msg = strings.ToValidUTF8(strings.TrimSpace(msg), "")
	if len(msg) > MaxDeprecationText {
		msg = strings.ToValidUTF8(msg[:MaxDeprecationText], "") + "..."
	}
	return msg
}

// RemoteDependency recognizes dependency specs npm fetches from outside the registry. Registry specs
// are version ranges, tags and npm: aliases. Anything with a slash or a colon is treated as remote,
// which covers forms without a URL, such as gist:11081aaa281 and user/repo.
func RemoteDependency(spec string) bool {
	spec = strings.TrimSpace(spec)
	if strings.HasPrefix(spec, "npm:") || strings.HasPrefix(spec, "workspace:") {
		return false
	}
	return strings.ContainsAny(spec, "/:\\")
}

// RemoteDependencySignals reads one dependency list. What can't be read counts as remote, because
// there's no telling what npm would make of it. Very old packages list names in an array.
func RemoteDependencySignals(field string, raw json.RawMessage) []Signal {
	var out []Signal
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var names []string
	if json.Unmarshal(raw, &names) == nil {
		for _, n := range names {
			if RemoteDependency(n) {
				out = append(out, Signal{Code: "remote-dependency", Detail: "a dependency is fetched from " + n})
			}
		}
		return out
	}
	var deps map[string]json.RawMessage
	if err := json.Unmarshal(raw, &deps); err != nil {
		return []Signal{{Code: "remote-dependency", Detail: "the " + field + " list can't be read"}}
	}
	sorted := make([]string, 0, len(deps))
	for name := range deps {
		sorted = append(sorted, name)
	}
	sort.Strings(sorted)
	for _, name := range sorted {
		var spec string
		if err := json.Unmarshal(deps[name], &spec); err != nil {
			out = append(out, Signal{Code: "remote-dependency", Detail: "the version of " + name + " can't be read"})
		} else if RemoteDependency(spec) {
			out = append(out, Signal{Code: "remote-dependency", Detail: name + " is fetched from " + spec})
		}
	}
	return out
}

// NPMLicense reads the modern string form and the legacy {"type": ...} form.
func NPMLicense(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var o struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(raw, &o) == nil {
		return o.Type
	}
	return ""
}

type Provenance struct {
	Version, Status        string
	Repo, Workflow, Commit string
	Detail                 string
	Published              time.Time
	ChangedFrom            string // the repository the release before it was built from, if different
	PinMismatch            bool
}

// CommitShort is the part of a commit people recognise.
func (p Provenance) CommitShort() string {
	if len(p.Commit) > 12 {
		return p.Commit[:12]
	}
	return p.Commit
}

// RepoName drops the scheme, which is the same for nearly every repository.
func (p Provenance) RepoName() string { return strings.TrimPrefix(p.Repo, "https://") }

const ManifestMismatch = "manifest-mismatch"

const ProvenanceInvalid = "provenance-invalid"

const ProvenanceRepo = "provenance-repo"

// provenanceSignals are the warnings a release's provenance raises.
func provenanceSignals(p Provenance, rules map[string]Rule) []Signal {
	var out []Signal
	if p.Status == "invalid" && rules[ProvenanceInvalid].Mode != ModeOff {
		detail := p.Detail
		if detail == "" {
			detail = "the signature doesn't verify"
		}
		out = append(out, Signal{Code: ProvenanceInvalid, Detail: detail})
	}
	if rules[ProvenanceRepo].Mode != ModeOff {
		switch {
		case p.PinMismatch && p.Status != "verified":
			out = append(out, Signal{Code: ProvenanceRepo, Detail: "this package must be built from a required repository, and this release has no verifiable build"})
		case p.PinMismatch:
			out = append(out, Signal{Code: ProvenanceRepo, Detail: "built from " + p.RepoName() + ", not the required repository"})
		case p.ChangedFrom != "":
			out = append(out, Signal{Code: ProvenanceRepo, Detail: "built from " + p.RepoName() + ", and the release before it from " + strings.TrimPrefix(p.ChangedFrom, "https://")})
		}
	}
	return out
}

func csvList(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
