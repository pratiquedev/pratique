package server

import (
	"bufio"
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/mod/semver"
)

// riskSignal is a risk found in a version. Depending on its rule, it's ignored, shown or blocking.
type riskSignal struct {
	Code   string
	Detail string
}

// versionFacts is what a registry's metadata says about one version, beyond its age.
type versionFacts struct {
	License string
	Signals []riskSignal
	Refuse  string // a registry-level finding that blocks regardless of rules
	// Established means a long release history. Typosquats are nearly always new, while an old,
	// busy package that happens to be one edit from another isn't imitating it.
	Established bool
	ReleaseGap  time.Duration // since the version before it, for a recent release
	Idle        time.Duration // since the package's newest release
	Deprecated  string        // what the maintainer says, if they've deprecated it
}

// establishedAge and establishedReleases define a long history for typosquat checks.
const (
	establishedAge      = 365 * 24 * time.Hour
	establishedReleases = 5
)

func isEstablished(first time.Time, releases int, now time.Time) bool {
	return !first.IsZero() && releases >= establishedReleases && now.Sub(first) > establishedAge
}

// worthLogging decides whether withholding versions from metadata goes in the audit log. Nobody needs
// to hear that a 2016 release of a package was left out. It matters when it changes what clients get,
// because the withheld version is newer than anything offered, or when it's reported malware.
func worthLogging(v verdict, withheldAt, newestOffered time.Time) bool {
	return v.Rule == "malware" || newestOffered.IsZero() || !withheldAt.Before(newestOffered)
}

const (
	modeOff   = "off"
	modeWarn  = "warn"
	modeBlock = "block"
	// modeFastTrack is only for the rule that shortens quarantine.
	modeFastTrack = "fast-track"
	fastTrackRule = "security-fast-track"
)

// signalWindow limits history-based signals to recent releases. A maintainer change from three
// years ago isn't an attack in progress, and flagging it would bury the ones that might be.
const signalWindow = 90 * 24 * time.Hour

type ruleDef struct {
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

func (d ruleDef) ModeList() []string {
	if d.Modes != nil {
		return d.Modes
	}
	return []string{modeOff, modeWarn, modeBlock}
}

func (d ruleDef) validMode(mode string) bool { return slices.Contains(d.ModeList(), mode) }

// validParam says what's wrong with a rule's parameter, or nothing.
func (d ruleDef) validParam(param string) string {
	switch d.ParamKind {
	case "severity":
		if _, ok := severityRank[param]; !ok || param == "medium" {
			return "Choose a severity of low, moderate, high or critical."
		}
	case "number":
		if n, err := strconv.Atoi(param); err != nil || n < 1 || n > 120 {
			return "Enter a whole number from 1 to 120."
		}
	}
	return ""
}

// paramNumber is a number rule's setting, falling back to its default if an old value is unusable.
func (r rule) paramNumber() int {
	if n, err := strconv.Atoi(r.Param); err == nil && n > 0 {
		return n
	}
	n, _ := strconv.Atoi(r.DefaultParam)
	return n
}

// ruleGroupOrder is the order of the Settings page: most certain first.
var ruleGroupOrder = []string{"Known risks", "Signs of a takeover", "Code that runs at install", "Package health"}

var ruleDefs = []ruleDef{
	{Code: "remote-dependency", Group: "Known risks", Label: "Remote dependencies", Help: "The package depends on a URL or Git repository. npm fetches those directly, skipping every check here, which is why this rule starts on block.",
		Applies: "npm", DefaultMode: modeBlock},
	{Code: "cve", Group: "Known risks", Label: "Known vulnerabilities", Help: "The version is affected by a published vulnerability at or above this severity. Blocking steers installs to a patched version, but refuses lockfiles pinned to an affected one.",
		Applies: "npm, Python, Composer", ParamLabel: "Minimum severity", DefaultParam: "high", ParamKind: "severity"},
	{Code: "dormant-release", Group: "Signs of a takeover", Label: "Sudden release after silence", Help: "A recent version arrived after a long gap since the one before it. Hijacked accounts often wake up old packages, though a maintainer returning looks the same.",
		Applies: "npm, Python, Composer", ParamLabel: "Silent for at least", DefaultParam: "12", ParamKind: "number", ParamUnit: "months"},
	{Code: "deprecated", Group: "Package health", Label: "Deprecated or abandoned", Help: "The maintainer has marked this version deprecated or yanked, or the whole package abandoned.",
		Applies: "npm, Python, Composer"},
	{Code: "unmaintained", Group: "Package health", Label: "Unmaintained", Help: "The package has had no release for a long time. Many finished libraries look like this, so this rule starts off.",
		Applies: "npm, Python, Composer", ParamLabel: "No release for", DefaultParam: "2", ParamKind: "number", ParamUnit: "years", DefaultMode: modeOff},
	{Code: fastTrackRule, Label: "Fast-track security fixes", Help: "A held release skips the rest of its quarantine if a vulnerability report names it as the fix, at or above this severity, and you already use an affected version. It doesn't skip anything else, and a release that looks like an account takeover still waits.",
		Applies: "npm, Python, Composer", ParamLabel: "Minimum severity", DefaultParam: "high", ParamKind: "severity", DefaultMode: modeOff, Modes: []string{modeOff, modeFastTrack}, Quarantine: true},
	{Code: provenanceInvalid, Group: "Signs of a takeover", Label: "Provenance doesn't verify", Help: "A release claims a signed record of where it was built, and the signature fails or doesn't cover this file. Honest releases should never do this, so consider blocking.",
		Applies: "npm, Python"},
	{Code: provenanceRepo, Group: "Signs of a takeover", Label: "Built from another repository", Help: "A verified release was built from a different repository than the one before it, or than the one you've required on the package's page.",
		Applies: "npm, Python"},
	{Code: manifestMismatch, Group: "Signs of a takeover", Label: "Manifest mismatch", Help: "A downloaded file has something the registry's listing hides, such as an install script or a dependency. Pratique checks after a client's first download, so blocking stops later downloads, not the first.",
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

func ruleLabel(code string) string {
	for _, d := range ruleDefs {
		if d.Code == code {
			return d.Label
		}
	}
	return code
}

type rule struct {
	ruleDef
	Mode    string
	Param   string
	Actor   string
	Saved   bool
	Managed bool // set in the config file, so read-only in the UI
}

func (s *Server) rules(ctx context.Context) (map[string]rule, error) {
	out := make(map[string]rule, len(ruleDefs))
	for _, d := range ruleDefs {
		mode := d.DefaultMode
		if mode == "" {
			mode = modeWarn
		}
		out[d.Code] = rule{ruleDef: d, Mode: mode, Param: d.DefaultParam}
	}
	rows, err := s.db.QueryContext(ctx, `SELECT code, mode, param, actor FROM rules`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var code, mode, param, actor string
		if err := rows.Scan(&code, &mode, &param, &actor); err != nil {
			return nil, err
		}
		if r, ok := out[code]; ok {
			r.Mode, r.Param, r.Actor, r.Saved = mode, param, actor, true
			out[code] = r
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if s.cfg.Managed != nil {
		for code, r := range s.cfg.Managed.Rules {
			out[code] = r
		}
	}
	return out, nil
}

var severityRank = map[string]int{"low": 1, "moderate": 2, "medium": 2, "high": 3, "critical": 4}

// vulnHits lists the reports that affect a version at or above the rule's severity, worst first.
func (p *pkgPolicy) vulnHits(version string) []malEntry {
	r := p.rules["cve"]
	if r.Mode == modeOff {
		return nil
	}
	min := severityRank[r.Param]
	var hits []malEntry
	for _, v := range p.vulns {
		if severityRank[v.Sev()] >= min && v.matches(version) {
			hits = append(hits, v)
		}
	}
	sort.SliceStable(hits, func(i, j int) bool { return severityRank[hits[i].Sev()] > severityRank[hits[j].Sev()] })
	return hits
}

// signalsFor adds the signals that depend on policy, and drops those whose rule is off.
func (p *pkgPolicy) signalsFor(version string, facts versionFacts) []riskSignal {
	all := slices.Clone(facts.Signals)
	if r := p.rules["dormant-release"]; r.Mode != modeOff {
		if months := r.paramNumber(); facts.ReleaseGap >= time.Duration(months)*30*24*time.Hour {
			all = append(all, riskSignal{Code: "dormant-release", Detail: fmt.Sprintf("released after %d months of silence", int(facts.ReleaseGap/(30*24*time.Hour)))})
		}
	}
	if r := p.rules["unmaintained"]; r.Mode != modeOff {
		if years := r.paramNumber(); facts.Idle >= time.Duration(years)*365*24*time.Hour {
			all = append(all, riskSignal{Code: "unmaintained", Detail: fmt.Sprintf("no release for %d years", int(facts.Idle/(365*24*time.Hour)))})
		}
	}
	if row, ok := p.provenance[version]; ok {
		all = append(all, provenanceSignals(row, p.rules)...)
	}
	if detail := p.manifest[version]; detail != "" && p.rules[manifestMismatch].Mode != modeOff {
		all = append(all, riskSignal{Code: manifestMismatch, Detail: detail})
	}
	if p.rules["deprecated"].Mode != modeOff && facts.Deprecated != "" {
		all = append(all, riskSignal{Code: "deprecated", Detail: facts.Deprecated})
	}
	if hits := p.vulnHits(version); len(hits) > 0 {
		detail := fmt.Sprintf("%s (%s): %s", hits[0].ID, hits[0].Sev(), hits[0].Summary)
		if len(hits) > 1 {
			detail += fmt.Sprintf(", and %d more", len(hits)-1)
		}
		all = append(all, riskSignal{Code: "cve", Detail: detail})
	}
	if r := p.rules["license"]; r.Param != "" && licenseDenied(facts.License, r.Param) {
		license := facts.License
		if license == "" {
			license = "unknown"
		}
		all = append(all, riskSignal{Code: "license", Detail: "the license is " + license})
	}
	if p.typosquatOf != "" && !facts.Established {
		all = append(all, riskSignal{Code: "typosquat", Detail: "the name is very close to the popular package " + p.typosquatOf})
	}
	out := all[:0]
	for _, sig := range all {
		if p.rules[sig.Code].Mode != modeOff {
			out = append(out, sig)
		}
	}
	return out
}

var licenseSplit = regexp.MustCompile(`(?i)\s+or\s+`)

// licenseDenied reads an SPDX-style expression. With "A OR B" the user may choose either, so it's
// denied only when every alternative is. Matching by prefix covers GPL-3.0 and GPL-3.0-only, and
// doesn't confuse GPL-3.0 with AGPL-3.0.
func licenseDenied(license, denyList string) bool {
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

// --- Typosquats

//go:embed popular.txt
var popularData string

var (
	popularOnce sync.Once
	popular     map[string][]string
	popularSet  map[string]bool
)

func loadPopular() {
	popular, popularSet = map[string][]string{}, map[string]bool{}
	sc := bufio.NewScanner(strings.NewReader(popularData))
	for sc.Scan() {
		eco, name, ok := strings.Cut(sc.Text(), " ")
		if ok {
			popular[eco] = append(popular[eco], name)
			popularSet[eco+" "+name] = true
		}
	}
}

// typosquatTarget returns the popular package a name imitates, if any. Very short names are
// skipped, because too many legitimate packages sit one edit away from them.
func typosquatTarget(eco, name string) string {
	popularOnce.Do(loadPopular)
	if popularSet[eco+" "+name] {
		return ""
	}
	squashed := squashName(name)
	for _, p := range popular[eco] {
		if len(p) < 5 {
			continue
		}
		if squashName(p) == squashed || withinOneEdit(name, p) {
			return p
		}
	}
	return ""
}

// squashName catches react_dom and reactdom, which imitate react-dom.
func squashName(s string) string {
	return strings.NewReplacer("-", "", "_", "", ".", "").Replace(s)
}

// withinOneEdit is true for one insertion, deletion, replacement or adjacent swap.
func withinOneEdit(a, b string) bool {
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

// --- What each registry's metadata reveals

// recentGap is how long a recent release's package had been silent. An old gap isn't news.
func recentGap(previous, at, now time.Time) time.Duration {
	if previous.IsZero() || at.IsZero() || now.Sub(at) >= signalWindow {
		return 0
	}
	return at.Sub(previous)
}

const maxDeprecationText = 200

// npmDeprecated reads a version's deprecation message, which its author wrote. npm treats an empty
// string as not deprecated.
func npmDeprecated(raw json.RawMessage) string {
	var msg string
	if json.Unmarshal(raw, &msg) != nil || strings.TrimSpace(msg) == "" {
		return ""
	}
	return clampText(msg)
}

func clampText(msg string) string {
	msg = strings.ToValidUTF8(strings.TrimSpace(msg), "")
	if len(msg) > maxDeprecationText {
		msg = strings.ToValidUTF8(msg[:maxDeprecationText], "") + "..."
	}
	return msg
}

// npmFacts walks versions in publish order, because several signals compare a version with the one
// before it. Prereleases count too: attackers use them, and they're what clients see.
func npmFacts(doc *npmDoc, now time.Time) map[string]versionFacts {
	type entry struct {
		version string
		at      time.Time
		raw     json.RawMessage
	}
	list := make([]entry, 0, len(doc.versions))
	for v, raw := range doc.versions {
		list = append(list, entry{v, doc.published(v), raw})
	}
	sort.Slice(list, func(i, j int) bool {
		if !list[i].at.Equal(list[j].at) {
			return list[i].at.Before(list[j].at)
		}
		a, b := "v"+list[i].version, "v"+list[j].version
		return semver.Compare(a, b) < 0
	})
	out := make(map[string]versionFacts, len(list))
	established := len(list) > 0 && isEstablished(list[0].at, len(list), now)
	publishers := map[string]bool{}
	prevScripts, prevProvenance, first := false, false, true
	var previousAt time.Time
	for _, e := range list {
		// Field by field, with exact key names. One badly typed value mustn't lose every other fact about
		// a version, and encoding/json's case-insensitive struct matching would let "SCRIPTS" hide "scripts".
		var m map[string]json.RawMessage
		if err := json.Unmarshal(e.raw, &m); err != nil {
			// Not an object, so the version can't be rewritten or downloaded either.
			slog.Warn("could not read npm version facts", "version", e.version, "err", err)
			continue
		}
		var scriptsDoc, user, dist map[string]json.RawMessage
		_ = json.Unmarshal(m["scripts"], &scriptsDoc)
		_ = json.Unmarshal(m["_npmUser"], &user)
		_ = json.Unmarshal(m["dist"], &dist)
		var publisher string
		_ = json.Unmarshal(user["name"], &publisher)
		f := versionFacts{License: npmLicense(m["license"]), Established: established, Deprecated: npmDeprecated(m["deprecated"])}
		if len(list) > 0 && !list[len(list)-1].at.IsZero() {
			f.Idle = now.Sub(list[len(list)-1].at)
		}
		if !first {
			f.ReleaseGap = recentGap(previousAt, e.at, now)
		}
		previousAt = e.at
		for _, field := range []string{"dependencies", "optionalDependencies", "peerDependencies"} {
			f.Signals = append(f.Signals, remoteDependencySignals(field, m[field])...)
		}
		_, pre := scriptsDoc["preinstall"]
		_, ins := scriptsDoc["install"]
		_, post := scriptsDoc["postinstall"]
		declared := string(m["hasInstallScript"])
		scripts := (declared != "" && declared != "false" && declared != "null") || pre || ins || post
		provenance := len(dist["attestations"]) > 0 && string(dist["attestations"]) != "null"
		trusted := len(user["trustedPublisher"]) > 0
		recent := now.Sub(e.at) < signalWindow
		if scripts {
			f.Signals = append(f.Signals, riskSignal{Code: "install-script", Detail: "this version runs code during install"})
			if recent && !first && !prevScripts {
				f.Signals = append(f.Signals, riskSignal{Code: "install-script-added", Detail: "the previous version had no install script"})
			}
		}
		// A move to trusted publishing shows up as a new account, but it's a project tightening its
		// security, with the release tied to its repository instead of a person's token.
		if recent && publisher != "" && !trusted && len(publishers) > 0 && !publishers[publisher] {
			f.Signals = append(f.Signals, riskSignal{Code: "new-publisher", Detail: "first release published by " + publisher})
		}
		if recent && prevProvenance && !provenance {
			f.Signals = append(f.Signals, riskSignal{Code: "provenance-dropped", Detail: "the previous version had build provenance, and this one doesn't"})
		}
		if publisher != "" {
			publishers[publisher] = true
		}
		prevScripts, prevProvenance, first = scripts, provenance, false
		out[e.version] = f
	}
	return out
}

// remoteDependency recognizes dependency specs npm fetches from outside the registry. Registry specs
// are version ranges, tags and npm: aliases. Anything with a slash or a colon is treated as remote,
// which covers forms without a URL, such as gist:11081aaa281 and user/repo.
func remoteDependency(spec string) bool {
	spec = strings.TrimSpace(spec)
	if strings.HasPrefix(spec, "npm:") || strings.HasPrefix(spec, "workspace:") {
		return false
	}
	return strings.ContainsAny(spec, "/:\\")
}

// remoteDependencySignals reads one dependency list. What can't be read counts as remote, because
// there's no telling what npm would make of it. Very old packages list names in an array.
func remoteDependencySignals(field string, raw json.RawMessage) []riskSignal {
	var out []riskSignal
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	var names []string
	if json.Unmarshal(raw, &names) == nil {
		for _, n := range names {
			if remoteDependency(n) {
				out = append(out, riskSignal{Code: "remote-dependency", Detail: "a dependency is fetched from " + n})
			}
		}
		return out
	}
	var deps map[string]json.RawMessage
	if err := json.Unmarshal(raw, &deps); err != nil {
		return []riskSignal{{Code: "remote-dependency", Detail: "the " + field + " list can't be read"}}
	}
	sorted := make([]string, 0, len(deps))
	for name := range deps {
		sorted = append(sorted, name)
	}
	sort.Strings(sorted)
	for _, name := range sorted {
		var spec string
		if err := json.Unmarshal(deps[name], &spec); err != nil {
			out = append(out, riskSignal{Code: "remote-dependency", Detail: "the version of " + name + " can't be read"})
		} else if remoteDependency(spec) {
			out = append(out, riskSignal{Code: "remote-dependency", Detail: name + " is fetched from " + spec})
		}
	}
	return out
}

// npmLicense reads the modern string form and the legacy {"type": ...} form.
func npmLicense(raw json.RawMessage) string {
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

// pypiFacts groups files by version. A version has provenance if any of its files do.
func pypiFacts(doc *pypiDoc, license string, now time.Time) map[string]versionFacts {
	type info struct {
		at         time.Time
		provenance bool
		files      int
		allYanked  bool
		yankReason string
	}
	byVersion := map[string]*info{}
	for _, f := range doc.Files {
		if !pypiInstallable(f.Filename) {
			continue
		}
		v := pypiVersion(f.Filename)
		e := byVersion[v]
		if e == nil {
			e = &info{allYanked: true}
			byVersion[v] = e
		}
		e.files++
		if reason, yanked := yankedReason(f.Yanked); yanked {
			e.yankReason = reason
		} else {
			e.allYanked = false
		}
		if t := f.uploaded(); t.After(e.at) {
			e.at = t
		}
		if f.Provenance != nil {
			e.provenance = true
		}
	}
	versions := make([]string, 0, len(byVersion))
	for v := range byVersion {
		versions = append(versions, v)
	}
	sort.Slice(versions, func(i, j int) bool { return byVersion[versions[i]].at.Before(byVersion[versions[j]].at) })
	out := make(map[string]versionFacts, len(versions))
	established := len(versions) > 0 && isEstablished(byVersion[versions[0]].at, len(versions), now)
	prev := false
	var previousAt time.Time
	for i, v := range versions {
		e := byVersion[v]
		f := versionFacts{License: license, Established: established, Idle: now.Sub(byVersion[versions[len(versions)-1]].at)}
		if e.allYanked && e.files > 0 {
			f.Deprecated = "yanked by its maintainer"
			if e.yankReason != "" {
				f.Deprecated = clampText("yanked by its maintainer: " + e.yankReason)
			}
		}
		if i > 0 {
			f.ReleaseGap = recentGap(previousAt, e.at, now)
		}
		previousAt = e.at
		if now.Sub(e.at) < signalWindow && prev && !e.provenance {
			f.Signals = append(f.Signals, riskSignal{Code: "provenance-dropped", Detail: "the previous version had build provenance, and this one doesn't"})
		}
		prev = e.provenance
		out[v] = f
	}
	return out
}

// pypiLicense looks up the license only when a deny list needs it, since the simple index omits it.
func (s *Server) pypiLicense(ctx context.Context, name, denyList string) string {
	if denyList == "" {
		return ""
	}
	body, err := s.fetchMeta(ctx, "pypi-json", name)
	if err != nil {
		slog.Warn("could not read a Python package's license", "name", name, "err", err)
		return ""
	}
	var doc struct {
		Info struct {
			Expression string `json:"license_expression"`
			License    string `json:"license"`
		} `json:"info"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		slog.Warn("could not parse a Python package's license", "name", name, "err", err)
		return ""
	}
	if doc.Info.Expression != "" {
		return doc.Info.Expression
	}
	if len(doc.Info.License) <= 60 { // longer values are the full license text
		return doc.Info.License
	}
	return ""
}

// --- Settings

func (s *Server) uiSetRule(w http.ResponseWriter, r *http.Request) {
	defer s.forgetBlocked()
	code, mode := r.PostFormValue("code"), r.PostFormValue("mode")
	param := strings.TrimSpace(r.PostFormValue("param"))
	if s.cfg.Managed != nil {
		if _, ok := s.cfg.Managed.Rules[code]; ok {
			s.managedConflict(w, r)
			return
		}
	}
	known := false
	var def ruleDef
	for _, d := range ruleDefs {
		if d.Code == code {
			known, def = true, d
		}
	}
	if !known || !def.validMode(mode) || len(param) > 500 {
		s.message(w, r, http.StatusBadRequest, "That rule wasn't saved", "The rule or its setting isn't valid.")
		return
	}
	if def.ParamLabel == "" {
		param = ""
	}
	if def.ParamKind == "severity" {
		param = strings.ToLower(param)
	}
	if problem := def.validParam(param); problem != "" {
		s.message(w, r, http.StatusBadRequest, "That rule wasn't saved", problem)
		return
	}
	ctx := r.Context()
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO rules (code, mode, param, actor, updated_at) VALUES (?,?,?,?,?)
		 ON CONFLICT (code) DO UPDATE SET mode=excluded.mode, param=excluded.param, actor=excluded.actor, updated_at=excluded.updated_at`,
		code, mode, param, actorOf(r), s.now().Unix())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	detail := def.Label + " set to " + mode
	if param != "" {
		detail += " (" + param + ")"
	}
	s.logEvent(ctx, event{Actor: actorOf(r), IP: s.clientIP(r), Action: "setting", Rule: "rule", Detail: detail})
	noticeRedirect(w, r, "/settings", "rule-saved")
}

var errNoFeedCursor = errors.New("no cursor")

func (s *Server) feedCursor(ctx context.Context, eco string) (time.Time, error) {
	var ts string
	err := s.db.QueryRowContext(ctx, `SELECT cursor FROM feed_cursor WHERE eco=?`, eco).Scan(&ts)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, errNoFeedCursor
	}
	if err != nil {
		return time.Time{}, err
	}
	return time.Parse(time.RFC3339Nano, ts)
}
