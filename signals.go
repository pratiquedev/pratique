package main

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
)

// signalWindow limits history-based signals to recent releases. A maintainer change from three
// years ago isn't an attack in progress, and flagging it would bury the ones that might be.
const signalWindow = 90 * 24 * time.Hour

type ruleDef struct {
	Code, Label, Help string
	Applies           string
	ParamLabel        string // empty when the rule takes no parameter
	DefaultParam      string
	DefaultMode       string // warn unless a rule says otherwise
}

var ruleDefs = []ruleDef{
	{Code: "suspicious-code", Label: "Suspicious code", Help: "Pratique reads inside held and downloaded releases, without running them, and found something at or above this severity that the previous release didn't have. These are clues to review, and can be false alarms.",
		Applies: "npm, Python, Composer", ParamLabel: "Minimum severity", DefaultParam: "high"},
	{Code: "remote-dependency", Label: "Remote dependencies", Help: "The package depends on a URL or Git repository. npm fetches those directly, skipping every check here, which is why this rule starts on block.",
		Applies: "npm", DefaultMode: modeBlock},
	{Code: "cve", Label: "Known vulnerabilities", Help: "The version is affected by a published vulnerability at or above this severity. Blocking steers installs to a patched version, but refuses lockfiles pinned to an affected one.",
		Applies: "npm, Python, Composer", ParamLabel: "Minimum severity", DefaultParam: "high"},
	{Code: "install-script", Label: "Install scripts", Help: "The package runs code during install. Many legitimate packages do this, and so does most npm malware.",
		Applies: "npm"},
	{Code: "install-script-added", Label: "Install script newly added", Help: "A recent version runs code during install, and the version before it didn't.",
		Applies: "npm"},
	{Code: "composer-plugin", Label: "Composer plugins", Help: "The package is a plugin, which runs code during install. Scripts in dependencies never run, so plugins are the risk to watch.",
		Applies: "Composer"},
	{Code: "new-publisher", Label: "New publisher", Help: "A recent version was published by an account that hasn't published this package before.",
		Applies: "npm"},
	{Code: "provenance-dropped", Label: "Provenance dropped", Help: "A recent version has no build provenance, and the version before it did. Stolen tokens often publish this way.",
		Applies: "npm, Python"},
	{Code: "typosquat", Label: "Possible typosquat", Help: "The package name is one small edit from a popular package.",
		Applies: "npm, Python, Composer"},
	{Code: "license", Label: "License deny list", Help: "The license is on your list. Separate entries with commas, such as AGPL-3.0, GPL-3.0. Add \"unknown\" to include packages with no license. Python uses the newest release's license for every version.",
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

// signalsFor adds the signals that depend on policy, and drops those whose rule is off.
func (p *pkgPolicy) signalsFor(version string, facts versionFacts) []riskSignal {
	all := slices.Clone(facts.Signals)
	if r := p.rules["cve"]; r.Mode != modeOff {
		min := severityRank[r.Param]
		var hits []malEntry
		for _, v := range p.vulns {
			if severityRank[strings.ToLower(v.Severity)] >= min && v.matches(version) {
				hits = append(hits, v)
			}
		}
		if len(hits) > 0 {
			sort.Slice(hits, func(i, j int) bool {
				return severityRank[strings.ToLower(hits[i].Severity)] > severityRank[strings.ToLower(hits[j].Severity)]
			})
			detail := fmt.Sprintf("%s (%s): %s", hits[0].ID, strings.ToLower(hits[0].Severity), hits[0].Summary)
			if len(hits) > 1 {
				detail += fmt.Sprintf(", and %d more", len(hits)-1)
			}
			all = append(all, riskSignal{Code: "cve", Detail: detail})
		}
	}
	if r := p.rules["suspicious-code"]; r.Mode != modeOff {
		min := severityRank[r.Param]
		var hits []string
		for _, f := range p.findings[version] {
			if severityRank[f.Severity] >= min {
				hits = append(hits, inspectRuleLabel(f.Rule)+" ("+f.Path+")")
			}
		}
		if len(hits) > 0 {
			all = append(all, riskSignal{Code: "suspicious-code", Detail: strings.Join(hits, "; ")})
		}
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
	for _, e := range list {
		var m struct {
			Scripts          map[string]string `json:"scripts"`
			Dependencies     map[string]string `json:"dependencies"`
			Optional         map[string]string `json:"optionalDependencies"`
			Peer             map[string]string `json:"peerDependencies"`
			HasInstallScript bool              `json:"hasInstallScript"`
			License          json.RawMessage   `json:"license"`
			NPMUser          struct {
				Name             string          `json:"name"`
				TrustedPublisher json.RawMessage `json:"trustedPublisher"`
			} `json:"_npmUser"`
			Dist struct {
				Attestations json.RawMessage `json:"attestations"`
			} `json:"dist"`
		}
		if err := json.Unmarshal(e.raw, &m); err != nil {
			slog.Warn("could not read npm version facts", "version", e.version, "err", err)
			continue
		}
		f := versionFacts{License: npmLicense(m.License), Established: established}
		for _, deps := range []map[string]string{m.Dependencies, m.Optional, m.Peer} {
			names := make([]string, 0, len(deps))
			for name := range deps {
				names = append(names, name)
			}
			sort.Strings(names)
			for _, name := range names {
				if remoteDependency(deps[name]) {
					f.Signals = append(f.Signals, riskSignal{Code: "remote-dependency", Detail: name + " is fetched from " + deps[name]})
				}
			}
		}
		_, pre := m.Scripts["preinstall"]
		_, ins := m.Scripts["install"]
		_, post := m.Scripts["postinstall"]
		scripts := m.HasInstallScript || pre || ins || post
		provenance := len(m.Dist.Attestations) > 0 && string(m.Dist.Attestations) != "null"
		recent := now.Sub(e.at) < signalWindow
		if scripts {
			f.Signals = append(f.Signals, riskSignal{Code: "install-script", Detail: "this version runs code during install"})
			if recent && !first && !prevScripts {
				f.Signals = append(f.Signals, riskSignal{Code: "install-script-added", Detail: "the previous version had no install script"})
			}
		}
		// A move to trusted publishing shows up as a new account, but it's a project tightening its
		// security, with the release tied to its repository instead of a person's token.
		if recent && m.NPMUser.Name != "" && len(m.NPMUser.TrustedPublisher) == 0 && len(publishers) > 0 && !publishers[m.NPMUser.Name] {
			f.Signals = append(f.Signals, riskSignal{Code: "new-publisher", Detail: "first release published by " + m.NPMUser.Name})
		}
		if recent && prevProvenance && !provenance {
			f.Signals = append(f.Signals, riskSignal{Code: "provenance-dropped", Detail: "the previous version had build provenance, and this one doesn't"})
		}
		if m.NPMUser.Name != "" {
			publishers[m.NPMUser.Name] = true
		}
		prevScripts, prevProvenance, first = scripts, provenance, false
		out[e.version] = f
	}
	return out
}

// remoteDependency recognizes dependency specs npm fetches from outside the registry. Registry specs
// are version ranges, tags and npm: aliases, none of which contain a slash outside an alias.
func remoteDependency(spec string) bool {
	spec = strings.TrimSpace(spec)
	if strings.HasPrefix(spec, "npm:") || strings.HasPrefix(spec, "workspace:") {
		return false
	}
	return strings.Contains(spec, "/") || strings.Contains(spec, "://") || strings.HasPrefix(spec, "file:") || strings.HasPrefix(spec, "git")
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
	}
	byVersion := map[string]*info{}
	for _, f := range doc.Files {
		if !pypiInstallable(f.Filename) {
			continue
		}
		v := pypiVersion(f.Filename)
		e := byVersion[v]
		if e == nil {
			e = &info{}
			byVersion[v] = e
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
	for _, v := range versions {
		e := byVersion[v]
		f := versionFacts{License: license, Established: established}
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
	if !known || (mode != modeOff && mode != modeWarn && mode != modeBlock) || len(param) > 500 {
		s.message(w, r, http.StatusBadRequest, "That rule wasn't saved", "The rule or its setting isn't valid.")
		return
	}
	if def.ParamLabel == "" {
		param = ""
	}
	if code == "cve" || code == "suspicious-code" {
		param = strings.ToLower(param)
		if _, ok := severityRank[param]; !ok || param == "medium" {
			s.message(w, r, http.StatusBadRequest, "That rule wasn't saved", "Choose a severity of low, moderate, high or critical.")
			return
		}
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
