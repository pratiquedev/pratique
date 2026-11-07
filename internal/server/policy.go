package server

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	intelTTL      = time.Hour
	recheckEvery  = time.Hour
	maxIntelBytes = 64 << 20
)

// verdict is the outcome for one version. Until is set only while a version is held.
type verdict struct {
	OK      bool
	Rule    string
	Reason  string
	Until   time.Time
	Signals []riskSignal
}

// versionsInUse lists the versions clients have received, or that a project's lockfile uses. A stored
// file doesn't count, because one can be stored just to compare it, and nobody has installed that.
func (s *Server) versionsInUse(ctx context.Context, eco, name string) (map[string]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT version FROM events WHERE eco=? AND name=? AND action='cleared'
		UNION SELECT version FROM project_packages WHERE eco=? AND name=?
		UNION SELECT version FROM build_items WHERE eco=? AND name=? AND role='consumed'`, eco, name, eco, name, eco, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out[v] = true
	}
	return out, rows.Err()
}

// Status is the word used across the log and UI: cleared, held or refused.
func (v verdict) Status() string {
	switch {
	case v.OK:
		return "cleared"
	case !v.Until.IsZero():
		return "held"
	}
	return "refused"
}

type malEntry struct {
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

func (m malEntry) Matches(version string) bool {
	if m.All {
		return true
	}
	for _, v := range m.Versions {
		if strings.EqualFold(trimV(v), trimV(version)) {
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

// trimV drops the v that Composer versions often carry, so v2.0.1 matches 2.0.1.
func trimV(v string) string {
	if len(v) > 1 && (v[0] == 'v' || v[0] == 'V') && v[1] >= '0' && v[1] <= '9' {
		return v[1:]
	}
	return v
}

func (r malRange) Contains(v string) bool {
	if cmp, ok := compareVersions(v, r.Introduced); !ok {
		return true
	} else if cmp < 0 {
		return false
	}
	if r.LastAffected != "" {
		if cmp, ok := compareVersions(v, r.LastAffected); ok && cmp > 0 {
			return false
		}
	}
	if r.Fixed != "" {
		if cmp, ok := compareVersions(v, r.Fixed); ok && (cmp > 0 || strings.EqualFold(trimV(v), trimV(r.Fixed))) {
			return false
		}
	}
	return true
}

// compareVersions orders by the leading numeric release, for both semver and PEP 440. Versions
// differing only in a suffix (1.0.0-rc1, 1.0.post1) compare equal, so range checks include them
// and uncertainty resolves to blocking. ok is false when a version can't be read, such as a
// PEP 440 epoch.
func compareVersions(a, b string) (int, bool) {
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

type override struct {
	Eco, Name, Version, Action, Reason, Actor string
	Owner                                     string // who answers for it, if not whoever set it
	CreatedAt, ExpiresAt                      time.Time
	Managed                                   bool // set in the config file
}

type pkgPolicy struct {
	Now         func() time.Time
	Quarantine  time.Duration
	Malware         []malEntry
	Vulns       []malEntry
	Rules       map[string]rule
	TyposquatOf string
	Overrides   map[string]override
	InUse       map[string]bool   // versions already stored, which is what makes a fix urgent for you
	Manifest    map[string]string // versions whose file doesn't match the registry's listing
	Provenance  map[string]provenanceRow
}

// aiHold reports whether an override is a hold placed by an AI agent, and not a person's decision.
// takeoverSignals look like someone else publishing, which is exactly when a release shouldn't jump
// the queue, even if it's named as a fix.
var takeoverSignals = map[string]bool{"new-publisher": true, "install-script-added": true, "provenance-dropped": true, "dormant-release": true, "remote-dependency": true, manifestMismatch: true, provenanceInvalid: true, provenanceRepo: true}

// SecurityFix returns the vulnerability that makes this held release urgent, if there is one: a report
// at the rule's severity names it as the fix, and you already use a version that report affects.
func (p *pkgPolicy) SecurityFix(version string, signals []riskSignal) string {
	r := p.Rules[fastTrackRule]
	if r.Mode != modeFastTrack || version == "" {
		return ""
	}
	for _, sig := range signals {
		if takeoverSignals[sig.Code] {
			return ""
		}
	}
	min := severityRank[r.Param]
	for _, v := range p.Vulns {
		if severityRank[strings.ToLower(v.Severity)] < min || v.Matches(version) {
			continue
		}
		named := false
		for _, rng := range v.Ranges {
			if rng.Fixed == "" {
				continue
			}
			if c, ok := compareVersions(version, rng.Fixed); ok && c == 0 {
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

func (o override) AIHold() bool {
	return strings.HasPrefix(o.Actor, botPrefix) && strings.HasPrefix(o.Reason, aiHoldPrefix)
}

func (s *Server) reserved(name string) bool {
	for _, p := range s.cfg.Reserved {
		if reservedMatch(p, name) {
			return true
		}
	}
	return false
}

// reservedMatch also compares in Python's normalized form, since that's the only form Python names
// arrive in, so acme_* covers acme-core. An npm name can match that way too, which errs towards local.
func reservedMatch(pattern, name string) bool {
	if ok, _ := path.Match(strings.ToLower(pattern), strings.ToLower(name)); ok {
		return true
	}
	ok, _ := path.Match(normalizePyPI(pattern), normalizePyPI(name))
	return ok
}

func (s *Server) policyFor(ctx context.Context, eco, name string) (*pkgPolicy, error) {
	data, err := s.intel(ctx, eco, name, false)
	if err != nil {
		return nil, err
	}
	ov, err := s.overridesFor(ctx, eco, name)
	if err != nil {
		return nil, err
	}
	m := make(map[string]override, len(ov))
	for _, o := range ov {
		m[o.Version] = o
	}
	q, source, err := s.quarantineFor(ctx, eco, name)
	if err != nil {
		return nil, err
	}
	rules, err := s.rules(ctx)
	if err != nil {
		return nil, err
	}
	if name := teamOf(ctx); name != "" {
		t, err := s.loadTeam(ctx, name)
		if err != nil {
			return nil, err
		}
		if t != nil {
			q = s.applyTeam(t, eco, source, q, rules)
		}
	}
	custom, err := s.customFeedEntries(ctx, eco, name)
	if err != nil {
		return nil, err
	}
	data.Malware = append(slices.Clip(data.Malware), custom...)
	p := &pkgPolicy{Now: s.now, Quarantine: q, Malware: data.Malware, Vulns: data.Vulns, Rules: rules, Overrides: m}
	if rules["typosquat"].Mode != modeOff {
		p.TyposquatOf = typosquatTarget(eco, name)
	}
	if rules[manifestMismatch].Mode != modeOff {
		if p.Manifest, err = s.manifestProblems(ctx, eco, name); err != nil {
			return nil, err
		}
	}
	if rules[provenanceInvalid].Mode != modeOff || rules[provenanceRepo].Mode != modeOff {
		if p.Provenance, err = s.provenanceFor(ctx, eco, name); err != nil {
			return nil, err
		}
	}
	if rules[fastTrackRule].Mode == modeFastTrack && len(data.Vulns) > 0 {
		if p.InUse, err = s.versionsInUse(ctx, eco, name); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// Check applies the rule order documented in PLAN.md.
func (p *pkgPolicy) Check(version string, published time.Time, facts versionFacts) verdict {
	signals := p.SignalsFor(version, facts)
	exact, hasExact := p.Overrides[version]
	wild, hasWild := p.Overrides["*"]
	// A person's whole-package allow outranks an AI hold, because an AI can't override a person.
	if hasExact && exact.Action == "block" && !(exact.AIHold() && hasWild && wild.Action == "allow") {
		return verdict{Rule: "override", Reason: "blocked by " + exact.Actor + ": " + exact.Reason}
	}
	if hasWild && wild.Action == "block" {
		return verdict{Rule: "override", Reason: "package blocked by " + wild.Actor + ": " + wild.Reason}
	}
	if hasExact && exact.Action == "allow" {
		return verdict{OK: true, Rule: "override", Reason: "allowed by " + exact.Actor + ": " + exact.Reason, Signals: signals}
	}
	for _, m := range p.Malware {
		if m.Matches(version) {
			reason := "known malware (" + m.ID + ")"
			if m.Summary != "" {
				reason += ": " + m.Summary
			}
			return verdict{Rule: "malware", Reason: reason}
		}
	}
	if facts.Refuse != "" {
		return verdict{Rule: "changed-upstream", Reason: facts.Refuse}
	}
	if hasWild && wild.Action == "allow" {
		return verdict{OK: true, Rule: "override", Reason: "package allowed by " + wild.Actor + ": " + wild.Reason, Signals: signals}
	}
	if version == "" {
		return verdict{Rule: "no-version", Reason: "could not determine the version from the filename"}
	}
	if published.IsZero() {
		return verdict{Rule: "no-publish-time", Reason: "the registry gives no publish time, so its age cannot be verified"}
	}
	for _, sig := range signals {
		if p.Rules[sig.Code].Mode == modeBlock {
			return verdict{Rule: sig.Code, Reason: "blocked by the " + strings.ToLower(ruleLabel(sig.Code)) + " rule: " + sig.Detail, Signals: signals}
		}
	}
	if until := published.Add(p.Quarantine); p.Now().Before(until) {
		if id := p.SecurityFix(version, signals); id != "" {
			return verdict{OK: true, Rule: fastTrackRule, Reason: "fast-tracked out of quarantine as the fix for " + id, Signals: signals}
		}
		return verdict{Rule: "quarantine", Until: until, Reason: "in quarantine until " + until.UTC().Format("2006-01-02 15:04 UTC"), Signals: signals}
	}
	return verdict{OK: true, Rule: "age", Reason: "past the quarantine window with no malware reports", Signals: signals}
}

const maxQuarantine = 365 * 24 * time.Hour

// quarantineFor returns the window for a package and where it came from: a rule for that package,
// a rule for its registry, or the server default.
func (s *Server) quarantineFor(ctx context.Context, eco, name string) (time.Duration, string, error) {
	if m := s.cfg.Managed; m != nil {
		if d, ok := m.Quarantine[eco+"\x00"+name]; ok && name != "" {
			return d, "package", nil
		}
	}
	var secs int64
	var rule string
	err := s.db.QueryRowContext(ctx,
		`SELECT seconds, name FROM quarantine WHERE eco=? AND name IN (?, '') ORDER BY name DESC LIMIT 1`, eco, name).Scan(&secs, &rule)
	switch {
	case err != nil && !errors.Is(err, sql.ErrNoRows):
		return 0, "", err
	case err == nil && rule != "":
		return time.Duration(secs) * time.Second, "package", nil
	}
	if m := s.cfg.Managed; m != nil {
		if d, ok := m.Quarantine[eco+"\x00"]; ok {
			return d, "registry", nil
		}
	}
	if err == nil {
		return time.Duration(secs) * time.Second, "registry", nil
	}
	return s.cfg.Quarantine, "default", nil
}

// exceptionHint tells a blocked developer where to ask for an exception.
func (s *Server) exceptionHint(eco, name string) string {
	return "To request an exception, open " + s.cfg.PublicURL + "/packages/" + eco + "/" + name
}

func (s *Server) overridesFor(ctx context.Context, eco, name string) ([]override, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT version, action, reason, actor, owner, created_at, coalesce(expires_at, 0) FROM overrides
		 WHERE eco=? AND name=? AND (expires_at IS NULL OR expires_at>?) ORDER BY created_at DESC`, eco, name, s.now().Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []override
	managed := map[string]bool{}
	if s.cfg.Managed != nil {
		for _, m := range s.cfg.Managed.Exceptions {
			if m.Eco == eco && m.Name == name && (m.ExpiresAt.IsZero() || m.ExpiresAt.After(s.now())) {
				out = append(out, m)
				managed[m.Version] = true
			}
		}
	}
	for rows.Next() {
		o := override{Eco: eco, Name: name}
		var ts, exp int64
		if err := rows.Scan(&o.Version, &o.Action, &o.Reason, &o.Actor, &o.Owner, &ts, &exp); err != nil {
			return nil, err
		}
		o.CreatedAt = time.Unix(ts, 0)
		if exp > 0 {
			o.ExpiresAt = time.Unix(exp, 0)
		}
		if !managed[o.Version] { // the file wins over the same exception made in the UI
			out = append(out, o)
		}
	}
	return out, rows.Err()
}

var errIntelUnavailable = errors.New("threat data unavailable")

// intelData is what OSV reports for one package.
type intelData struct {
	Malware []malEntry
	Vulns   []malEntry
}

func (s *Server) malware(ctx context.Context, eco, name string, force bool) ([]malEntry, error) {
	d, err := s.intel(ctx, eco, name, force)
	return d.Malware, err
}

// intel returns a package's OSV records. A stale copy is preferred to an outage, but a package with
// no threat data at all is not served.
func (s *Server) intel(ctx context.Context, eco, name string, force bool) (intelData, error) {
	if s.cfg.Managed != nil && s.cfg.Managed.OSVDisabled {
		return intelData{}, nil
	}
	// An internal name is never sent outside, and public reports about that name aren't about this package.
	if private, err := s.isPrivate(ctx, eco, name); err != nil {
		return intelData{}, err
	} else if private {
		return intelData{}, nil
	}
	var body []byte
	var fetched int64
	err := s.db.QueryRowContext(ctx, `SELECT body, fetched_at FROM intel WHERE eco=? AND name=?`, eco, name).Scan(&body, &fetched)
	cached := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return intelData{}, err
	}
	var data intelData
	if cached {
		// Copies from older versions have a different shape, and simply get refreshed.
		if err := json.Unmarshal(body, &data); err != nil {
			cached = false
		}
	}
	if cached && !force && (s.now().Sub(time.Unix(fetched, 0)) < intelTTL || cachedIsEnough(ctx)) {
		return data, nil
	}

	fresh, err := s.queryOSV(ctx, eco, name)
	if err != nil {
		if cached {
			slog.Warn("OSV unavailable, using stale threat data", "eco", eco, "name", name, "err", err)
			return data, nil
		}
		return intelData{}, fmt.Errorf("%w: %v", errIntelUnavailable, err)
	}
	body, err = json.Marshal(fresh)
	if err != nil {
		return intelData{}, err
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO intel (eco, name, body, fetched_at) VALUES (?,?,?,?)
		 ON CONFLICT (eco, name) DO UPDATE SET body=excluded.body, fetched_at=excluded.fetched_at`,
		eco, name, body, s.now().Unix())
	return fresh, err
}

type osvAffected struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Versions []string `json:"versions"`
	Ranges   []struct {
		Type   string              `json:"type"`
		Events []map[string]string `json:"events"`
	} `json:"ranges"`
}

type osvVuln struct {
	ID               string        `json:"id"`
	Aliases          []string      `json:"aliases"`
	Summary          string        `json:"summary"`
	Published        string        `json:"published"`
	Withdrawn        string        `json:"withdrawn"`
	Affected         []osvAffected `json:"affected"`
	DatabaseSpecific struct {
		CWEs     []string `json:"cwe_ids"`
		Severity string   `json:"severity"`
	} `json:"database_specific"`
}

var ecoFromOSV = map[string]string{"npm": "npm", "PyPI": "pypi", "Packagist": "composer", "Go": "go"}

func osvEcosystem(eco string) string {
	switch eco {
	case "pypi":
		return "PyPI"
	case "composer":
		return "Packagist"
	case "go":
		return "Go"
	}
	return "npm"
}

func (s *Server) queryOSV(ctx context.Context, eco, name string) (intelData, error) {
	data := intelData{Malware: []malEntry{}, Vulns: []malEntry{}}
	token := ""
	for range 50 {
		q := map[string]any{"package": map[string]string{"name": name, "ecosystem": osvEcosystem(eco)}}
		if token != "" {
			q["page_token"] = token
		}
		b, err := json.Marshal(q)
		if err != nil {
			return intelData{}, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.OSVURL+"/v1/query", bytes.NewReader(b))
		if err != nil {
			return intelData{}, err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := s.http.Do(req)
		if err != nil {
			return intelData{}, err
		}
		var out struct {
			Vulns []osvVuln `json:"vulns"`
			Next  string    `json:"next_page_token"`
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return intelData{}, fmt.Errorf("OSV returned %d", resp.StatusCode)
		}
		err = json.NewDecoder(io.LimitReader(resp.Body, maxIntelBytes)).Decode(&out)
		resp.Body.Close()
		if err != nil {
			return intelData{}, fmt.Errorf("decoding OSV response: %w", err)
		}
		for _, v := range out.Vulns {
			if e, ok := malwareEntry(v, name, osvEcosystem(eco)); ok {
				data.Malware = append(data.Malware, e)
			} else if e, ok := affectedEntry(v, name, osvEcosystem(eco)); ok && v.Withdrawn == "" && !isMalwareRecord(v) {
				e.Severity = v.DatabaseSpecific.Severity
				data.Vulns = append(data.Vulns, e)
			}
		}
		if out.Next == "" {
			return data, nil
		}
		token = out.Next
	}
	return intelData{}, errors.New("OSV pagination did not finish")
}

// Older reports predate the MAL- namespace: crossenv and ua-parser-js are only marked by CWE-506,
// and some records only by their summary. Details are deliberately not scanned: in a sample of real
// records, every match there was an ordinary CVE, such as images that "contain malicious content"
// in Next.js. "malicious" alone isn't a signal either, because CVEs talk about "malicious input".
var malwareSummary = regexp.MustCompile(`(?i)\bmalware\b|embedded malicious code|\bcontain(s|ed|ing)? malicious\b`)

func isMalwareRecord(v osvVuln) bool {
	if strings.HasPrefix(v.ID, "MAL-") || slices.Contains(v.DatabaseSpecific.CWEs, "CWE-506") {
		return true
	}
	for _, a := range v.Aliases {
		if strings.HasPrefix(a, "MAL-") {
			return true
		}
	}
	return malwareSummary.MatchString(v.Summary)
}

// malwareEntry converts an OSV malware record. A record may split a package across several affected
// blocks, some with only ranges, so it covers the whole package only when no block names any
// version or range.
func malwareEntry(v osvVuln, name, ecosystem string) (malEntry, bool) {
	if !isMalwareRecord(v) || v.Withdrawn != "" {
		return malEntry{}, false
	}
	e, found := affectedEntry(v, name, ecosystem)
	e.All = found && len(e.Versions) == 0 && len(e.Ranges) == 0
	return e, found
}

var cveIDRe = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

// Sev is the severity as people read it, or nothing if the report doesn't give one.
func (e malEntry) Sev() string { return strings.ToLower(e.Severity) }

func affectedEntry(v osvVuln, name, ecosystem string) (malEntry, bool) {
	e := malEntry{ID: v.ID, Summary: v.Summary, Reported: v.Published}
	for _, a := range v.Aliases {
		if a != v.ID && cveIDRe.MatchString(a) {
			e.CVEs = append(e.CVEs, a)
		}
	}
	found := false
	eco := ecoFromOSV[ecosystem]
	want := normalizeForEco(eco, name)
	for _, a := range v.Affected {
		// A record may spell a Python name as it was published, such as Evil_Pkg for evil-pkg.
		if a.Package.Ecosystem != ecosystem || !strings.EqualFold(normalizeForEco(eco, a.Package.Name), want) {
			continue
		}
		found = true
		e.Versions = append(e.Versions, a.Versions...)
		for _, r := range a.Ranges {
			if r.Type != "GIT" { // git events are commit hashes, not versions
				e.Ranges = append(e.Ranges, eventsToRanges(r.Events)...)
			}
		}
	}
	return e, found
}

func eventsToRanges(events []map[string]string) []malRange {
	var out []malRange
	for _, ev := range events {
		if in, ok := ev["introduced"]; ok {
			out = append(out, malRange{Introduced: in})
		} else if len(out) > 0 {
			last := &out[len(out)-1]
			if f, ok := ev["fixed"]; ok {
				last.Fixed = f
			}
			if l, ok := ev["last_affected"]; ok {
				last.LastAffected = l
			}
		}
	}
	return out
}

// recheck reviews what has already been pulled, because a package can be reported as malware long
// after it cleared quarantine.
func (s *Server) recheck(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `SELECT eco, name, version FROM artifacts UNION SELECT eco, name, version FROM project_packages
		UNION SELECT i.eco, i.name, i.version FROM build_items i JOIN builds b ON b.id=i.build_id WHERE i.role='consumed' AND b.created_at>? ORDER BY 1, 2`, s.now().Add(-buildLookback).Unix())
	if err != nil {
		return err
	}
	type row struct{ eco, name, version string }
	var all []row
	for rows.Next() {
		var a row
		if err := rows.Scan(&a.eco, &a.name, &a.version); err != nil {
			rows.Close()
			return err
		}
		all = append(all, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	// ponytail: one OSV query per cached package each hour, as a safety net behind the change feed.
	done := map[row]bool{}
	for _, a := range all {
		key := row{a.eco, a.name, ""}
		if done[key] {
			continue
		}
		done[key] = true
		if err := s.recheckPackage(ctx, a.eco, a.name); err != nil {
			slog.Warn("recheck skipped a package", "name", a.name, "err", err)
		}
	}
	return nil
}

// flagProjects opens an incident for any version a project's lockfile uses that's reported as malware.
func (s *Server) flagProjects(ctx context.Context, eco, name string, mal []malEntry) error {
	if len(mal) == 0 {
		return nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT version FROM project_packages WHERE eco=? AND name=?
		UNION SELECT i.version FROM build_items i JOIN builds b ON b.id=i.build_id WHERE i.eco=? AND i.name=? AND i.role='consumed' AND b.created_at>?`,
		eco, name, eco, name, s.now().Add(-buildLookback).Unix())
	if err != nil {
		return err
	}
	defer rows.Close()
	var versions []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return err
		}
		versions = append(versions, v)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, v := range versions {
		for _, m := range mal {
			if m.Matches(v) {
				s.openIncident(ctx, "malware-in-project", eco, name, v, m.ID+": a project or build uses this version")
				break
			}
		}
	}
	return nil
}

// recheckPackage refreshes a package's threat data, which also updates what clients are offered,
// and opens an incident for any version already pulled that's now reported as malware.
func (s *Server) recheckPackage(ctx context.Context, eco, name string) error {
	mal, err := s.malware(ctx, eco, name, true)
	if err != nil {
		return err
	}
	custom, err := s.customFeedEntries(ctx, eco, name)
	if err != nil {
		return err
	}
	mal = append(slices.Clip(mal), custom...)
	// Only what a client actually received counts, because a file can be stored just to compare it.
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT version FROM events WHERE eco=? AND name=? AND action='cleared'`, eco, name)
	if err != nil {
		return err
	}
	var versions []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			rows.Close()
			return err
		}
		versions = append(versions, v)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, v := range versions {
		for _, m := range mal {
			if m.Matches(v) {
				s.openIncident(ctx, "malware-after-pull", eco, name, v, m.ID+": cached and possibly installed before this report appeared")
				break
			}
		}
	}
	return s.flagProjects(ctx, eco, name, mal)

}
