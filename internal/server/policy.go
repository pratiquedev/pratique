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
	"net/url"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/pratiquedev/pratique/internal/policy"
)

const (
	intelTTL      = time.Hour
	recheckEvery  = time.Hour
	maxIntelBytes = 64 << 20
	// intelMaxStale is how long a cached copy stands in for OSV during an outage. Past it, the package
	// can't be evaluated and isn't served, rather than trusting threat data that may be weeks old.
	intelMaxStale = 7 * 24 * time.Hour
)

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

func (s *Server) reserved(name string) bool {
	for _, p := range s.conf().Reserved {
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
	ok, _ := path.Match(policy.NormalizePyPI(pattern), policy.NormalizePyPI(name))
	return ok
}

func (s *Server) policyFor(ctx context.Context, eco, name string) (*policy.Policy, error) {
	data, err := s.intel(ctx, eco, name, false)
	if err != nil {
		return nil, err
	}
	ov, err := s.overridesFor(ctx, eco, name)
	if err != nil {
		return nil, err
	}
	m := make(map[string]policy.Override, len(ov))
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
	p := &policy.Policy{Now: s.now, Quarantine: q, Malware: data.Malware, Vulns: data.Vulns, Rules: rules, Overrides: m}
	if rules["typosquat"].Mode != policy.ModeOff {
		p.TyposquatOf = policy.TyposquatTarget(eco, name)
	}
	if rules[policy.ManifestMismatch].Mode != policy.ModeOff {
		if p.Manifest, err = s.manifestProblems(ctx, eco, name); err != nil {
			return nil, err
		}
	}
	if rules[policy.ProvenanceInvalid].Mode != policy.ModeOff || rules[policy.ProvenanceRepo].Mode != policy.ModeOff {
		if p.Provenance, err = s.provenanceFor(ctx, eco, name); err != nil {
			return nil, err
		}
		var since int64
		err := s.db.QueryRowContext(ctx, `SELECT repo, created_at FROM package_repos WHERE eco=? AND name=?`, eco, name).Scan(&p.RequiredRepo, &since)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		p.RequiredSince = time.Unix(since, 0)
	}
	if rules[policy.FastTrackRule].Mode == policy.ModeFastTrack && len(data.Vulns) > 0 {
		if p.InUse, err = s.versionsInUse(ctx, eco, name); err != nil {
			return nil, err
		}
	}
	return p, nil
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

// exceptionHint tells a blocked developer where to read why, and ask for an exception. With a version,
// the link opens that version's explanation, where the request button is.
func (s *Server) exceptionHint(eco, name, version string) string {
	link := s.cfg.PublicURL + "/packages/" + eco + "/" + name
	if version != "" {
		link += "?version=" + url.QueryEscape(version) + "#why"
	}
	return "To see why, or request an exception, open " + link
}

// refusalAdvice adds what a developer should do, when there's something to do beyond waiting.
func refusalAdvice(rule string) string {
	if rule == "malware" {
		return " If this version is already installed anywhere, treat that machine as compromised and tell your security team."
	}
	return ""
}

// clientRefusal answers a package client in the form it shows its user. npm prints the "error" field of
// a JSON body and ignores plain text, so an npm developer would otherwise see only "403 Forbidden".
func clientRefusal(w http.ResponseWriter, r *http.Request, code int, msg string) {
	if strings.HasPrefix(r.URL.Path, "/npm/") {
		writeJSON(w, code, map[string]string{"error": msg})
		return
	}
	http.Error(w, msg, code)
}

func (s *Server) overridesFor(ctx context.Context, eco, name string) ([]policy.Override, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT version, action, reason, actor, owner, created_at, coalesce(expires_at, 0) FROM overrides
		 WHERE eco=? AND name=? AND (expires_at IS NULL OR expires_at>?) ORDER BY created_at DESC`, eco, name, s.now().Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []policy.Override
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
		o := policy.Override{Eco: eco, Name: name}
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

func (s *Server) malware(ctx context.Context, eco, name string, force bool) ([]policy.Advisory, error) {
	d, err := s.intel(ctx, eco, name, force)
	return d.Malware, err
}

// intel returns a package's OSV records. A stale copy is preferred to an outage, up to intelMaxStale,
// but a package with no threat data, or only data older than that, is not served.
func (s *Server) intel(ctx context.Context, eco, name string, force bool) (policy.Intel, error) {
	// OSV has no records for Terraform providers or modules, or for Helm charts. Custom feeds, blocks and
	// exceptions still apply.
	if s.cfg.Managed != nil && s.cfg.Managed.OSVDisabled || tfEco(eco) || eco == "helm" {
		return policy.Intel{}, nil
	}
	// An internal name is never sent outside, and public reports about that name aren't about this package.
	if private, err := s.isPrivate(ctx, eco, name); err != nil {
		return policy.Intel{}, err
	} else if private {
		return policy.Intel{}, nil
	}
	var body []byte
	var fetched int64
	err := s.db.QueryRowContext(ctx, `SELECT body, fetched_at FROM intel WHERE eco=? AND name=?`, eco, name).Scan(&body, &fetched)
	cached := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return policy.Intel{}, err
	}
	var data policy.Intel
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
		if cached && s.now().Sub(time.Unix(fetched, 0)) < intelMaxStale {
			slog.Warn("OSV unavailable, using stale threat data", "eco", eco, "name", name, "err", err)
			return data, nil
		}
		return policy.Intel{}, fmt.Errorf("%w: %v", errIntelUnavailable, err)
	}
	body, err = json.Marshal(fresh)
	if err != nil {
		return policy.Intel{}, err
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO intel (eco, name, body, fetched_at) VALUES (?,?,?,?)
		 ON CONFLICT (eco, name) DO UPDATE SET body=excluded.body, fetched_at=excluded.fetched_at`,
		eco, name, body, s.now().Unix())
	return fresh, err
}

func (s *Server) queryOSV(ctx context.Context, eco, name string) (policy.Intel, error) {
	data := policy.Intel{Malware: []policy.Advisory{}, Vulns: []policy.Advisory{}}
	token := ""
	for range 50 {
		q := map[string]any{"package": map[string]string{"name": name, "ecosystem": policy.OSVEcosystem(eco)}}
		if token != "" {
			q["page_token"] = token
		}
		b, err := json.Marshal(q)
		if err != nil {
			return policy.Intel{}, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.conf().OSVURL+"/v1/query", bytes.NewReader(b))
		if err != nil {
			return policy.Intel{}, err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := s.http.Do(req)
		if err != nil {
			return policy.Intel{}, err
		}
		var out struct {
			Vulns []policy.OSVRecord `json:"vulns"`
			Next  string             `json:"next_page_token"`
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return policy.Intel{}, fmt.Errorf("OSV returned %d", resp.StatusCode)
		}
		err = json.NewDecoder(io.LimitReader(resp.Body, maxIntelBytes)).Decode(&out)
		resp.Body.Close()
		if err != nil {
			return policy.Intel{}, fmt.Errorf("decoding OSV response: %w", err)
		}
		for _, v := range out.Vulns {
			if e, ok := policy.AdvisoryFromOSV(v, name, policy.OSVEcosystem(eco)); ok {
				data.Malware = append(data.Malware, e)
			} else if e, ok := policy.AffectedEntry(v, name, policy.OSVEcosystem(eco)); ok && v.Withdrawn == "" && !policy.IsMalwareRecord(v) {
				e.Severity = v.DatabaseSpecific.Severity
				data.Vulns = append(data.Vulns, e)
			}
		}
		if out.Next == "" {
			return data, nil
		}
		token = out.Next
	}
	return policy.Intel{}, errors.New("OSV pagination did not finish")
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
func (s *Server) flagProjects(ctx context.Context, eco, name string, mal []policy.Advisory) error {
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

// listingNote is what a client shows next to a version it can't download: npm as a deprecation and pip
// or uv as a yank reason, when a developer asks for that version.
func (s *Server) listingNote(v policy.Verdict, eco, name, version string) string {
	return "Pratique: " + v.Status() + ", " + v.Reason + "." + refusalAdvice(v.Rule) + " " + s.exceptionHint(eco, name, version)
}
