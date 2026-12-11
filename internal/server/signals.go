package server

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/pratiquedev/pratique/internal/policy"

	"golang.org/x/mod/semver"
)

func (s *Server) rules(ctx context.Context) (map[string]policy.Rule, error) {
	out := make(map[string]policy.Rule, len(policy.RuleDefs))
	for _, d := range policy.RuleDefs {
		mode := d.DefaultMode
		if mode == "" {
			mode = policy.ModeWarn
		}
		out[d.Code] = policy.Rule{RuleDef: d, Mode: mode, Param: d.DefaultParam}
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

// --- Typosquats

// --- What each registry's metadata reveals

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
	var def policy.RuleDef
	for _, d := range policy.RuleDefs {
		if d.Code == code {
			known, def = true, d
		}
	}
	if !known || !def.ValidMode(mode) || len(param) > 500 {
		s.message(w, r, http.StatusBadRequest, "That rule wasn't saved", "The rule or its setting isn't valid.")
		return
	}
	if def.ParamLabel == "" {
		param = ""
	}
	if def.ParamKind == "severity" {
		param = strings.ToLower(param)
	}
	if problem := def.ValidParam(param); problem != "" {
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

// npmFacts walks versions in publish order, because several signals compare a version with the one
// before it. Prereleases count too: attackers use them, and they're what clients see.
func npmFacts(doc *npmDoc, now time.Time) map[string]policy.Facts {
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
	out := make(map[string]policy.Facts, len(list))
	established := len(list) > 0 && policy.IsEstablished(list[0].at, len(list), now)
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
		f := policy.Facts{License: policy.NPMLicense(m["license"]), Established: established, Deprecated: policy.NPMDeprecated(m["deprecated"])}
		if len(list) > 0 && !list[len(list)-1].at.IsZero() {
			f.Idle = now.Sub(list[len(list)-1].at)
		}
		if !first {
			f.ReleaseGap = policy.RecentGap(previousAt, e.at, now)
		}
		previousAt = e.at
		for _, field := range []string{"dependencies", "optionalDependencies", "peerDependencies"} {
			f.Signals = append(f.Signals, policy.RemoteDependencySignals(field, m[field])...)
		}
		_, pre := scriptsDoc["preinstall"]
		_, ins := scriptsDoc["install"]
		_, post := scriptsDoc["postinstall"]
		declared := string(m["hasInstallScript"])
		scripts := (declared != "" && declared != "false" && declared != "null") || pre || ins || post
		provenance := len(dist["attestations"]) > 0 && string(dist["attestations"]) != "null"
		trusted := len(user["trustedPublisher"]) > 0
		recent := now.Sub(e.at) < policy.SignalWindow
		if scripts {
			f.Signals = append(f.Signals, policy.Signal{Code: "install-script", Detail: "this version runs code during install"})
			if recent && !first && !prevScripts {
				f.Signals = append(f.Signals, policy.Signal{Code: "install-script-added", Detail: "the previous version had no install script"})
			}
		}
		// A move to trusted publishing shows up as a new account, but it's a project tightening its
		// security, with the release tied to its repository instead of a person's token.
		if recent && publisher != "" && !trusted && len(publishers) > 0 && !publishers[publisher] {
			f.Signals = append(f.Signals, policy.Signal{Code: "new-publisher", Detail: "first release published by " + publisher})
		}
		if recent && prevProvenance && !provenance {
			f.Signals = append(f.Signals, policy.Signal{Code: "provenance-dropped", Detail: "the previous version had build provenance, and this one doesn't"})
		}
		if publisher != "" {
			publishers[publisher] = true
		}
		prevScripts, prevProvenance, first = scripts, provenance, false
		out[e.version] = f
	}
	return out
}

// pypiFacts groups files by version. A version has provenance if any of its files do.
func pypiFacts(doc *pypiDoc, license string, now time.Time) map[string]policy.Facts {
	type info struct {
		at         time.Time
		first      time.Time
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
		t := f.uploaded()
		if t.After(e.at) {
			e.at = t
		}
		if !t.IsZero() && (e.first.IsZero() || t.Before(e.first)) {
			e.first = t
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
	out := make(map[string]policy.Facts, len(versions))
	established := len(versions) > 0 && policy.IsEstablished(byVersion[versions[0]].at, len(versions), now)
	prev := false
	var previousAt time.Time
	for i, v := range versions {
		e := byVersion[v]
		f := policy.Facts{License: license, Established: established, Idle: now.Sub(byVersion[versions[len(versions)-1]].at), FirstFile: e.first}
		if e.allYanked && e.files > 0 {
			f.Deprecated = "yanked by its maintainer"
			if e.yankReason != "" {
				f.Deprecated = policy.ClampText("yanked by its maintainer: " + e.yankReason)
			}
		}
		if i > 0 {
			f.ReleaseGap = policy.RecentGap(previousAt, e.at, now)
		}
		previousAt = e.at
		if now.Sub(e.at) < policy.SignalWindow && prev && !e.provenance {
			f.Signals = append(f.Signals, policy.Signal{Code: "provenance-dropped", Detail: "the previous version had build provenance, and this one doesn't"})
		}
		prev = e.provenance
		out[v] = f
	}
	return out
}
