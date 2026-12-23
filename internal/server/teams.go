package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pratiquedev/pratique/internal/policy"
)

// A team is a set of tokens with its own quarantine and rules, such as strict for production CI and
// looser for experiments. It changes what those clients are offered, and nothing else: known malware
// and a person's decision on a package apply to everyone. A team made in the UI can't relax what the
// config file sets, because that would be a way around policy as code.

var teamNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,59}$`)

type teamRule struct {
	Mode, Param string
}

type team struct {
	Name       string
	Quarantine *time.Duration // nil follows the registry's setting
	Rules      map[string]teamRule
	Managed    bool
	Actor      string
	UpdatedAt  time.Time
	Tokens     int
	Groups     []string // identity provider groups whose people join
}

type teamKey struct{}

// withTeam shows a request what a team's clients would get.
func withTeam(ctx context.Context, name string) context.Context {
	return context.WithValue(ctx, teamKey{}, name)
}

// teamOf finds whose rules apply: a team being previewed, or the one the client's token belongs to.
func teamOf(ctx context.Context) string {
	if name, ok := ctx.Value(teamKey{}).(string); ok {
		return name
	}
	if p, ok := ctx.Value(principalKey{}).(principal); ok {
		return p.Team
	}
	return ""
}

func (s *Server) loadTeam(ctx context.Context, name string) (*team, error) {
	if s.cfg.Managed != nil {
		for i := range s.cfg.Managed.Teams {
			if s.cfg.Managed.Teams[i].Name == name {
				t := s.cfg.Managed.Teams[i]
				return &t, nil
			}
		}
	}
	t := &team{Name: name, Rules: map[string]teamRule{}}
	var seconds sql.NullInt64
	var ts int64
	err := s.db.QueryRowContext(ctx, `SELECT quarantine_seconds, actor, updated_at FROM teams WHERE name=?`, name).Scan(&seconds, &t.Actor, &ts)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	t.UpdatedAt = time.Unix(ts, 0)
	if seconds.Valid {
		d := time.Duration(seconds.Int64) * time.Second
		t.Quarantine = &d
	}
	rows, err := s.db.QueryContext(ctx, `SELECT code, mode, param FROM team_rules WHERE team=?`, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var code string
		var r teamRule
		if err := rows.Scan(&code, &r.Mode, &r.Param); err != nil {
			return nil, err
		}
		t.Rules[code] = r
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	t.Groups, err = s.queryStrings(ctx, `SELECT name FROM team_groups WHERE team=? ORDER BY name`, name)
	return t, err
}

// applyTeam changes a package's quarantine and rules for a team. A rule for that one package still
// wins, because it's the most specific decision anyone has made.
func (s *Server) applyTeam(t *team, eco, source string, q time.Duration, rules map[string]policy.Rule) time.Duration {
	if t.Quarantine != nil && source != "package" && (t.Managed || !s.managedQuarantine(eco, "")) {
		q = *t.Quarantine
	}
	for code, tr := range t.Rules {
		r, known := rules[code]
		if !known || !r.ValidMode(tr.Mode) || (r.Managed && !t.Managed) {
			continue
		}
		r.Mode = tr.Mode
		if tr.Param != "" {
			r.Param = tr.Param
		}
		rules[code] = r
	}
	return q
}

func (s *Server) allTeams(ctx context.Context) ([]team, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name FROM teams ORDER BY name`)
	if err != nil {
		return nil, err
	}
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			rows.Close()
			return nil, err
		}
		names = append(names, n)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if s.cfg.Managed != nil {
		for _, t := range s.cfg.Managed.Teams {
			if !slices.Contains(names, t.Name) {
				names = append(names, t.Name)
			}
		}
	}
	slices.Sort(names)
	out := make([]team, 0, len(names))
	for _, n := range names {
		t, err := s.loadTeam(ctx, n)
		if err != nil {
			return nil, err
		}
		if t == nil {
			continue
		}
		if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM tokens WHERE team=?`, n).Scan(&t.Tokens); err != nil {
			return nil, err
		}
		if s.cfg.Managed != nil {
			for _, tn := range s.cfg.Managed.TokenTeams {
				if tn == n {
					t.Tokens++
				}
			}
		}
		out = append(out, *t)
	}
	return out, nil
}

// --- Pages

type teamChange struct {
	Label, Value string
}

type teamCard struct {
	team
	Changes []teamChange
}

// describeTeam says what makes a team different, in the words the Settings page uses.
func (s *Server) describeTeam(t team, rules map[string]policy.Rule) []teamChange {
	var out []teamChange
	if t.Quarantine != nil {
		out = append(out, teamChange{"Quarantine", quarantineLabel(*t.Quarantine)})
	}
	for _, d := range policy.RuleDefs {
		tr, ok := t.Rules[d.Code]
		if !ok {
			continue
		}
		value := titleCase(tr.Mode)
		if tr.Param != "" {
			value += " (" + tr.Param
			if d.ParamUnit != "" {
				value += " " + d.ParamUnit
			}
			value += ")"
		}
		if rules[d.Code].Managed && !t.Managed {
			value += ", but the config file overrides it"
		}
		out = append(out, teamChange{d.Label, value})
	}
	return out
}

func (s *Server) uiTeams(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	teams, err := s.allTeams(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	rules, err := s.rules(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	cards := make([]teamCard, 0, len(teams))
	for _, t := range teams {
		cards = append(cards, teamCard{t, s.describeTeam(t, rules)})
	}
	s.render(w, r, http.StatusOK, "teams", "Teams", map[string]any{"Teams": cards})
}

type teamRuleRow struct {
	policy.Rule
	Inherit     bool
	TeamMode    string
	TeamParam   string
	Locked      bool
	DefaultText string
}

func (s *Server) uiTeam(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	t, err := s.loadTeam(ctx, r.PathValue("name"))
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if t == nil {
		http.NotFound(w, r)
		return
	}
	rules, err := s.rules(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	rows := make([]teamRuleRow, 0, len(policy.RuleDefs))
	for _, d := range policy.RuleDefs {
		base := rules[d.Code]
		row := teamRuleRow{Rule: base, Inherit: true, Locked: base.Managed && !t.Managed, DefaultText: titleCase(base.Mode)}
		if tr, ok := t.Rules[d.Code]; ok {
			row.Inherit, row.TeamMode, row.TeamParam = false, tr.Mode, tr.Param
		}
		rows = append(rows, row)
	}
	var changed, unchanged []teamRuleRow
	for _, row := range rows {
		if row.Inherit {
			unchanged = append(unchanged, row)
		} else {
			changed = append(changed, row)
		}
	}
	tokens, err := s.teamTokens(ctx, t.Name)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	value, hours, custom := 0, false, t.Quarantine != nil
	if custom {
		value, hours = windowInputs(*t.Quarantine)
	} else {
		value, hours = windowInputs(s.cfg.Quarantine)
	}
	s.render(w, r, http.StatusOK, "team", t.Name, map[string]any{
		"Team": t, "Changed": changed, "Unchanged": unchanged, "Tokens": tokens, "CustomQuarantine": custom, "QuarantineValue": value, "QuarantineHours": hours,
		"Default": s.cfg.Quarantine, "QuarantineLocked": s.managedQuarantine("npm", "") || s.managedQuarantine("pypi", "") || s.managedQuarantine("composer", "") || s.managedQuarantine("go", "") || s.managedQuarantine("maven", "") || s.managedQuarantine("nuget", "") || s.managedQuarantine("terraform", "") || s.managedQuarantine("opentofu", "") || s.managedQuarantine("helm", ""),
	})
}

func (s *Server) teamTokens(ctx context.Context, name string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name FROM tokens WHERE team=? ORDER BY name LIMIT 500`, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	if s.cfg.Managed != nil {
		for token, tn := range s.cfg.Managed.TokenTeams {
			if tn == name {
				out = append(out, token+" (config file)")
			}
		}
	}
	slices.Sort(out)
	return out, rows.Err()
}

func (s *Server) managedTeam(name string) bool {
	if s.cfg.Managed == nil {
		return false
	}
	return slices.ContainsFunc(s.cfg.Managed.Teams, func(t team) bool { return t.Name == name })
}

func (s *Server) uiCreateTeam(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PostFormValue("name"))
	if !teamNameRe.MatchString(name) {
		s.message(w, r, http.StatusBadRequest, "That team wasn't created", "Use up to 60 letters, numbers, spaces, dots, dashes and underscores, starting with a letter or number.")
		return
	}
	if s.managedTeam(name) {
		s.managedConflict(w, r)
		return
	}
	ctx := r.Context()
	res, err := s.db.ExecContext(ctx, `INSERT INTO teams (name, actor, updated_at) VALUES (?,?,?) ON CONFLICT DO NOTHING`, name, actorOf(r), s.now().Unix())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		s.message(w, r, http.StatusConflict, "That team already exists", "Open it from the Teams page, or choose another name.")
		return
	}
	s.logEvent(ctx, event{Actor: actorOf(r), IP: s.clientIP(r), Action: "setting", Rule: "team", Detail: "team " + name + " created"})
	noticeRedirect(w, r, teamPath(name), "team-created")
}

func teamPath(name string) string {
	return "/teams/" + strings.ReplaceAll(name, " ", "%20")
}

// uiSaveTeam saves a team's whole policy at once, because what matters is the result taken together.
func (s *Server) uiSaveTeam(w http.ResponseWriter, r *http.Request) {
	defer s.forgetBlocked()
	name := r.PathValue("name")
	if s.managedTeam(name) {
		s.managedConflict(w, r)
		return
	}
	ctx := r.Context()
	t, err := s.loadTeam(ctx, name)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if t == nil {
		http.NotFound(w, r)
		return
	}
	var seconds any
	if r.PostFormValue("quarantine") == "custom" {
		window, ok := formWindow(r.PostFormValue("value"), r.PostFormValue("unit"), maxQuarantine)
		if !ok {
			s.message(w, r, http.StatusBadRequest, "That team wasn't saved", "Enter a quarantine from 0 up to 365 days. Use 0 for none.")
			return
		}
		seconds = int64(window / time.Second)
	}
	type saved struct {
		code string
		teamRule
	}
	var list []saved
	for _, d := range policy.RuleDefs {
		mode := r.PostFormValue("mode-" + d.Code)
		if mode == "" || mode == "inherit" {
			continue
		}
		param := strings.TrimSpace(r.PostFormValue("param-" + d.Code))
		if d.ParamKind == "severity" {
			param = strings.ToLower(param)
		}
		problem := ""
		if !d.ValidMode(mode) {
			problem = "Choose one of the offered actions for " + d.Label + "."
		} else if param != "" {
			if problem = d.ValidParam(param); problem != "" {
				problem = d.Label + ": " + problem
			}
		}
		if len(param) > 500 {
			problem = d.Label + ": that value is too long."
		}
		if problem != "" {
			s.message(w, r, http.StatusBadRequest, "That team wasn't saved", problem)
			return
		}
		if d.ParamLabel == "" {
			param = ""
		}
		list = append(list, saved{d.Code, teamRule{mode, param}})
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE teams SET quarantine_seconds=?, actor=?, updated_at=? WHERE name=?`, seconds, actorOf(r), s.now().Unix(), name); err != nil {
		s.serverError(w, r, err)
		return
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM team_rules WHERE team=?`, name); err != nil {
		s.serverError(w, r, err)
		return
	}
	for _, x := range list {
		if _, err := tx.ExecContext(ctx, `INSERT INTO team_rules (team, code, mode, param) VALUES (?,?,?,?)`, name, x.code, x.Mode, x.Param); err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM team_groups WHERE team=?`, name); err != nil {
		s.serverError(w, r, err)
		return
	}
	groups := csvList(strings.ToLower(r.PostFormValue("groups")))
	slices.Sort(groups)
	groups = slices.Compact(groups)
	for _, g := range groups {
		if _, err := tx.ExecContext(ctx, `INSERT INTO team_groups (team, name) VALUES (?,?)`, name, g); err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.logEvent(ctx, event{Actor: actorOf(r), IP: s.clientIP(r), Action: "setting", Rule: "team", Detail: fmt.Sprintf("team %s saved, with %s of its own and groups %q", name, plural(len(list), "rule"), groups)})
	noticeRedirect(w, r, teamPath(name), "team-saved")
}

func (s *Server) uiDeleteTeam(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if s.managedTeam(name) {
		s.managedConflict(w, r)
		return
	}
	ctx := r.Context()
	for _, q := range []string{`DELETE FROM team_groups WHERE team=?`, `UPDATE tokens SET team='' WHERE team=?`, `DELETE FROM team_rules WHERE team=?`, `DELETE FROM teams WHERE name=?`} {
		if _, err := s.db.ExecContext(ctx, q, name); err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	s.logEvent(ctx, event{Actor: actorOf(r), IP: s.clientIP(r), Action: "setting", Rule: "team", Detail: "team " + name + " deleted, and its tokens went back to the default policy"})
	noticeRedirect(w, r, "/teams", "team-deleted")
}

// uiSetTokenTeam moves a token between teams. It takes effect on that token's next request.
func (s *Server) uiSetTokenTeam(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	name := r.PostFormValue("team")
	if name != "" {
		t, err := s.loadTeam(ctx, name)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		if t == nil {
			s.message(w, r, http.StatusBadRequest, "That token wasn't moved", "There's no team with that name.")
			return
		}
	}
	res, err := s.db.ExecContext(ctx, `UPDATE tokens SET team=? WHERE id=?`, name, id)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		http.NotFound(w, r)
		return
	}
	target := name
	if target == "" {
		target = "the default policy"
	}
	s.logEvent(ctx, event{Actor: actorOf(r), IP: s.clientIP(r), Action: "token", Rule: "team", Detail: fmt.Sprintf("token %d moved to %s", id, target)})
	noticeRedirect(w, r, samePage(r, "/tokens"), "token-moved")
}
