package server

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/pratiquedev/pratique/internal/policy"
)

// A compliance report answers what an auditor asks: what the policy is, what it did over a period, who
// has been given exceptions, and how to check the record hasn't been changed. It's one set of facts,
// shown as a page to print and as JSON for tools, and it can be produced on a schedule by a command.

var reportPeriods = []int{30, 90, 365}

const maxReportIncidents = 1000

type reportRule struct {
	Name    string `json:"name"`
	Action  string `json:"action"`
	Setting string `json:"setting,omitempty"`
	InCode  bool   `json:"in_code"`
}

type reportQuarantine struct {
	Registry string `json:"registry"`
	Window   string `json:"window"`
	Source   string `json:"source"`
}

type reportTeam struct {
	Name    string       `json:"name"`
	Tokens  int          `json:"tokens"`
	Changes []teamChange `json:"changes"`
	InCode  bool         `json:"in_code"`
}

type reportException struct {
	Registry string    `json:"registry"`
	Package  string    `json:"package"`
	Version  string    `json:"version"`
	Action   string    `json:"action"`
	Reason   string    `json:"reason"`
	Owner    string    `json:"owner"`
	SetBy    string    `json:"set_by"`
	Set      time.Time `json:"set"`
	Expires  time.Time `json:"expires,omitzero"`
	InCode   bool      `json:"in_code"`
}

type reportIncident struct {
	Title    string    `json:"title"`
	Registry string    `json:"registry"`
	Package  string    `json:"package"`
	Version  string    `json:"version"`
	Opened   time.Time `json:"opened"`
	Resolved time.Time `json:"resolved,omitzero"`
}

type complianceReport struct {
	Generated time.Time `json:"generated"`
	Days      int       `json:"period_days"`
	From      time.Time `json:"from"`

	Cleared        int `json:"files_cleared"`
	Held           int `json:"held"`
	Refused        int `json:"refused"`
	Packages       int `json:"packages_requested"`
	Approved       int `json:"requests_approved"`
	Denied         int `json:"requests_denied"`
	Pending        int `json:"requests_pending"`
	OpenIncidents  int `json:"incidents_open"`
	Projects       int `json:"projects_reporting"`
	Builds         int `json:"builds_recorded"`
	Verified       int `json:"releases_with_verified_builds"`
	FailedVerified int `json:"releases_failing_verification"`
	TokensPeople   int `json:"tokens_people"`
	TokensBots     int `json:"tokens_bots"`
	TokensAI       int `json:"tokens_ai_agents"`
	TokensForever  int `json:"tokens_without_expiry"`

	Quarantine []reportQuarantine `json:"quarantine"`
	Rules      []reportRule       `json:"rules"`
	Teams      []reportTeam       `json:"teams"`
	Exceptions []reportException  `json:"exceptions"`
	Forever    int                `json:"allows_without_expiry"`
	Incidents  []reportIncident   `json:"incidents"`
	// A list cut at its limit says so, because a report that looks complete but isn't misleads.
	ExceptionsTruncated bool `json:"exceptions_truncated"`
	IncidentsTruncated  bool `json:"incidents_truncated"`

	AuditSigned bool   `json:"audit_log_signed"`
	AuditEvents int    `json:"audit_log_events"`
	AuditHead   string `json:"audit_log_head"`
}

func (s *Server) buildReport(ctx context.Context, days int) (*complianceReport, error) {
	now := s.now()
	from := now.Add(-time.Duration(days) * 24 * time.Hour)
	rep := &complianceReport{Generated: now, Days: days, From: from, Quarantine: []reportQuarantine{}, Rules: []reportRule{}, Teams: []reportTeam{}, Exceptions: []reportException{}, Incidents: []reportIncident{}, AuditSigned: s.cfg.AuditKey != nil}
	one := func(dst *int, q string, args ...any) error { return s.db.QueryRowContext(ctx, q, args...).Scan(dst) }

	rows, err := s.db.QueryContext(ctx, `SELECT action, count(*) FROM events WHERE ts>? AND action IN ('cleared','held','refused') GROUP BY action`, from.Unix())
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var action string
		var n int
		if err := rows.Scan(&action, &n); err != nil {
			rows.Close()
			return nil, err
		}
		switch action {
		case "cleared":
			rep.Cleared = n
		case "held":
			rep.Held = n
		case "refused":
			rep.Refused = n
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, c := range []struct {
		dst  *int
		q    string
		args []any
	}{
		{&rep.Packages, `SELECT count(*) FROM (SELECT DISTINCT eco, name FROM events WHERE ts>? AND name<>'') x`, []any{from.Unix()}},
		{&rep.Approved, `SELECT count(*) FROM requests WHERE status='approved' AND decided_at>?`, []any{from.Unix()}},
		{&rep.Denied, `SELECT count(*) FROM requests WHERE status='denied' AND decided_at>?`, []any{from.Unix()}},
		{&rep.Pending, `SELECT count(*) FROM requests WHERE status='pending'`, nil},
		{&rep.OpenIncidents, `SELECT count(*) FROM incidents WHERE resolved_at IS NULL`, nil},
		{&rep.Projects, `SELECT count(*) FROM projects`, nil},
		{&rep.Builds, `SELECT count(*) FROM builds WHERE created_at>?`, []any{from.Unix()}},
		{&rep.Verified, `SELECT count(*) FROM provenance WHERE status='verified'`, nil},
		{&rep.FailedVerified, `SELECT count(*) FROM provenance WHERE status='invalid'`, nil},
		{&rep.TokensPeople, `SELECT count(*) FROM tokens WHERE bot=0 AND triage=0`, nil},
		{&rep.TokensBots, `SELECT count(*) FROM tokens WHERE bot=1 AND triage=0`, nil},
		{&rep.TokensAI, `SELECT count(*) FROM tokens WHERE triage=1`, nil},
		{&rep.TokensForever, `SELECT count(*) FROM tokens WHERE expires_at IS NULL`, nil},
		{&rep.AuditEvents, `SELECT count(*) FROM events`, nil},
	} {
		if err := one(c.dst, c.q, c.args...); err != nil {
			return nil, fmt.Errorf("%s: %w", c.q, err)
		}
	}
	if err := s.db.QueryRowContext(ctx, `SELECT hash FROM chain_head WHERE id=1`).Scan(&rep.AuditHead); err != nil {
		return nil, err
	}

	for _, eco := range []string{"npm", "pypi", "composer", "go", "maven", "nuget", "terraform", "opentofu", "helm"} {
		q, source, err := s.quarantineFor(ctx, eco, "")
		if err != nil {
			return nil, err
		}
		label := map[string]string{"registry": "Set for this registry", "default": "Server default", "package": "Set for this registry"}[source]
		if s.managedQuarantine(eco, "") {
			label = "Config file"
		}
		rep.Quarantine = append(rep.Quarantine, reportQuarantine{ecoLabel(eco), quarantineLabel(q), label})
	}
	rules, err := s.rules(ctx)
	if err != nil {
		return nil, err
	}
	for _, d := range policy.RuleDefs {
		r := rules[d.Code]
		setting := r.Param
		if setting != "" && d.ParamUnit != "" {
			setting += " " + d.ParamUnit
		}
		rep.Rules = append(rep.Rules, reportRule{d.Label, titleCase(r.Mode), setting, r.Managed})
	}
	teams, err := s.allTeams(ctx)
	if err != nil {
		return nil, err
	}
	for _, t := range teams {
		changes := s.describeTeam(t, rules)
		if changes == nil {
			changes = []teamChange{}
		}
		rep.Teams = append(rep.Teams, reportTeam{t.Name, t.Tokens, changes, t.Managed})
	}
	active, err := s.activeExceptions(ctx)
	if err != nil {
		return nil, err
	}
	if len(active) > maxActiveExceptions {
		active, rep.ExceptionsTruncated = active[:maxActiveExceptions], true
	}
	for _, o := range active {
		owner := o.Owner
		if owner == "" {
			owner = o.Actor
		}
		rep.Exceptions = append(rep.Exceptions, reportException{ecoLabel(o.Eco), o.Name, o.Version, titleCase(o.Action), o.Reason, owner, o.Actor, o.CreatedAt, o.ExpiresAt, o.Managed})
	}
	// Counted in full, not from the list, which may be cut.
	if err := one(&rep.Forever, `SELECT count(*) FROM overrides WHERE action='allow' AND expires_at IS NULL`); err != nil {
		return nil, err
	}
	if s.cfg.Managed != nil {
		for _, m := range s.cfg.Managed.Exceptions {
			if m.Action == "allow" && m.ExpiresAt.IsZero() {
				rep.Forever++
			}
		}
	}
	rows, err = s.db.QueryContext(ctx, `SELECT kind, eco, name, version, ts, coalesce(resolved_at, 0) FROM incidents WHERE ts>? OR resolved_at IS NULL ORDER BY ts DESC LIMIT ?`, from.Unix(), maxReportIncidents+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var in reportIncident
		var kind, eco string
		var opened, resolved int64
		if err := rows.Scan(&kind, &eco, &in.Package, &in.Version, &opened, &resolved); err != nil {
			return nil, err
		}
		in.Title, in.Registry, in.Opened = incidentTitle(kind), ecoLabel(eco), time.Unix(opened, 0)
		if resolved > 0 {
			in.Resolved = time.Unix(resolved, 0)
		}
		if len(rep.Incidents) == maxReportIncidents {
			rep.IncidentsTruncated = true
			break
		}
		rep.Incidents = append(rep.Incidents, in)
	}
	return rep, rows.Err()
}

func reportDays(r *http.Request) int {
	if n, err := strconv.Atoi(r.URL.Query().Get("days")); err == nil {
		for _, p := range reportPeriods {
			if n == p {
				return n
			}
		}
	}
	return reportPeriods[0]
}

func (s *Server) uiReport(w http.ResponseWriter, r *http.Request) {
	rep, err := s.buildReport(r.Context(), reportDays(r))
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "reports", "Compliance report", map[string]any{"Report": rep, "Periods": reportPeriods})
}

func (s *Server) uiReportJSON(w http.ResponseWriter, r *http.Request) {
	rep, err := s.buildReport(r.Context(), reportDays(r))
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="pratique-compliance-%s.json"`, rep.Generated.UTC().Format("2006-01-02")))
	s.logEvent(r.Context(), event{Actor: actorOf(r), IP: s.clientIP(r), Action: "setting", Rule: "report", Detail: fmt.Sprintf("compliance report exported, covering %d days", rep.Days)})
	writeJSON(w, http.StatusOK, rep)
}

// runReport prints the report, so a scheduled job can keep a copy somewhere the server can't touch.
func runReport(configPath string, args []string) error {
	fl := flag.NewFlagSet("report", flag.ContinueOnError)
	days := fl.Int("days", 30, "the period to cover: 30, 90 or 365 days")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if *days != 30 && *days != 90 && *days != 365 {
		return fmt.Errorf("--days must be 30, 90 or 365")
	}
	managed, err := loadConfigFile(configPath)
	if err != nil {
		return err
	}
	cfg, err := configFromEnv()
	if err != nil {
		return err
	}
	cfg.Managed = managed
	s, err := newServer(cfg)
	if err != nil {
		return err
	}
	defer s.db.Close()
	rep, err := s.buildReport(context.Background(), *days)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(rep)
}
