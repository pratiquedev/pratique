package server

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pratiquedev/pratique/internal/policy"

	"github.com/pratiquedev/pratique/internal/blobstore"
	"github.com/pratiquedev/pratique/internal/database"
)

type quarantineRule struct {
	Eco, Name, Actor string
	Window           time.Duration
	UpdatedAt        time.Time
}

// packageQuarantines lists the packages with their own window, from the UI and the config file.
func (s *Server) packageQuarantines(ctx context.Context) ([]quarantineRule, []quarantineRule, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT eco, name, seconds, actor, updated_at FROM quarantine WHERE name<>'' ORDER BY name, eco`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var list []quarantineRule
	for rows.Next() {
		var q quarantineRule
		var secs, ts int64
		if err := rows.Scan(&q.Eco, &q.Name, &secs, &q.Actor, &ts); err != nil {
			return nil, nil, err
		}
		q.Window, q.UpdatedAt = time.Duration(secs)*time.Second, time.Unix(ts, 0)
		list = append(list, q)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	var managed []quarantineRule
	if s.cfg.Managed != nil {
		for key, d := range s.cfg.Managed.Quarantine {
			if eco, name, _ := strings.Cut(key, "\x00"); name != "" {
				managed = append(managed, quarantineRule{Eco: eco, Name: name, Actor: "config file", Window: d})
			}
		}
		sort.Slice(managed, func(i, j int) bool { return managed[i].Name < managed[j].Name })
	}
	return list, managed, nil
}

// windowInputs splits a window into what the form fields show.
func windowInputs(d time.Duration) (int, bool) {
	if d%(24*time.Hour) == 0 {
		return int(d / (24 * time.Hour)), false
	}
	return int(d / time.Hour), true
}

func (s *Server) uiSettings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rows, err := s.db.QueryContext(ctx, `SELECT eco, name, seconds, actor, updated_at FROM quarantine WHERE name='' ORDER BY eco`)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	defer rows.Close()
	registry := map[string]*quarantineRule{}
	for rows.Next() {
		var q quarantineRule
		var secs, ts int64
		if err := rows.Scan(&q.Eco, &q.Name, &secs, &q.Actor, &ts); err != nil {
			s.serverError(w, r, err)
			return
		}
		q.Window = time.Duration(secs) * time.Second
		q.UpdatedAt = time.Unix(ts, 0)
		c := q
		registry[q.Eco] = &c
	}
	type regView struct {
		Eco     string
		Window  time.Duration
		Rule    *quarantineRule
		Value   int
		Hours   bool
		Managed bool
	}
	var regs []regView
	for _, eco := range []string{"npm", "pypi", "composer", "go", "maven", "nuget", "terraform", "opentofu", "helm"} {
		v := regView{Eco: eco, Window: s.cfg.Quarantine, Rule: registry[eco]}
		if v.Rule != nil {
			v.Window = v.Rule.Window
		}
		if s.cfg.Managed != nil {
			if d, ok := s.cfg.Managed.Quarantine[eco+"\x00"]; ok {
				v.Window, v.Managed, v.Rule = d, true, nil
			}
		}
		v.Value, v.Hours = windowInputs(v.Window)
		regs = append(regs, v)
	}
	rules, err := s.rules(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var quarantineRules []policy.Rule
	type ruleGroup struct {
		Name  string
		Rules []policy.Rule
	}
	var ruleGroups []ruleGroup
	for _, g := range policy.RuleGroupOrder {
		group := ruleGroup{Name: g}
		for _, d := range policy.RuleDefs {
			if !d.Quarantine && d.Group == g {
				group.Rules = append(group.Rules, rules[d.Code])
			}
		}
		ruleGroups = append(ruleGroups, group)
	}
	for _, d := range policy.RuleDefs {
		if d.Quarantine {
			quarantineRules = append(quarantineRules, rules[d.Code])
		}
	}
	var feedAt int64
	if err := s.db.QueryRowContext(ctx, `SELECT coalesce(max(synced_at), 0) FROM feed_cursor`).Scan(&feedAt); err != nil {
		s.serverError(w, r, err)
		return
	}
	var feedTime time.Time
	if feedAt > 0 {
		feedTime = time.Unix(feedAt, 0)
	}
	configFile := ""
	if s.cfg.Managed != nil {
		configFile = filepath.Base(s.cfg.Managed.File)
	}
	cache, err := s.metadataCache(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	cacheValue, cacheUnit := int(cache/time.Minute), "minutes"
	if cache%time.Hour == 0 {
		cacheValue, cacheUnit = int(cache/time.Hour), "hours"
	}
	panels, err := s.settingPanels(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "settings", "Settings", map[string]any{
		"Panels": panels, "SecretsKey": s.secretsKey != nil,
		"CacheValue": cacheValue, "CacheUnit": cacheUnit, "CacheManaged": s.cfg.Managed != nil && s.cfg.Managed.MetadataCache > 0,
		"RuleGroups": ruleGroups, "QuarantineRules": quarantineRules, "FeedAt": feedTime, "ConfigFile": configFile,
		"Registries": regs, "Default": s.cfg.Quarantine,
		"Reserved": s.conf().Reserved, "SSO": s.conf().OIDCIssuer != "", "Issuer": s.conf().OIDCIssuer,
		"AuditSigned": s.cfg.AuditKey != nil, "Database": databaseLabel(s.db), "Storage": storageLabel(s.store),
		"Webhook": s.conf().WebhookURL != "", "Metrics": s.conf().MetricsToken != "", "Anonymous": s.cfg.AllowAnonymous,
		"AdminToken": s.cfg.AdminToken != "", "PublicURL": s.cfg.PublicURL, "Startup": s.startupSettings(),
	})
}

func (s *Server) managedQuarantine(eco, name string) bool {
	if s.cfg.Managed == nil {
		return false
	}
	_, ok := s.cfg.Managed.Quarantine[eco+"\x00"+name]
	return ok
}

func (s *Server) uiSetMetadataCache(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Managed != nil && s.cfg.Managed.MetadataCache > 0 {
		s.managedConflict(w, r)
		return
	}
	value, err := strconv.Atoi(r.PostFormValue("value"))
	unit := time.Minute
	switch r.PostFormValue("unit") {
	case "minutes":
	case "hours":
		unit = time.Hour
	default:
		err = errors.New("unknown unit")
	}
	// Checked before multiplying, so a huge number can't overflow into something that looks valid.
	if err != nil || value < 1 || value > int(maxMetadataCache/time.Minute) || time.Duration(value)*unit > maxMetadataCache {
		s.message(w, r, http.StatusBadRequest, "That setting wasn't saved", "Enter a whole number from 1 minute up to 24 hours.")
		return
	}
	d := time.Duration(value) * unit
	ctx := r.Context()
	_, err = s.db.ExecContext(ctx, `INSERT INTO settings (name, seconds, actor, updated_at) VALUES ('metadata_cache',?,?,?)
		ON CONFLICT (name) DO UPDATE SET seconds=excluded.seconds, actor=excluded.actor, updated_at=excluded.updated_at`,
		int64(d/time.Second), actorOf(r), s.now().Unix())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.logEvent(ctx, event{Actor: actorOf(r), IP: s.clientIP(r), Action: "setting", Rule: "metadata-cache", Detail: "metadata cache set to " + d.String()})
	noticeRedirect(w, r, "/settings", "cache-saved")
}

// quarantineBack returns to where the change was made. Registry settings live on the settings page,
// and a package's rule lives on its own page or in the list on the packages page.
func quarantineBack(r *http.Request, eco, name string) string {
	switch {
	case name == "":
		return "/settings"
	case r.PostFormValue("back") == "packages":
		return "/packages"
	}
	return "/packages/" + eco + "/" + name
}

// formWindow reads a whole number of hours or days from a form. It refuses any other unit, and checks the
// number before multiplying, so a huge one can't overflow into a short or negative quarantine.
func formWindow(value, unit string, max time.Duration) (time.Duration, bool) {
	n, err := strconv.Atoi(value)
	var per time.Duration
	switch unit {
	case "hours":
		per = time.Hour
	case "days":
		per = 24 * time.Hour
	default:
		return 0, false
	}
	if err != nil || n < 0 || int64(n) > int64(max/per) {
		return 0, false
	}
	return time.Duration(n) * per, true
}

func (s *Server) uiSetQuarantine(w http.ResponseWriter, r *http.Request) {
	defer s.forgetBlocked()
	eco := r.PostFormValue("eco")
	name := policy.NormalizeName(eco, strings.TrimSpace(r.PostFormValue("name")))
	if s.managedQuarantine(eco, name) {
		s.managedConflict(w, r)
		return
	}
	if ecoLabel(eco) == "" || (name != "" && !validName(eco, name)) {
		s.message(w, r, http.StatusBadRequest, "That setting wasn't saved", "The registry or package name isn't valid.")
		return
	}
	window, ok := formWindow(r.PostFormValue("value"), r.PostFormValue("unit"), maxQuarantine)
	if !ok {
		s.message(w, r, http.StatusBadRequest, "That setting wasn't saved", "Enter a whole number from 0 up to 365 days. Use 0 for no quarantine.")
		return
	}
	ctx := r.Context()
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO quarantine (eco, name, seconds, actor, updated_at) VALUES (?,?,?,?,?)
		 ON CONFLICT (eco, name) DO UPDATE SET seconds=excluded.seconds, actor=excluded.actor, updated_at=excluded.updated_at`,
		eco, name, int64(window/time.Second), actorOf(r), s.now().Unix())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	scope := "all " + ecoLabel(eco) + " packages"
	if name != "" {
		scope = name
	}
	s.logEvent(ctx, event{Actor: actorOf(r), IP: s.clientIP(r), Eco: eco, Name: name, Action: "setting", Rule: "quarantine",
		Detail: "quarantine for " + scope + " set to " + quarantineLabel(window)})
	noticeRedirect(w, r, quarantineBack(r, eco, name), "quarantine-saved")
}

func (s *Server) uiDeleteQuarantine(w http.ResponseWriter, r *http.Request) {
	defer s.forgetBlocked()
	eco, name := r.PostFormValue("eco"), policy.NormalizeName(r.PostFormValue("eco"), r.PostFormValue("name"))
	if ecoLabel(eco) == "" {
		s.message(w, r, http.StatusBadRequest, "That rule wasn't removed", "The registry isn't valid.")
		return
	}
	if s.managedQuarantine(eco, name) {
		s.managedConflict(w, r)
		return
	}
	if _, err := s.db.ExecContext(r.Context(), `DELETE FROM quarantine WHERE eco=? AND name=?`, eco, name); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.logEvent(r.Context(), event{Actor: actorOf(r), IP: s.clientIP(r), Eco: eco, Name: name, Action: "setting", Rule: "quarantine", Detail: "quarantine rule removed"})
	noticeRedirect(w, r, quarantineBack(r, eco, name), "quarantine-removed")
}

func databaseLabel(d *database.DB) string {
	if d.Postgres() {
		return "Postgres"
	}
	return "SQLite"
}

func storageLabel(b blobstore.Store) string {
	if s3, ok := b.(*blobstore.S3); ok {
		return "S3 bucket " + s3.Bucket()
	}
	return "Local disk"
}

func (s *Server) uiConnect(w http.ResponseWriter, r *http.Request) {
	u, err := url.Parse(s.cfg.PublicURL)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "connect", "Connect", map[string]any{
		"URL": s.cfg.PublicURL, "Host": u.Host, "TokensRequired": !s.cfg.AllowAnonymous,
		"Insecure": u.Scheme == "http", "HostName": u.Hostname(), "Reserved": s.conf().Reserved,
	})
}

type startupSetting struct{ Label, Env, Value string }

// startupSettings are the settings the Settings page can't change, with what they are now. The server
// needs them before it can read its database, or they guard what an admin session must not undo.
func (s *Server) startupSettings() []startupSetting {
	c := s.cfg
	set := func(on bool) string {
		if on {
			return "Set"
		}
		return "Not set"
	}
	mode, events := "artifactory", "Kept forever"
	if c.Firewall {
		mode = "firewall"
	}
	if c.EventsDays > 0 {
		events = fmt.Sprintf("Removed after %d days", c.EventsDays)
	}
	return []startupSetting{
		{"Listen address", "PRATIQUE_LISTEN", c.Listen},
		{"Mode", "PRATIQUE_MODE", mode},
		{"TLS certificate and key", "PRATIQUE_TLS_CERT, PRATIQUE_TLS_KEY", cmp.Or(c.TLSCert, "Not set")},
		{"Data folder", "PRATIQUE_DATA", c.DataDir},
		{"Postgres database", "PRATIQUE_DATABASE_URL", set(c.DatabaseURL != "")},
		{"S3 storage", "PRATIQUE_S3_BUCKET and the other PRATIQUE_S3 variables", cmp.Or(c.S3Bucket, "Not set")},
		{"Secrets key", "PRATIQUE_SECRETS_KEY", set(c.SecretsKey != "")},
		{"Audit signing key", "PRATIQUE_AUDIT_KEY", set(c.AuditKey != nil)},
		{"Audit events", "PRATIQUE_EVENTS_DAYS", events},
		{"Admin token", "PRATIQUE_ADMIN_TOKEN", set(os.Getenv("PRATIQUE_ADMIN_TOKEN") != "")},
		{"Client tokens from the environment", "PRATIQUE_CLIENT_TOKENS", strconv.Itoa(len(c.ClientTokens))},
		{"Require a token on a local address", "PRATIQUE_REQUIRE_TOKENS", cmp.Or(os.Getenv("PRATIQUE_REQUIRE_TOKENS"), "false")},
		{"Trust X-Forwarded-For", "PRATIQUE_TRUST_PROXY", strconv.FormatBool(c.TrustProxy)},
		{"Default quarantine", "PRATIQUE_QUARANTINE", c.Quarantine.String()},
		{"Shutdown drain delay", "PRATIQUE_DRAIN_DELAY", c.DrainDelay.String()},
		{"Folder of pratique-connect builds", "PRATIQUE_CLIENTS_DIR", cmp.Or(c.ClientsDir, "Not set")},
	}
}
