package server

import (
	"bytes"
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/justpolidor/pratique/internal/blobstore"
	"github.com/justpolidor/pratique/internal/database"
	"golang.org/x/mod/module"
)

//go:embed ui
var uiFS embed.FS

type uiT struct {
	pages  map[string]*template.Template
	bare   map[string]*template.Template
	assets fs.FS
}

const maxVersionsShown = 100

func newUI() (*uiT, error) {
	funcs := template.FuncMap{
		"ago":        ago,
		"absolute":   func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") },
		"plural":     plural,
		"pkgpath":    func(eco, name string) string { return "/packages/" + eco + "/" + name },
		"ruleRow":    func(r rule, admin bool) map[string]any { return map[string]any{"Rule": r, "Admin": admin} },
		"teamRow":    func(r teamRuleRow, locked bool) map[string]any { return map[string]any{"Row": r, "Locked": locked} },
		"ecoLabel":   ecoLabel,
		"join":       strings.Join,
		"bytes":      humanBytes,
		"title":      titleCase,
		"eventLabel": eventLabel,
		"eventClass": eventClass,
		"listing":    eventListing,
		"window":     quarantineLabel,
		"ruleLabel":  ruleLabel,
		"isAIHold":   func(reason string) bool { return strings.HasPrefix(reason, aiHoldPrefix) },
	}
	base, err := template.New("layout.html").Funcs(funcs).ParseFS(uiFS, "ui/layout.html")
	if err != nil {
		return nil, err
	}
	u := &uiT{pages: map[string]*template.Template{}, bare: map[string]*template.Template{}}
	for _, p := range []string{"overview", "threats", "packages", "package", "projects", "project", "teams", "team", "reports", "people", "builds", "build", "storage", "activity", "requests", "incidents", "tokens", "settings", "connect", "message", "diff", "simulate", "feeds", "exceptions"} {
		t, err := base.Clone()
		if err != nil {
			return nil, err
		}
		if _, err := t.ParseFS(uiFS, "ui/"+p+".html"); err != nil {
			return nil, fmt.Errorf("template %s: %w", p, err)
		}
		u.pages[p] = t
	}
	login, err := template.New("login.html").Funcs(funcs).ParseFS(uiFS, "ui/login.html")
	if err != nil {
		return nil, err
	}
	u.bare["login"] = login
	if u.assets, err = fs.Sub(uiFS, "ui/assets"); err != nil {
		return nil, err
	}
	return u, nil
}

func ecoLabel(eco string) string {
	switch eco {
	case "pypi":
		return "Python"
	case "npm":
		return "npm"
	case "composer":
		return "Composer"
	case "go":
		return "Go"
	}
	return ""
}

func titleCase(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

var listingDetail = regexp.MustCompile(`(?s)^(\d+) of (\d+ (?:version|file)s?) withheld from metadata\. Newest: (.+)$`)

// listingEvent is a listing event as people read it: why, then what the client was actually affected by.
type listingEvent struct{ Reason, Note string }

// eventListing rewords a stored "withheld from metadata" event for display. The stored text stays as it
// is, because the audit log is signed. It returns nil for any other event.
func eventListing(e event) *listingEvent {
	m := listingDetail.FindStringSubmatch(e.Detail)
	if m == nil {
		return nil
	}
	note := m[1] + " of " + m[2] + " hidden from the list this client received"
	switch {
	case e.Version == "":
	case m[1] == "1":
		note += ": " + e.Version
	default:
		note += ", the newest being " + e.Version
	}
	return &listingEvent{Reason: m[3], Note: note + ". The client didn't request a file."}
}

func eventLabel(e event) string {
	switch e.Action {
	case "cleared", "held", "refused", "incident", "published", "flagged":
		return titleCase(e.Action)
	case "inventory":
		return "Project"
	case "person":
		return "Person " + e.Rule
	case "build":
		return "Build recorded"
	case "assessment":
		return "AI assessment"
	case "hold":
		return "AI hold"
	case "ai-access":
		return "AI lookup"
	case "override":
		switch e.Rule {
		case "allow":
			return "Exception: allow"
		case "block":
			return "Exception: block"
		case "removed":
			return "Exception removed"
		case "resolved":
			return "Incident resolved"
		}
	case "request":
		return "Request " + e.Rule
	case "setting":
		return "Setting changed"
	case "write-refused":
		return "Report refused"
	case "token":
		return "Token " + e.Rule
	case "login":
		if e.Rule == "failed" {
			return "Sign-in failed"
		}
		return "Signed in"
	}
	return titleCase(e.Action)
}

func eventClass(action string) string {
	switch action {
	case "cleared", "held", "refused":
		return action
	case "incident", "write-refused":
		return "refused"
	case "flagged", "hold":
		return "held"
	}
	return "neutral"
}

func quarantineLabel(d time.Duration) string {
	switch {
	case d <= 0:
		return "No quarantine"
	case d%(24*time.Hour) == 0:
		return plural(int(d/(24*time.Hour)), "day")
	case d%time.Hour == 0:
		return plural(int(d/time.Hour), "hour")
	}
	return d.String()
}

func ago(t time.Time) string {
	d := time.Since(t)
	switch {
	case d < 0:
		return "in " + span(-d)
	case d < time.Minute:
		return "just now"
	}
	return span(d) + " ago"
}

func span(d time.Duration) string {
	switch {
	case d < time.Hour:
		return plural(max(int(d.Minutes()), 1), "minute")
	case d < 48*time.Hour:
		return plural(int(d.Hours()), "hour")
	}
	return plural(int(d.Hours()/24), "day")
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return strconv.Itoa(n) + " " + word + "s"
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.0f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

func (s *Server) uiRoutes() http.Handler {
	mux := http.NewServeMux()
	user, admin := s.requireUser, s.requireAdmin

	mux.Handle("GET /assets/", http.StripPrefix("/assets/", http.FileServerFS(s.ui.assets)))
	mux.HandleFunc("GET /login", s.uiLogin)
	mux.HandleFunc("POST /login", s.uiLoginPost)
	mux.HandleFunc("POST /logout", s.uiLogout)
	mux.HandleFunc("GET /auth/sso", s.uiSSOStart)
	mux.HandleFunc("GET /auth/saml/start", s.uiSAMLStart)
	mux.HandleFunc("GET /auth/saml/metadata", s.uiSAMLMetadata)
	mux.HandleFunc("POST /login/ldap", s.uiLDAPLogin)
	mux.HandleFunc("GET /auth/callback", s.uiSSOCallback)

	mux.HandleFunc("GET /{$}", user(s.uiOverview))
	mux.HandleFunc("GET /packages", user(s.uiPackages))
	mux.HandleFunc("GET /packages/{eco}/{name...}", user(s.uiPackage))
	mux.HandleFunc("GET /projects", user(s.uiProjects))
	mux.HandleFunc("GET /projects/{id}", user(s.uiProject))
	mux.HandleFunc("POST /projects/upload", user(s.uiUploadLockfile))
	mux.HandleFunc("POST /projects/{id}/delete", admin(s.uiDeleteProject))
	mux.HandleFunc("POST /ownership", admin(s.uiSetOwner))
	mux.HandleFunc("GET /teams", user(s.uiTeams))
	mux.HandleFunc("GET /teams/{name}", user(s.uiTeam))
	mux.HandleFunc("POST /teams", admin(s.uiCreateTeam))
	mux.HandleFunc("POST /teams/{name}", admin(s.uiSaveTeam))
	mux.HandleFunc("POST /teams/{name}/delete", admin(s.uiDeleteTeam))
	mux.HandleFunc("POST /tokens/{id}/team", admin(s.uiSetTokenTeam))
	mux.HandleFunc("GET /reports", admin(s.uiReport))
	mux.HandleFunc("GET /reports/compliance.json", admin(s.uiReportJSON))
	mux.HandleFunc("GET /people", admin(s.uiPeople))
	storage := func(h http.HandlerFunc) http.HandlerFunc {
		return admin(func(w http.ResponseWriter, r *http.Request) {
			if s.cfg.Firewall {
				s.message(w, r, http.StatusNotFound, "No storage to manage", "This server runs in firewall mode, so it keeps no package files.")
				return
			}
			h(w, r)
		})
	}
	mux.HandleFunc("GET /storage", storage(s.uiStorage))
	mux.HandleFunc("POST /storage/policy", storage(s.uiSaveCleanup))
	mux.HandleFunc("POST /storage/run", storage(s.uiRunCleanup))
	mux.HandleFunc("GET /builds", user(s.uiBuilds))
	mux.HandleFunc("GET /builds/{id}", user(s.uiBuild))
	mux.HandleFunc("GET /activity", user(s.uiActivity))
	mux.HandleFunc("GET /incidents", user(s.uiIncidents))
	mux.HandleFunc("GET /threats", user(s.uiThreats))
	mux.HandleFunc("GET /requests", user(s.uiRequests))
	mux.HandleFunc("POST /requests", user(s.uiCreateRequest))
	mux.HandleFunc("GET /tokens", user(s.uiTokens))
	mux.HandleFunc("POST /tokens", user(s.uiCreateToken))
	mux.HandleFunc("POST /tokens/{id}/revoke", user(s.uiRevokeToken))
	mux.HandleFunc("GET /connect", user(s.uiConnect))
	mux.HandleFunc("GET /settings", user(s.uiSettings))
	mux.HandleFunc("GET /diff/{eco}/{name...}", user(s.uiDiff))
	mux.HandleFunc("GET /simulate", user(s.uiSimulate))
	mux.HandleFunc("GET /activity.csv", user(s.uiActivityCSV))
	// Downloads used to be its own page, and these links may be bookmarked or in scripts.
	mux.HandleFunc("GET /downloads", user(redirectToDownloads("/activity")))
	mux.HandleFunc("GET /downloads.csv", user(redirectToDownloads("/activity.csv")))
	mux.HandleFunc("GET /feeds", user(s.uiFeeds))
	mux.HandleFunc("GET /exceptions", user(s.uiExceptions))

	mux.HandleFunc("POST /overrides", admin(s.uiSetOverride))
	mux.HandleFunc("POST /overrides/delete", admin(s.uiDeleteOverride))
	mux.HandleFunc("POST /overrides/renew", admin(s.uiRenewOverride))
	mux.HandleFunc("POST /packages/required-repo", admin(s.uiPinRepo))
	mux.HandleFunc("POST /incidents/{id}/resolve", admin(s.uiResolveIncident))
	mux.HandleFunc("POST /requests/{id}/approve", admin(s.uiApproveRequest))
	mux.HandleFunc("POST /requests/{id}/deny", admin(s.uiDenyRequest))
	mux.HandleFunc("POST /settings/quarantine", admin(s.uiSetQuarantine))
	mux.HandleFunc("POST /settings/quarantine/delete", admin(s.uiDeleteQuarantine))
	mux.HandleFunc("POST /settings/rules", admin(s.uiSetRule))
	mux.HandleFunc("POST /settings/metadata-cache", admin(s.uiSetMetadataCache))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if s.cfg.TLSCert != "" {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		}
		mux.ServeHTTP(w, r)
	})
}

// notices are fixed strings chosen by code, so a crafted link can't put words in the UI.
var notices = map[string]string{
	"exception-saved":    "Exception saved. It applies to the next request.",
	"exception-removed":  "Exception removed.",
	"exception-renewed":  "Exception renewed.",
	"request-sent":       "Exception request sent. An admin will review it.",
	"request-exists":     "A request for this version is already waiting for review.",
	"request-approved":   "Request approved, and the exception is now active.",
	"request-denied":     "Request denied.",
	"quarantine-saved":   "Quarantine setting saved. It applies to the next request.",
	"project-saved":      "Project saved.",
	"owner-set":          "Owner changed. It applies to the next report.",
	"cleanup-saved":      "Cleanup policy saved.",
	"cleanup-ran":        "Cleanup finished.",
	"repo-saved":         "Required repository saved. It applies to releases published from now on.",
	"repo-removed":       "Required repository removed.",
	"team-created":       "Team created. Change what it needs below, then give it some tokens.",
	"team-saved":         "Team saved. It applies to its tokens' next request.",
	"team-deleted":       "Team deleted. Its tokens went back to the default policy.",
	"token-moved":        "Token moved. It applies to the token's next request.",
	"project-removed":    "Project removed.",
	"cache-saved":        "Metadata cache saved. It applies to the next request.",
	"quarantine-removed": "Quarantine rule removed.",
	"rule-saved":         "Rule saved. It applies to the next request.",
	"token-revoked":      "Token revoked. It stops working immediately.",
	"incident-resolved":  "Incident marked as resolved.",
}

type pageData struct {
	Title           string
	Nav             string
	User            principal
	OpenIncidents   int
	PendingRequests int
	Firewall        bool
	Notice          string
	Data            any
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, code int, page, title string, data any) {
	pd := pageData{Title: title, Nav: page, User: principalOf(r), Firewall: s.cfg.Firewall, Data: data, Notice: notices[r.URL.Query().Get("notice")]}
	switch pd.Nav {
	case "package", "diff":
		pd.Nav = "packages"
	case "project":
		pd.Nav = "projects"
	case "team":
		pd.Nav = "teams"
	case "build":
		pd.Nav = "builds"
	case "simulate":
		pd.Nav = "settings"
	case "requests":
		pd.Nav = "exceptions"
	}
	err := s.db.QueryRowContext(r.Context(), `SELECT
		(SELECT count(*) FROM incidents WHERE resolved_at IS NULL),
		(SELECT count(*) FROM requests WHERE status='pending')`).Scan(&pd.OpenIncidents, &pd.PendingRequests)
	if err != nil {
		slog.Error("counting sidebar badges", "err", err)
	}
	s.writePage(w, code, s.ui.pages[page], "layout.html", pd)
}

func (s *Server) renderBare(w http.ResponseWriter, code int, page, title string, data map[string]any) {
	data["Title"] = title
	s.writePage(w, code, s.ui.bare[page], page+".html", data)
}

func (s *Server) writePage(w http.ResponseWriter, code int, t *template.Template, name string, data any) {
	var buf bytes.Buffer
	if err := t.ExecuteTemplate(&buf, name, data); err != nil {
		slog.Error("rendering page", "template", name, "err", err)
		http.Error(w, "Could not render this page.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	buf.WriteTo(w)
}

func (s *Server) message(w http.ResponseWriter, r *http.Request, code int, title, body string) {
	s.render(w, r, code, "message", title, map[string]string{"Title": title, "Body": body})
}

func (s *Server) serverError(w http.ResponseWriter, r *http.Request, err error) {
	slog.Error("ui request failed", "path", r.URL.Path, "err", err)
	s.message(w, r, http.StatusInternalServerError, "Something went wrong", "The server logs have the details. Try the page again.")
}

func noticeRedirect(w http.ResponseWriter, r *http.Request, path, notice string) {
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	http.Redirect(w, r, path+sep+"notice="+notice, http.StatusSeeOther)
}

// pager is a page of a list that's short enough to count and to skip through. The audit log isn't,
// so Activity pages by event ID instead.
// ponytail: an item that moves while someone pages can show twice or be missed. Lists this size are
// reviewed in one sitting, so that's a fair trade for numbered pages.
type pager struct {
	Page, Size, Total, First, Last int
	PrevHref, NextHref             string
}

// newPager reads ?page and keeps the rest of the search. A page past the end shows the last one, which
// is where someone lands after settling the final item on it.
func newPager(r *http.Request, total, size int) pager {
	return namedPager(r, "page", "", total, size)
}

// namedPager is for a page with more than one list. Each keeps its own place, and its links return to
// it with an anchor.
func namedPager(r *http.Request, param, anchor string, total, size int) pager {
	p := pager{Size: size, Total: total, Page: 1}
	last := max((total+size-1)/size, 1)
	if n, err := strconv.Atoi(r.URL.Query().Get(param)); err == nil && n > 1 {
		p.Page = min(n, last)
	}
	if total > 0 {
		p.First = p.Offset() + 1
		p.Last = min(p.Offset()+size, total)
	}
	link := func(page int) string {
		v := r.URL.Query()
		v.Del("notice")
		v.Del(param)
		if page > 1 {
			v.Set(param, strconv.Itoa(page))
		}
		href := activityLink(r.URL.Path, v)
		if anchor != "" {
			href += "#" + anchor
		}
		return href
	}
	if p.Page > 1 {
		p.PrevHref = link(p.Page - 1)
	}
	if p.Page < last {
		p.NextHref = link(p.Page + 1)
	}
	return p
}

// pageOf cuts a list down to one page.
func pageOf[T any](list []T, p pager) []T {
	if p.Offset() >= len(list) {
		return nil
	}
	return list[p.Offset():min(p.Offset()+p.Size, len(list))]
}

func (p pager) Offset() int { return (p.Page - 1) * p.Size }

// samePage is where a form on a paged list returns to.
func samePage(r *http.Request, path string) string {
	if n, err := strconv.Atoi(r.PostFormValue("page")); err == nil && n > 1 {
		return path + "?page=" + strconv.Itoa(n)
	}
	return path
}

func (s *Server) recentEvents(ctx context.Context, where string, limit int, args ...any) ([]event, error) {
	q := `SELECT id, ts, actor, ip, eco, name, version, file, action, rule, detail FROM events`
	if where != "" {
		q += " WHERE " + where
	}
	q += " ORDER BY id DESC LIMIT ?"
	rows, err := s.db.QueryContext(ctx, q, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []event
	for rows.Next() {
		var e event
		var ts int64
		if err := rows.Scan(&e.ID, &ts, &e.Actor, &e.IP, &e.Eco, &e.Name, &e.Version, &e.File, &e.Action, &e.Rule, &e.Detail); err != nil {
			return nil, err
		}
		e.TS = time.Unix(ts, 0)
		out = append(out, e)
	}
	return out, rows.Err()
}

// --- Overview and its chart

type chartSegment struct {
	Y, H  int
	Class string
}

type chartDay struct {
	X, W                   int
	Label                  string
	ShowLabel              bool
	Cleared, Held, Refused int
	Segments               []chartSegment
	HitY, HitH             int
	Tip                    string
}

type chart struct {
	Days        []chartDay
	Max         int
	HasData     bool
	Width       int
	BaseY, TopY int
	MidY        int
	Mid         int
}

const (
	chartDays   = 14
	chartWidth  = 840
	chartTop    = 12
	chartBottom = 172
)

func niceMax(n int) int {
	if n <= 4 {
		return 4
	}
	for mag := 1; ; mag *= 10 {
		for _, m := range []int{1, 2, 5} {
			if v := m * mag; v >= n && v%2 == 0 {
				return v
			}
		}
	}
}

func (s *Server) activityChart(ctx context.Context) (chart, error) {
	today := s.now().UTC().Truncate(24 * time.Hour)
	start := today.AddDate(0, 0, -(chartDays - 1))
	rows, err := s.db.QueryContext(ctx,
		`SELECT ts/86400, action, count(*) FROM events WHERE ts>=? AND action IN ('cleared','held','refused') GROUP BY 1, 2`, start.Unix())
	if err != nil {
		return chart{}, err
	}
	defer rows.Close()
	type day struct{ cleared, held, refused int }
	byDay := map[int64]*day{}
	for rows.Next() {
		var d int64
		var action string
		var n int
		if err := rows.Scan(&d, &action, &n); err != nil {
			return chart{}, err
		}
		if byDay[d] == nil {
			byDay[d] = &day{}
		}
		switch action {
		case "cleared":
			byDay[d].cleared = n
		case "held":
			byDay[d].held = n
		case "refused":
			byDay[d].refused = n
		}
	}
	if err := rows.Err(); err != nil {
		return chart{}, err
	}
	peak := 0
	for _, d := range byDay {
		peak = max(peak, d.cleared+d.held+d.refused)
	}
	c := chart{Max: niceMax(peak), HasData: peak > 0, Width: chartWidth, BaseY: chartBottom, TopY: chartTop}
	c.Mid = c.Max / 2
	c.MidY = (chartTop + chartBottom) / 2
	slot := (chartWidth - 40) / chartDays
	for i := range chartDays {
		date := start.AddDate(0, 0, i)
		cd := chartDay{X: 40 + i*slot + 6, W: slot - 12, Label: date.Format("Jan 2"), ShowLabel: i%2 == 1}
		d := byDay[date.Unix()/86400]
		if d == nil {
			d = &day{}
		}
		cd.Cleared, cd.Held, cd.Refused = d.cleared, d.held, d.refused
		cd.Tip = fmt.Sprintf("%s: %d cleared, %d held, %d refused", cd.Label, d.cleared, d.held, d.refused)
		y := chartBottom
		for _, part := range []struct {
			n     int
			class string
		}{{d.cleared, "cleared"}, {d.held, "held"}, {d.refused, "refused"}} {
			if part.n == 0 {
				continue
			}
			h := max(part.n*(chartBottom-chartTop)/c.Max, 3)
			y -= h
			cd.Segments = append(cd.Segments, chartSegment{Y: y, H: h - 2, Class: part.class})
		}
		cd.HitY, cd.HitH = chartTop, chartBottom-chartTop
		c.Days = append(c.Days, cd)
	}
	return c, nil
}

func (s *Server) uiOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	counts := map[string]int{}
	rows, err := s.db.QueryContext(ctx, `SELECT action, count(*) FROM events WHERE ts>? GROUP BY action`, s.now().Add(-24*time.Hour).Unix())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	defer rows.Close()
	for rows.Next() {
		var a string
		var n int
		if err := rows.Scan(&a, &n); err != nil {
			s.serverError(w, r, err)
			return
		}
		counts[a] = n
	}
	c, err := s.activityChart(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	recent, err := s.recentEvents(ctx, `action IN ('cleared','held','refused','incident','published','flagged')`, 10)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var pkgs, files int
	var stored, intelAt int64
	err = s.db.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM meta WHERE eco<>'pypi-json') + (SELECT count(DISTINCT eco||name) FROM private_files),
		(SELECT count(*) FROM artifacts WHERE evicted_at=0),
		(SELECT CAST(coalesce(sum(size),0) AS BIGINT) FROM artifacts WHERE evicted_at=0),
		(SELECT coalesce(max(fetched_at),0) FROM intel)`).Scan(&pkgs, &files, &stored, &intelAt)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var intelTime time.Time
	if intelAt > 0 {
		intelTime = time.Unix(intelAt, 0)
	}
	npmQ, _, err1 := s.quarantineFor(ctx, "npm", "")
	pyQ, _, err2 := s.quarantineFor(ctx, "pypi", "")
	composerQ, _, err3 := s.quarantineFor(ctx, "composer", "")
	goQ, _, err4 := s.quarantineFor(ctx, "go", "")
	if err := errors.Join(err1, err2, err3, err4); err != nil {
		s.serverError(w, r, err)
		return
	}
	var expiring int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM overrides WHERE `+endingSoonSQL, s.now().Unix(), s.now().Add(exceptionReminder).Unix(), s.now().Unix()).Scan(&expiring); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "overview", "Overview", map[string]any{
		"Expiring": expiring,
		"Cleared":  counts["cleared"], "Held": counts["held"], "Refused": counts["refused"],
		"Chart": c, "Recent": recent, "Packages": pkgs, "Files": files, "Stored": stored,
		"NPMQuarantine": npmQ, "PyPIQuarantine": pyQ, "ComposerQuarantine": composerQ, "GoQuarantine": goQ, "IntelAt": intelTime,
	})
}

// --- Packages

type seenPackage struct {
	Eco, Name string
	Private   bool
	SeenAt    time.Time
	Cleared   int
	Blocked   int
}

const (
	packagesPageSize  = 50
	incidentsPageSize = 25
	requestsPageSize  = 25
	tokensPageSize    = 50
)

func (s *Server) uiPackages(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	eco := r.URL.Query().Get("eco")
	if ecoLabel(eco) == "" {
		eco = "npm"
	}
	ctx := r.Context()
	const seen = `WITH seen AS (
		  SELECT eco, name, 0 AS private, fetched_at AS seen_at FROM meta WHERE eco<>'pypi-json'
		  UNION ALL
		  SELECT eco, name, 1, max(published_at) FROM private_files GROUP BY eco, name)`
	const matching = ` FROM seen WHERE ?='' OR lower(name) LIKE '%' || lower(?) || '%'`
	var total int
	if err := s.db.QueryRowContext(ctx, seen+` SELECT count(*)`+matching, q, q).Scan(&total); err != nil {
		s.serverError(w, r, err)
		return
	}
	lookupName := normalizeForEco(eco, q)
	// Asked separately, because the exact match can be on any page of a search.
	var exactMatches int
	if err := s.db.QueryRowContext(ctx, seen+` SELECT count(*) FROM seen WHERE eco=? AND name=?`, eco, lookupName).Scan(&exactMatches); err != nil {
		s.serverError(w, r, err)
		return
	}
	exact := exactMatches > 0
	page := newPager(r, total, packagesPageSize)
	// The counts are only worked out for the page being shown. The exact name comes first in a search.
	rows, err := s.db.QueryContext(ctx, seen+`, shown AS (
		  SELECT eco, name, private, seen_at`+matching+`
		  ORDER BY lower(name)=lower(?) DESC, seen_at DESC, eco, name LIMIT ? OFFSET ?)
		SELECT eco, name, private, seen_at,
		  (SELECT count(*) FROM events e WHERE e.eco=shown.eco AND e.name=shown.name AND e.action='cleared'),
		  (SELECT count(*) FROM events e WHERE e.eco=shown.eco AND e.name=shown.name AND e.action IN ('held','refused'))
		FROM shown ORDER BY lower(name)=lower(?) DESC, seen_at DESC, eco, name`, q, q, q, page.Size, page.Offset(), q)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	defer rows.Close()
	var list []seenPackage
	for rows.Next() {
		var p seenPackage
		var ts int64
		if err := rows.Scan(&p.Eco, &p.Name, &p.Private, &ts, &p.Cleared, &p.Blocked); err != nil {
			s.serverError(w, r, err)
			return
		}
		p.SeenAt = time.Unix(ts, 0)
		list = append(list, p)
	}
	if err := rows.Err(); err != nil {
		s.serverError(w, r, err)
		return
	}
	canLookup := q != "" && !exact && validName(eco, lookupName)
	// A package nobody has requested yet is looked up upstream by its own page.
	if canLookup && len(list) == 0 {
		http.Redirect(w, r, "/packages/"+eco+"/"+lookupName, http.StatusSeeOther)
		return
	}
	data := map[string]any{"Q": q, "Eco": eco, "List": list, "CanLookup": canLookup, "LookupName": lookupName, "Pager": page}
	if q == "" && page.Page == 1 {
		rules, managed, err := s.packageQuarantines(r.Context())
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		data["Rules"], data["ManagedRules"] = rules, managed
	}
	s.render(w, r, http.StatusOK, "packages", "Packages", data)
}

func validName(eco, name string) bool {
	switch eco {
	case "npm":
		return npmName.MatchString(name)
	case "composer":
		return composerNameRe.MatchString(name)
	case "go":
		return module.CheckPath(name) == nil
	}
	return eco == "pypi" && pypiNameRe.MatchString(name)
}

// release is one version as the UI shows it, with the same verdict clients get.
type release struct {
	Version     string
	Published   time.Time
	Verdict     verdict
	Status      string
	PulledBy    []string
	Pending     bool
	Assessments []assessment
	Provenance  *provenanceRow
	Unique      []riskSignal // warnings explained on this row
	Repeated    []riskSignal // warnings explained once, above the table
	Vulns       []malEntry   // the reports behind this version's vulnerability warning
}

// vulnSummary is one report and how many of a package's versions it affects.
type vulnSummary struct {
	malEntry
	Affected int
}

// groupVulns lists each report once, worst and widest first, with how many versions have any.
func groupVulns(rels []release) ([]vulnSummary, int) {
	byID := map[string]*vulnSummary{}
	versions := 0
	for _, r := range rels {
		if len(r.Vulns) > 0 {
			versions++
		}
		for _, v := range r.Vulns {
			if byID[v.ID] == nil {
				byID[v.ID] = &vulnSummary{malEntry: v}
			}
			byID[v.ID].Affected++
		}
	}
	out := make([]vulnSummary, 0, len(byID))
	for _, v := range byID {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if ra, rb := severityRank[a.Sev()], severityRank[b.Sev()]; ra != rb {
			return ra > rb
		}
		if a.Affected != b.Affected {
			return a.Affected > b.Affected
		}
		return a.ID < b.ID
	})
	return out, versions
}

// repeatedSignal is a warning several versions share, word for word.
type repeatedSignal struct {
	riskSignal
	Versions int
}

// groupRepeatedSignals finds the warnings shared by several versions, so the same sentence isn't
// repeated down the table, and leaves anything that differs between versions on its own row.
// Vulnerabilities are left to groupVulns, because their one-line text hides most of the reports.
func groupRepeatedSignals(rels []release) []repeatedSignal {
	counts := map[riskSignal]int{}
	var order []riskSignal
	for _, r := range rels {
		for _, sig := range r.Verdict.Signals {
			if sig.Code == "cve" {
				continue
			}
			if counts[sig] == 0 {
				order = append(order, sig)
			}
			counts[sig]++
		}
	}
	for i := range rels {
		for _, sig := range rels[i].Verdict.Signals {
			if sig.Code == "cve" {
				continue
			}
			if counts[sig] > 1 {
				rels[i].Repeated = append(rels[i].Repeated, sig)
			} else {
				rels[i].Unique = append(rels[i].Unique, sig)
			}
		}
	}
	var out []repeatedSignal
	for _, sig := range order {
		if counts[sig] > 1 {
			out = append(out, repeatedSignal{sig, counts[sig]})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Versions > out[j].Versions })
	return out
}

// releases evaluates every version of a package using the same check as the proxy paths. A
// Python version is judged by its newest file, the one most recently able to change.
func (s *Server) releases(ctx context.Context, eco, name string) ([]release, error) {
	pol, err := s.policyFor(ctx, eco, name)
	if err != nil {
		return nil, err
	}
	versions, err := s.packageVersions(ctx, eco, name)
	if err != nil {
		return nil, err
	}
	out := make([]release, 0, len(versions))
	for v, info := range versions {
		vd := pol.check(v, info.Published, info.Facts)
		rel := release{Version: v, Published: info.Published, Verdict: vd, Status: vd.Status()}
		if slices.ContainsFunc(vd.Signals, func(sig riskSignal) bool { return sig.Code == "cve" }) {
			rel.Vulns = pol.vulnHits(v)
		}
		out = append(out, rel)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Published.Equal(out[j].Published) {
			return out[i].Published.After(out[j].Published)
		}
		return out[i].Version > out[j].Version
	})
	return out, nil
}

func (s *Server) privateReleases(ctx context.Context, eco, name string) ([]release, error) {
	files, err := s.privateFiles(ctx, eco, name)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []release
	for _, f := range files {
		if seen[f.Version] {
			continue
		}
		seen[f.Version] = true
		out = append(out, release{Version: f.Version, Published: f.PublishedAt, Status: "cleared",
			Verdict: verdict{OK: true, Rule: "private", Reason: "Private package published by " + f.Publisher}})
	}
	return out, nil
}

func (s *Server) uiPackage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	teams, err := s.allTeams(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	viewTeam := r.URL.Query().Get("team")
	if slices.ContainsFunc(teams, func(t team) bool { return t.Name == viewTeam }) {
		ctx = withTeam(ctx, viewTeam)
	} else {
		viewTeam = ""
	}
	eco, name := r.PathValue("eco"), normalizeForEco(r.PathValue("eco"), r.PathValue("name"))
	if !validName(eco, name) {
		s.message(w, r, http.StatusNotFound, "No such package", "Package names may use letters, numbers, dots, dashes and underscores. npm scopes are also allowed.")
		return
	}
	private, err := s.isPrivate(ctx, eco, name)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var rels []release
	if private {
		rels, err = s.privateReleases(ctx, eco, name)
		if err == nil && len(rels) == 0 {
			s.message(w, r, http.StatusOK, name+" is reserved", "This name matches PRATIQUE_RESERVED, so it's never looked up upstream, and nothing has been published under it yet. Keeping it local is what stops dependency confusion.")
			return
		}
	} else {
		rels, err = s.releases(ctx, eco, name)
	}
	switch {
	case errors.Is(err, errNotFound):
		s.message(w, r, http.StatusNotFound, name+" not found", "The upstream "+ecoLabel(eco)+" registry has no package with this name.")
		return
	case errors.Is(err, errIntelUnavailable):
		s.message(w, r, http.StatusServiceUnavailable, "Threat data is unavailable", "Pratique can't reach OSV and has no earlier report for "+name+", so it won't serve this package. Try again once OSV is reachable.")
		return
	case err != nil:
		s.serverError(w, r, err)
		return
	}

	repeated := groupRepeatedSignals(rels)
	vulns, vulnVersions := groupVulns(rels)

	pullers := map[string][]string{}
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT version, actor FROM events WHERE eco=? AND name=? AND action='cleared'`, eco, name)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	defer rows.Close()
	for rows.Next() {
		var v, a string
		if err := rows.Scan(&v, &a); err != nil {
			s.serverError(w, r, err)
			return
		}
		pullers[v] = append(pullers[v], a)
	}
	pending := map[string]bool{}
	pr, err := s.db.QueryContext(ctx, `SELECT version FROM requests WHERE eco=? AND name=? AND status='pending'`, eco, name)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	defer pr.Close()
	for pr.Next() {
		var v string
		if err := pr.Scan(&v); err != nil {
			s.serverError(w, r, err)
			return
		}
		pending[v] = true
	}
	assessments, err := s.assessmentsFor(ctx, eco, name)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	counts := map[string]int{}
	total := len(rels)
	for i := range rels {
		rels[i].PulledBy = pullers[rels[i].Version]
		rels[i].Pending = pending[rels[i].Version]
		rels[i].Assessments = assessments[rels[i].Version]
		counts[rels[i].Status]++
	}
	if len(rels) > maxVersionsShown {
		rels = rels[:maxVersionsShown]
	}
	ovs, err := s.overridesFor(ctx, eco, name)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	events, err := s.recentEvents(ctx, `eco=? AND name=?`, 10, eco, name)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	q, source, err := s.quarantineFor(ctx, eco, name)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	prov, err := s.provenanceFor(ctx, eco, name)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var latestVerified *provenanceRow
	for i := range rels {
		if p, ok := prov[rels[i].Version]; ok {
			rels[i].Provenance = &p
		}
	}
	for _, p := range prov {
		if p.Status == "verified" && (latestVerified == nil || p.Published.After(latestVerified.Published)) {
			c := p
			latestVerified = &c
		}
	}
	var requiredRepo string
	if err := s.db.QueryRowContext(ctx, `SELECT repo FROM package_repos WHERE eco=? AND name=?`, eco, name).Scan(&requiredRepo); err != nil && !errors.Is(err, sql.ErrNoRows) {
		s.serverError(w, r, err)
		return
	}
	qValue, qHours := windowInputs(q)
	var usedBy []projectUse
	if all, err := s.projectsUsing(ctx, name, ""); err == nil {
		for _, u := range all {
			if u.Eco == eco && u.Name == name {
				usedBy = append(usedBy, u)
			}
		}
	}
	builds, err := s.buildsTouching(ctx, eco, name, "")
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "package", name, map[string]any{
		"UsedBy": usedBy, "Builds": builds, "RepeatedSignals": repeated, "Vulns": vulns, "VulnVersions": vulnVersions,
		"Teams": teams, "ViewTeam": viewTeam,
		"LatestVerified": latestVerified, "RequiredRepo": requiredRepo, "CanRequireRepo": eco == "npm" || eco == "pypi",
		"Eco": eco, "Name": name, "Private": private, "Releases": rels, "Total": total, "Shown": len(rels),
		"Cleared": counts["cleared"], "Held": counts["held"], "Refused": counts["refused"],
		"Overrides": ovs, "Events": events, "Quarantine": q, "QuarantineSource": source, "QuarantineValue": qValue, "QuarantineHours": qHours, "QuarantineManaged": s.managedQuarantine(eco, name),
		"Expiries": expiryOptions,
	})
}

// --- Activity

// activityFilters map a filter to event actions. The list is fixed, so it's safe to build SQL from.
type activityFilter struct {
	Value, Label string
	Actions      string
}

var activityFilters = []activityFilter{
	{"", "All", ""},
	{"cleared", "Cleared", "'cleared'"},
	{"held", "Held", "'held'"},
	{"flagged", "Flagged", "'flagged'"},
	{"refused", "Refused", "'refused'"},
	{"incident", "Incidents", "'incident'"},
	{"exceptions", "Exceptions", "'override','request'"},
	{"ai", "AI", "'assessment','hold','ai-access'"},
	{"admin", "Admin", "'setting','token','login','published','inventory','person','build','write-refused'"},
}

// --- Incidents

type incident struct {
	Builds                           []buildUse
	Projects                         []projectUse
	ID                               int64
	TS                               time.Time
	Kind, Eco, Name, Version, Detail string
	Resolved                         bool
	ResolvedAt                       time.Time
	Pulled                           []puller
	Title                            string
}

type puller struct {
	Actor string
	Count int
	Last  time.Time
}

func incidentTitle(kind string) string {
	switch kind {
	case "malware-after-pull":
		return "Reported as malware after it was pulled"
	case "hash-changed":
		return "A published file changed upstream"
	case "hash-mismatch":
		return "A download didn't match its declared hash"
	case "backdated":
		return "A new release claims to be older than it is"
	case "goproxy-sumdb":
		return "The Go checksum database failed a check"
	case "malware-in-project":
		return "A project or build uses a package reported as malware"
	case "build-mismatch":
		return "A stored file isn't the one its build made"
	case manifestMismatch:
		return "A file doesn't match what the registry lists"
	case provenanceInvalid:
		return "A release's build provenance doesn't verify"
	case provenanceRepo:
		return "A release was built from an unexpected repository"
	}
	return kind
}

func (s *Server) uiIncidents(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM incidents`).Scan(&total); err != nil {
		s.serverError(w, r, err)
		return
	}
	page := newPager(r, total, incidentsPageSize)
	rows, err := s.db.QueryContext(ctx, `SELECT id, ts, kind, eco, name, version, detail, coalesce(resolved_at,0) FROM incidents ORDER BY resolved_at IS NOT NULL, id DESC LIMIT ? OFFSET ?`, page.Size, page.Offset())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var list []incident
	for rows.Next() {
		var in incident
		var ts, res int64
		if err := rows.Scan(&in.ID, &ts, &in.Kind, &in.Eco, &in.Name, &in.Version, &in.Detail, &res); err != nil {
			rows.Close()
			s.serverError(w, r, err)
			return
		}
		in.TS = time.Unix(ts, 0)
		in.Resolved = res > 0
		in.ResolvedAt = time.Unix(res, 0)
		in.Title = incidentTitle(in.Kind)
		list = append(list, in)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		s.serverError(w, r, err)
		return
	}
	for i := range list {
		in := &list[i]
		pr, err := s.db.QueryContext(ctx, `SELECT actor, count(*), max(ts) FROM events WHERE eco=? AND name=? AND version=? AND action='cleared' GROUP BY actor ORDER BY 3 DESC`, in.Eco, in.Name, in.Version)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		for pr.Next() {
			var p puller
			var ts int64
			if err := pr.Scan(&p.Actor, &p.Count, &ts); err != nil {
				pr.Close()
				s.serverError(w, r, err)
				return
			}
			p.Last = time.Unix(ts, 0)
			in.Pulled = append(in.Pulled, p)
		}
		pr.Close()
		uses, err := s.projectsUsing(ctx, in.Name, in.Version)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		for _, u := range uses {
			if u.Eco == in.Eco {
				in.Projects = append(in.Projects, u)
			}
		}
		if in.Builds, err = s.buildsTouching(ctx, in.Eco, in.Name, in.Version); err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	s.render(w, r, http.StatusOK, "incidents", "Incidents", map[string]any{"List": list, "Pager": page})
}

func (s *Server) uiResolveIncident(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if _, err := s.db.ExecContext(r.Context(), `UPDATE incidents SET resolved_at=? WHERE id=? AND resolved_at IS NULL`, s.now().Unix(), id); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.logEvent(r.Context(), event{Actor: actorOf(r), IP: s.clientIP(r), Action: "override", Rule: "resolved", Detail: fmt.Sprintf("incident %d resolved", id)})
	noticeRedirect(w, r, samePage(r, "/incidents"), "incident-resolved")
}

// --- Exceptions

var expiryOptions = []struct {
	Days  int
	Label string
}{{1, "1 day"}, {7, "7 days"}, {30, "30 days"}, {90, "90 days"}, {0, "No expiry"}}

// parseExpiry accepts only the offered choices and returns nil for "no expiry".
func (s *Server) parseExpiry(v string) (any, bool) {
	days, err := strconv.Atoi(v)
	if err != nil {
		return nil, false
	}
	for _, o := range expiryOptions {
		if o.Days == days {
			if days == 0 {
				return nil, true
			}
			return s.now().AddDate(0, 0, days).Unix(), true
		}
	}
	return nil, false
}

var versionRe = regexp.MustCompile(`^[A-Za-z0-9*][A-Za-z0-9.+!_~-]*$`)

func normalizeForEco(eco, name string) string {
	switch eco {
	case "pypi":
		return normalizePyPI(name)
	case "composer":
		return strings.ToLower(name)
	}
	return name
}

func (s *Server) saveOverride(ctx context.Context, tx interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, eco, name, version, action, reason, actor, owner string, expires any) error {
	_, err := tx.ExecContext(ctx,
		`INSERT INTO overrides (eco, name, version, action, reason, actor, owner, created_at, expires_at) VALUES (?,?,?,?,?,?,?,?,?)
		 ON CONFLICT (eco, name, version) DO UPDATE SET action=excluded.action, reason=excluded.reason, actor=excluded.actor, owner=excluded.owner, reminded_at=0, created_at=excluded.created_at, expires_at=excluded.expires_at`,
		eco, name, version, action, reason, actor, owner, s.now().Unix(), expires)
	return err
}

// managedConflict stops the UI changing a setting the config file owns. The file would silently win
// anyway, so the person is told where the setting really lives.
func (s *Server) managedConflict(w http.ResponseWriter, r *http.Request) {
	s.message(w, r, http.StatusConflict, "This is set in the config file", "Change it in "+filepath.Base(s.cfg.Managed.File)+" and restart Pratique, so the file stays the source of truth.")
}

func (s *Server) managedException(eco, name, version string) bool {
	if s.cfg.Managed == nil {
		return false
	}
	for _, m := range s.cfg.Managed.Exceptions {
		if m.Eco == eco && m.Name == name && m.Version == version {
			return true
		}
	}
	return false
}

func (s *Server) uiSetOverride(w http.ResponseWriter, r *http.Request) {
	defer s.forgetBlocked()
	eco, name := r.PostFormValue("eco"), normalizeForEco(r.PostFormValue("eco"), r.PostFormValue("name"))
	version, action := r.PostFormValue("version"), r.PostFormValue("action")
	reason := strings.TrimSpace(r.PostFormValue("reason"))
	owner := strings.TrimSpace(r.PostFormValue("owner"))
	if owner == "" {
		owner = actorOf(r)
	}
	if len(owner) > 200 {
		s.message(w, r, http.StatusBadRequest, "That exception wasn't saved", "Keep the owner to 200 characters.")
		return
	}
	if s.managedException(eco, name, version) {
		s.managedConflict(w, r)
		return
	}
	if !validName(eco, name) || !versionRe.MatchString(version) || (action != "allow" && action != "block") {
		s.message(w, r, http.StatusBadRequest, "That exception wasn't saved", "The package, version or action isn't valid. Go back to the package and try again.")
		return
	}
	if reason == "" || len(reason) > 500 {
		s.message(w, r, http.StatusBadRequest, "Add a reason", "Exceptions need a reason of up to 500 characters, so the audit log explains them.")
		return
	}
	expires, ok := s.parseExpiry(r.PostFormValue("expires_days"))
	if !ok {
		expires = nil // the block form and scripts may omit it
		if r.PostFormValue("expires_days") != "" {
			s.message(w, r, http.StatusBadRequest, "That exception wasn't saved", "Choose one of the offered expiry options.")
			return
		}
	}
	if action == "block" {
		expires = nil // a block lasts until someone removes it; only allows can lapse
	}
	ctx := r.Context()
	if err := s.saveOverride(ctx, s.db, eco, name, version, action, reason, actorOf(r), owner, expires); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.logEvent(ctx, event{Actor: actorOf(r), IP: s.clientIP(r), Eco: eco, Name: name, Version: version, Action: "override", Rule: action, Detail: reason})
	noticeRedirect(w, r, "/packages/"+eco+"/"+name, "exception-saved")
}

func (s *Server) uiDeleteOverride(w http.ResponseWriter, r *http.Request) {
	defer s.forgetBlocked()
	eco, name, version := r.PostFormValue("eco"), normalizeForEco(r.PostFormValue("eco"), r.PostFormValue("name")), r.PostFormValue("version")
	if !validName(eco, name) {
		s.message(w, r, http.StatusBadRequest, "That exception wasn't removed", "The package name isn't valid.")
		return
	}
	if s.managedException(eco, name, version) {
		s.managedConflict(w, r)
		return
	}
	if _, err := s.db.ExecContext(r.Context(), `DELETE FROM overrides WHERE eco=? AND name=? AND version=?`, eco, name, version); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.logEvent(r.Context(), event{Actor: actorOf(r), IP: s.clientIP(r), Eco: eco, Name: name, Version: version, Action: "override", Rule: "removed", Detail: "exception removed"})
	noticeRedirect(w, r, "/packages/"+eco+"/"+name, "exception-removed")
}

type exceptionRequest struct {
	ID                                      int64
	Eco, Name, Version, Reason, Requester   string
	Status, DecidedBy, Note, MalwareWarning string
	CreatedAt, DecidedAt, ExpiresAt         time.Time
	Assessments                             []assessment
}

func (s *Server) uiRequests(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM requests`).Scan(&total); err != nil {
		s.serverError(w, r, err)
		return
	}
	page := newPager(r, total, requestsPageSize)
	rows, err := s.db.QueryContext(ctx, `SELECT id, eco, name, version, reason, requester, status, decided_by, note, created_at, coalesce(decided_at,0), coalesce(expires_at,0)
		FROM requests ORDER BY status<>'pending', id DESC LIMIT ? OFFSET ?`, page.Size, page.Offset())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var list []exceptionRequest
	for rows.Next() {
		var e exceptionRequest
		var created, decided, expires int64
		if err := rows.Scan(&e.ID, &e.Eco, &e.Name, &e.Version, &e.Reason, &e.Requester, &e.Status, &e.DecidedBy, &e.Note, &created, &decided, &expires); err != nil {
			rows.Close()
			s.serverError(w, r, err)
			return
		}
		e.CreatedAt = time.Unix(created, 0)
		if decided > 0 {
			e.DecidedAt = time.Unix(decided, 0)
		}
		if expires > 0 {
			e.ExpiresAt = time.Unix(expires, 0)
		}
		list = append(list, e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		s.serverError(w, r, err)
		return
	}
	// An exact allow overrides the malware rule, so the approver must see that before deciding.
	var pending, decided []exceptionRequest
	for _, e := range list {
		if e.Status != "pending" {
			decided = append(decided, e)
			continue
		}
		mal, err := s.malware(ctx, e.Eco, e.Name, false)
		if err != nil {
			e.MalwareWarning = "Threat data is unavailable, so this version couldn't be checked for malware reports."
		}
		for _, m := range mal {
			if m.matches(e.Version) {
				e.MalwareWarning = "This version is reported as malware (" + m.ID + "). Approve only if you've confirmed the report is wrong."
				break
			}
		}
		if list, err := s.assessmentsFor(ctx, e.Eco, e.Name); err == nil {
			e.Assessments = list[e.Version]
		}
		pending = append(pending, e)
	}
	s.render(w, r, http.StatusOK, "requests", "Exception requests", map[string]any{"Pending": pending, "Decided": decided, "Expiries": expiryOptions, "Pager": page})
}

// maxPendingRequests stops one account filling the queue and the alerts.
const maxPendingRequests = 20

func (s *Server) uiCreateRequest(w http.ResponseWriter, r *http.Request) {
	eco, name := r.PostFormValue("eco"), normalizeForEco(r.PostFormValue("eco"), r.PostFormValue("name"))
	version := r.PostFormValue("version")
	reason := strings.TrimSpace(r.PostFormValue("reason"))
	if !validName(eco, name) || !versionRe.MatchString(version) || version == "*" {
		s.message(w, r, http.StatusBadRequest, "That request wasn't sent", "The package or version isn't valid. Go back to the package and try again.")
		return
	}
	if reason == "" || len(reason) > 500 {
		s.message(w, r, http.StatusBadRequest, "Add a reason", "Tell the reviewer why you need this version, in up to 500 characters.")
		return
	}
	ctx := r.Context()
	// An internal package never comes from upstream, so there's no exception to ask for. Accepting this
	// would also send its name to the registry, to threat feeds and to AI agents.
	private, err := s.isPrivate(ctx, eco, name)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if private {
		s.message(w, r, http.StatusBadRequest, "That request wasn't sent", "This is an internal package, so it isn't subject to these checks.")
		return
	}
	var pending int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM requests WHERE requester=? AND status='pending'`, actorOf(r)).Scan(&pending); err != nil {
		s.serverError(w, r, err)
		return
	}
	if pending >= maxPendingRequests {
		s.message(w, r, http.StatusTooManyRequests, "That request wasn't sent", fmt.Sprintf("You already have %d requests waiting for a decision. Ask an admin to review them first.", pending))
		return
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO requests (eco, name, version, reason, requester, created_at, status) VALUES (?,?,?,?,?,?,'pending') ON CONFLICT DO NOTHING`,
		eco, name, version, reason, actorOf(r), s.now().Unix())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	back := "/packages/" + eco + "/" + name
	if n, _ := res.RowsAffected(); n == 0 {
		noticeRedirect(w, r, back, "request-exists")
		return
	}
	s.logEvent(ctx, event{Actor: actorOf(r), IP: s.clientIP(r), Eco: eco, Name: name, Version: version, Action: "request", Rule: "created", Detail: reason})
	s.notify(fmt.Sprintf("Pratique: %s requests an exception for %s@%s", actorOf(r), name, version), reason+"\n"+s.cfg.PublicURL+"/requests")
	noticeRedirect(w, r, back, "request-sent")
}

func (s *Server) uiApproveRequest(w http.ResponseWriter, r *http.Request) {
	defer s.forgetBlocked()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	expires, ok := s.parseExpiry(r.PostFormValue("expires_days"))
	if !ok {
		s.message(w, r, http.StatusBadRequest, "That request wasn't approved", "Choose one of the offered expiry options.")
		return
	}
	ctx := r.Context()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	defer tx.Rollback()
	var eco, name, version, reason, requester string
	err = tx.QueryRowContext(ctx, `UPDATE requests SET status='approved', decided_by=?, decided_at=?, expires_at=? WHERE id=? AND status='pending'
		RETURNING eco, name, version, reason, requester`, actorOf(r), s.now().Unix(), expires, id).Scan(&eco, &name, &version, &reason, &requester)
	if errors.Is(err, sql.ErrNoRows) {
		s.message(w, r, http.StatusConflict, "This request was already decided", "Another admin may have just reviewed it. Check the list of requests.")
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if err := s.saveOverride(ctx, tx, eco, name, version, "allow", "requested by "+requester+": "+reason, actorOf(r), requester, expires); err != nil {
		s.serverError(w, r, err)
		return
	}
	if err := tx.Commit(); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.logEvent(ctx, event{Actor: actorOf(r), IP: s.clientIP(r), Eco: eco, Name: name, Version: version, Action: "request", Rule: "approved", Detail: "requested by " + requester + ": " + reason})
	noticeRedirect(w, r, samePage(r, "/requests"), "request-approved")
}

func (s *Server) uiDenyRequest(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	note := strings.TrimSpace(r.PostFormValue("note"))
	if len(note) > 500 {
		s.message(w, r, http.StatusBadRequest, "That note is too long", "Keep the note to 500 characters or fewer.")
		return
	}
	ctx := r.Context()
	var eco, name, version, requester string
	err = s.db.QueryRowContext(ctx, `UPDATE requests SET status='denied', decided_by=?, decided_at=?, note=? WHERE id=? AND status='pending'
		RETURNING eco, name, version, requester`, actorOf(r), s.now().Unix(), note, id).Scan(&eco, &name, &version, &requester)
	if errors.Is(err, sql.ErrNoRows) {
		s.message(w, r, http.StatusConflict, "This request was already decided", "Another admin may have just reviewed it. Check the list of requests.")
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.logEvent(ctx, event{Actor: actorOf(r), IP: s.clientIP(r), Eco: eco, Name: name, Version: version, Action: "request", Rule: "denied", Detail: "requested by " + requester + ". " + note})
	noticeRedirect(w, r, samePage(r, "/requests"), "request-denied")
}

// --- Access tokens

type tokenRow struct {
	ID                              int64
	Name, Owner                     string
	Publish, Bot, Triage, WhoPulled bool
	Team                            string
	CreatedAt, LastUsed, ExpiresAt  time.Time
}

func (s *Server) tokenList(ctx context.Context, r *http.Request, p principal) ([]tokenRow, pager, error) {
	where := ""
	args := []any{}
	if !p.Admin {
		where = ` WHERE owner=?`
		args = append(args, p.Actor)
	}
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM tokens`+where, args...).Scan(&total); err != nil {
		return nil, pager{}, err
	}
	page := newPager(r, total, tokensPageSize)
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, owner, team, publish, bot, triage, who_pulled, created_at, coalesce(last_used,0), coalesce(expires_at,0) FROM tokens`+where+` ORDER BY id DESC LIMIT ? OFFSET ?`, append(args, page.Size, page.Offset())...)
	if err != nil {
		return nil, pager{}, err
	}
	defer rows.Close()
	var out []tokenRow
	for rows.Next() {
		var t tokenRow
		var created, used, exp int64
		if err := rows.Scan(&t.ID, &t.Name, &t.Owner, &t.Team, &t.Publish, &t.Bot, &t.Triage, &t.WhoPulled, &created, &used, &exp); err != nil {
			return nil, pager{}, err
		}
		t.CreatedAt = time.Unix(created, 0)
		if used > 0 {
			t.LastUsed = time.Unix(used, 0)
		}
		if exp > 0 {
			t.ExpiresAt = time.Unix(exp, 0)
		}
		out = append(out, t)
	}
	return out, page, rows.Err()
}

func (s *Server) renderTokens(w http.ResponseWriter, r *http.Request, created string) {
	list, page, err := s.tokenList(r.Context(), r, principalOf(r))
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	teams, err := s.allTeams(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	mine, err := s.myTeams(r.Context(), principalOf(r).Email)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "tokens", "Access tokens", map[string]any{
		"MyTeams": mine, "List": list, "Pager": page, "Created": created, "Teams": teams, "Expiries": []struct {
			Days  int
			Label string
		}{{90, "90 days"}, {30, "30 days"}, {365, "1 year"}, {0, "No expiry"}},
	})
}

func (s *Server) uiTokens(w http.ResponseWriter, r *http.Request) { s.renderTokens(w, r, "") }

func (s *Server) uiCreateToken(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	name := strings.TrimSpace(r.PostFormValue("name"))
	if name == "" || len(name) > 60 {
		s.message(w, r, http.StatusBadRequest, "Name your token", "Use up to 60 characters, such as “laptop” or “ci”, so the audit log shows where a download came from.")
		return
	}
	publish := r.PostFormValue("publish") == "on"
	if publish && !p.Admin {
		s.message(w, r, http.StatusForbidden, "Admin access required", "Only admins can create tokens with publish access. Ask an admin to create one.")
		return
	}
	days, err := strconv.Atoi(r.PostFormValue("expires_days"))
	if err != nil || days < 0 || days > 365 {
		s.message(w, r, http.StatusBadRequest, "That token wasn't created", "Choose one of the offered expiry options.")
		return
	}
	kind := r.PostFormValue("kind")
	opts := tokenOptions{Publish: publish, Bot: kind == "bot" || kind == "agent", Triage: kind == "agent", WhoPulled: kind == "agent" && r.PostFormValue("who_pulled") == "on"}
	if team := r.PostFormValue("team"); team != "" {
		if !p.Admin {
			mine, err := s.myTeams(r.Context(), p.Email)
			if err != nil {
				s.serverError(w, r, err)
				return
			}
			if !slices.Contains(mine, team) {
				s.message(w, r, http.StatusForbidden, "That token wasn't created", "You can only put a token in a team you belong to.")
				return
			}
		}
		t, err := s.loadTeam(r.Context(), team)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		if t == nil {
			s.message(w, r, http.StatusBadRequest, "That token wasn't created", "There's no team with that name.")
			return
		}
		opts.Team = team
	}
	if opts.Bot && !p.Admin {
		s.message(w, r, http.StatusForbidden, "Admin access required", "Only admins can create tokens for bots and AI agents. Ask an admin to create one.")
		return
	}
	if opts.Triage && publish {
		s.message(w, r, http.StatusBadRequest, "That token wasn't created", "An AI triage token can't publish packages. Clear that option and try again.")
		return
	}
	bot := opts.Bot
	plain, err := s.createToken(r.Context(), p.Actor, name, opts, time.Duration(days)*24*time.Hour)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.logEvent(r.Context(), event{Actor: p.Actor, IP: s.clientIP(r), Action: "token", Rule: "created", Detail: fmt.Sprintf("created token %q (publish access: %t, bot: %t, AI triage: %t, who pulled: %t)", name, publish, bot, opts.Triage, opts.WhoPulled)})
	// Rendered directly, not redirected, so the secret never appears in a URL. It's shown once.
	s.renderTokens(w, r, plain)
}

func (s *Server) uiRevokeToken(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	p := principalOf(r)
	q, args := `DELETE FROM tokens WHERE id=? RETURNING name`, []any{id}
	if !p.Admin {
		q, args = `DELETE FROM tokens WHERE id=? AND owner=? RETURNING name`, []any{id, p.Actor}
	}
	var name string
	err = s.db.QueryRowContext(r.Context(), q, args...).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.logEvent(r.Context(), event{Actor: p.Actor, IP: s.clientIP(r), Action: "token", Rule: "revoked", Detail: fmt.Sprintf("revoked token %q", name)})
	noticeRedirect(w, r, samePage(r, "/tokens"), "token-revoked")
}

// --- Settings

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
	for _, eco := range []string{"npm", "pypi", "composer", "go"} {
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
	var quarantineRules []rule
	type ruleGroup struct {
		Name  string
		Rules []rule
	}
	var ruleGroups []ruleGroup
	for _, g := range ruleGroupOrder {
		group := ruleGroup{Name: g}
		for _, d := range ruleDefs {
			if !d.Quarantine && d.Group == g {
				group.Rules = append(group.Rules, rules[d.Code])
			}
		}
		ruleGroups = append(ruleGroups, group)
	}
	for _, d := range ruleDefs {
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
	s.render(w, r, http.StatusOK, "settings", "Settings", map[string]any{
		"CacheValue": cacheValue, "CacheUnit": cacheUnit, "CacheManaged": s.cfg.Managed != nil && s.cfg.Managed.MetadataCache > 0,
		"RuleGroups": ruleGroups, "QuarantineRules": quarantineRules, "FeedAt": feedTime, "ConfigFile": configFile,
		"Registries": regs, "Default": s.cfg.Quarantine,
		"Reserved": s.cfg.Reserved, "SSO": s.cfg.OIDCIssuer != "", "Issuer": s.cfg.OIDCIssuer,
		"AuditSigned": s.cfg.AuditKey != nil, "Database": databaseLabel(s.db), "Storage": storageLabel(s.store),
		"Webhook": s.cfg.WebhookURL != "", "Metrics": s.cfg.MetricsToken != "", "Anonymous": s.cfg.AllowAnonymous,
		"AdminToken": s.cfg.AdminToken != "", "PublicURL": s.cfg.PublicURL,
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
	if r.PostFormValue("unit") == "hours" {
		unit = time.Hour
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

func (s *Server) uiSetQuarantine(w http.ResponseWriter, r *http.Request) {
	defer s.forgetBlocked()
	eco := r.PostFormValue("eco")
	name := normalizeForEco(eco, strings.TrimSpace(r.PostFormValue("name")))
	if s.managedQuarantine(eco, name) {
		s.managedConflict(w, r)
		return
	}
	if ecoLabel(eco) == "" || (name != "" && !validName(eco, name)) {
		s.message(w, r, http.StatusBadRequest, "That setting wasn't saved", "The registry or package name isn't valid.")
		return
	}
	value, err := strconv.Atoi(r.PostFormValue("value"))
	unit := time.Hour
	if r.PostFormValue("unit") == "days" {
		unit = 24 * time.Hour
	}
	window := time.Duration(value) * unit
	if err != nil || value < 0 || window > maxQuarantine {
		s.message(w, r, http.StatusBadRequest, "That setting wasn't saved", "Enter a whole number from 0 up to 365 days. Use 0 for no quarantine.")
		return
	}
	ctx := r.Context()
	_, err = s.db.ExecContext(ctx,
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
	eco, name := r.PostFormValue("eco"), normalizeForEco(r.PostFormValue("eco"), r.PostFormValue("name"))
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

// --- Connect

func (s *Server) uiConnect(w http.ResponseWriter, r *http.Request) {
	u, err := url.Parse(s.cfg.PublicURL)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "connect", "Connect", map[string]any{
		"URL": s.cfg.PublicURL, "Host": u.Host, "TokensRequired": !s.cfg.AllowAnonymous,
		"Insecure": u.Scheme == "http", "HostName": u.Hostname(), "Reserved": s.cfg.Reserved,
	})
}
