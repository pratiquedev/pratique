package server

import (
	"bytes"
	"context"
	"embed"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/pratiquedev/pratique/internal/policy"
)

//go:embed ui
var uiFS embed.FS

type uiT struct {
	pages  map[string]*template.Template
	bare   map[string]*template.Template
	assets fs.FS
}

// versionsPerPage keeps a selected version and its explanation on one screen.
const versionsPerPage = 25

func newUI() (*uiT, error) {
	funcs := template.FuncMap{
		"ago":          ago,
		"absolute":     func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") },
		"plural":       plural,
		"pkgpath":      func(eco, name string) string { return "/packages/" + eco + "/" + name },
		"ruleRow":      func(r policy.Rule, admin bool) map[string]any { return map[string]any{"Rule": r, "Admin": admin} },
		"teamRow":      func(r teamRuleRow, locked bool) map[string]any { return map[string]any{"Row": r, "Locked": locked} },
		"ecoLabel":     ecoLabel,
		"join":         strings.Join,
		"lower":        strings.ToLower,
		"bytes":        humanBytes,
		"title":        titleCase,
		"eventLabel":   eventLabel,
		"eventClass":   eventClass,
		"listing":      eventListing,
		"window":       quarantineLabel,
		"ruleLabel":    policy.RuleLabel,
		"isAIHold":     func(reason string) bool { return strings.HasPrefix(reason, policy.AIHoldPrefix) },
		"comma":        comma,
		"decisionRule": decisionRule,
		"eventRule":    func(e event) string { return decisionRule(e.Rule, e.Action == "cleared") },
		"anyPackages": func(ecos []treeEco) bool {
			for _, e := range ecos {
				if len(e.Packages) > 0 {
					return true
				}
			}
			return false
		},
		"int":       func(v int64) int { return int(v) },
		"ruleName":  ruleName,
		"shortHash": shortHash,
		"tabs": func(current string, specs ...string) []map[string]any {
			out := make([]map[string]any, 0, len(specs))
			for _, sp := range specs {
				k, l, _ := strings.Cut(sp, ":")
				out = append(out, map[string]any{"Key": k, "Label": l, "Current": k == current})
			}
			return out
		},
		"ecoShort": func(eco string) string {
			return map[string]string{"npm": "npm", "pypi": "Py", "composer": "Co", "go": "Go", "maven": "Mv", "nuget": "Nu", "terraform": "Tf", "opentofu": "Tofu", "helm": "Helm"}[eco]
		},
		"left": func(t time.Time) string { return timeLeft(t.Sub(time.Now())) },
		"sub":  func(a, b int) int { return a - b },
		"navItem": func(pd pageData, href, nav, icon, label string) map[string]any {
			return map[string]any{"Href": href, "Icon": icon, "Label": label, "Current": pd.Nav == nav}
		},
		"initial": func(actor string) string {
			actor = strings.TrimPrefix(actor, policy.BotPrefix)
			if actor == "" {
				return "?"
			}
			return string([]rune(actor)[:1])
		},
	}
	base, err := template.New("layout.html").Funcs(funcs).ParseFS(uiFS, "ui/layout.html")
	if err != nil {
		return nil, err
	}
	u := &uiT{pages: map[string]*template.Template{}, bare: map[string]*template.Template{}}
	for _, p := range []string{"overview", "threats", "packages", "package", "projects", "project", "teams", "team", "reports", "people", "builds", "build", "storage", "activity", "requests", "incidents", "tokens", "settings", "connect", "device", "message", "diff", "simulate", "feeds", "exceptions"} {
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
	case "maven":
		return "Maven"
	case "nuget":
		return "NuGet"
	case "terraform":
		return "Terraform"
	case "opentofu":
		return "OpenTofu"
	case "helm":
		return "Helm"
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
	case "flagged":
		return "Cleared, with warnings"
	case "cleared", "held", "refused", "incident", "published":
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
	mux.HandleFunc("GET /connect/device", user(s.uiDevice))
	mux.HandleFunc("POST /connect/device", user(s.uiDeviceCheck))
	mux.HandleFunc("POST /connect/device/decide", user(s.uiDeviceDecide))
	// pratique-connect calls these itself, before it has a token or with the one it holds.
	mux.HandleFunc("POST /connect/device/start", s.deviceStart)
	mux.HandleFunc("POST /connect/device/token", s.deviceToken)
	mux.HandleFunc("POST /connect/device/revoke", s.deviceRevoke)
	mux.HandleFunc("GET /connect/device/whoami", s.deviceWhoami)
	mux.HandleFunc("GET /connect/install.sh", s.deviceInstallScript)
	mux.HandleFunc("GET /connect/download/{file}", s.deviceDownload)
	mux.HandleFunc("GET /settings", user(s.uiSettings))
	mux.HandleFunc("GET /diff/{eco}/{name...}", user(s.uiDiff))
	mux.HandleFunc("GET /simulate", user(s.uiSimulate))
	mux.HandleFunc("GET /activity.csv", user(s.uiActivityCSV))
	mux.HandleFunc("GET /activity/event.json", user(s.uiEventJSON))
	// Downloads used to be its own page, and these links may be bookmarked or in scripts.
	mux.HandleFunc("GET /downloads", user(redirectToDownloads("/activity")))
	mux.HandleFunc("GET /downloads.csv", user(redirectToDownloads("/activity.csv")))
	mux.HandleFunc("GET /feeds", user(s.uiFeeds))
	mux.HandleFunc("GET /exceptions", user(s.uiExceptions))

	mux.HandleFunc("POST /overrides", admin(s.uiSetOverride))
	mux.HandleFunc("POST /overrides/delete", admin(s.uiDeleteOverride))
	mux.HandleFunc("POST /overrides/renew", admin(s.uiRenewOverride))
	mux.HandleFunc("POST /overrides/accept-redated", admin(s.uiAcceptRedated))
	mux.HandleFunc("POST /packages/required-repo", admin(s.uiPinRepo))
	mux.HandleFunc("POST /incidents/{id}/resolve", admin(s.uiResolveIncident))
	mux.HandleFunc("POST /requests/{id}/approve", admin(s.uiApproveRequest))
	mux.HandleFunc("POST /requests/{id}/deny", admin(s.uiDenyRequest))
	mux.HandleFunc("POST /settings/quarantine", admin(s.uiSetQuarantine))
	mux.HandleFunc("POST /settings/quarantine/delete", admin(s.uiDeleteQuarantine))
	mux.HandleFunc("POST /settings/rules", admin(s.uiSetRule))
	mux.HandleFunc("POST /settings/metadata-cache", admin(s.uiSetMetadataCache))
	mux.HandleFunc("POST /settings/config", admin(s.uiSetConfig))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; font-src 'self'; script-src 'self'; base-uri 'none'; frame-ancestors 'none'")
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
	"versions-accepted":  "Those versions are allowed until their quarantine would have ended.",
	"exception-removed":  "Exception removed.",
	"exception-renewed":  "Exception renewed.",
	"request-sent":       "Exception request sent. An admin will review it.",
	"request-exists":     "A request for this version is already waiting for review.",
	"request-approved":   "Request approved, and the exception is now active.",
	"request-denied":     "Request denied.",
	"quarantine-saved":   "Quarantine setting saved. It applies to the next request.",
	"config-saved":       "Saved. It applies now, on every replica within 30 seconds.",
	"config-unchanged":   "Nothing changed.",
	"project-saved":      "Project saved.",
	"owner-set":          "Owner changed. It applies to the next report.",
	"owner-set-package":  "Owner changed. Only the new owner can publish new versions.",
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
	Instance        string // the host clients use, so it's clear which server this is
	Notice          string
	Data            any
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, code int, page, title string, data any) {
	pd := pageData{Title: title, Nav: page, User: principalOf(r), Firewall: s.cfg.Firewall, Instance: s.instanceName(), Data: data, Notice: notices[r.URL.Query().Get("notice")]}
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
		if !seesAddressOf(ctx, e.Actor) {
			e.IP = ""
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// seesAddressOf says whether the person viewing may see the client address recorded for actor. Admins
// see every address, everyone else only their own.
func seesAddressOf(ctx context.Context, actor string) bool {
	p, _ := ctx.Value(principalKey{}).(principal)
	return p.Admin || (p.Actor != "" && p.Actor == actor)
}

// instanceName is the host clients reach this server on, shown so people know which one they're on.
func (s *Server) instanceName() string {
	if u, err := url.Parse(s.cfg.PublicURL); err == nil && u.Host != "" {
		return u.Host
	}
	return "pratique"
}

// comma groups digits, so large counts read at a glance.
func comma(n int) string {
	s := strconv.Itoa(n)
	neg := strings.HasPrefix(s, "-")
	s = strings.TrimPrefix(s, "-")
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	if neg {
		return "-" + s
	}
	return s
}

// timeLeft is a short countdown, such as 3d 4h or 21h or 12m.
func timeLeft(d time.Duration) string {
	switch {
	case d <= 0:
		return "now"
	case d >= 48*time.Hour:
		return fmt.Sprintf("%dd %dh", int(d.Hours())/24, int(d.Hours())%24)
	case d >= time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	return fmt.Sprintf("%dm", max(1, int(d.Minutes())))
}
