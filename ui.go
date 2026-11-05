package main

import (
	"bytes"
	"context"
	"embed"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed ui
var uiFS embed.FS

type uiT struct {
	pages  map[string]*template.Template
	assets fs.FS
}

const maxVersionsShown = 100

func newUI() (*uiT, error) {
	funcs := template.FuncMap{
		"ago":      ago,
		"absolute": func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") },
		"plural":   plural,
		"pkgpath":  func(eco, name string) string { return "/packages/" + eco + "/" + name },
		"ecoLabel": ecoLabel,
		"join":     strings.Join,
		"bytes":    humanBytes,
		"flagFor":  flagFor,
	}
	base, err := template.New("layout.html").Funcs(funcs).ParseFS(uiFS, "ui/layout.html")
	if err != nil {
		return nil, err
	}
	u := &uiT{pages: map[string]*template.Template{}}
	for _, p := range []string{"overview", "packages", "package", "activity", "incidents", "connect", "message"} {
		t, err := base.Clone()
		if err != nil {
			return nil, err
		}
		if _, err := t.ParseFS(uiFS, "ui/"+p+".html"); err != nil {
			return nil, fmt.Errorf("template %s: %w", p, err)
		}
		u.pages[p] = t
	}
	if u.assets, err = fs.Sub(uiFS, "ui/assets"); err != nil {
		return nil, err
	}
	return u, nil
}

func ecoLabel(eco string) string {
	if eco == "pypi" {
		return "Python"
	}
	return "npm"
}

// flagFor maps an event action to its signal flag class. Unknown actions get no flag.
func flagFor(action string) string {
	switch action {
	case "cleared", "held", "refused", "incident":
		return action
	}
	return ""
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
		return plural(int(d.Minutes()), "minute")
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
	mux.HandleFunc("GET /{$}", s.uiOverview)
	mux.HandleFunc("GET /packages", s.uiPackages)
	mux.HandleFunc("GET /packages/{eco}/{name...}", s.uiPackage)
	mux.HandleFunc("GET /activity", s.uiActivity)
	mux.HandleFunc("GET /incidents", s.uiIncidents)
	mux.HandleFunc("GET /connect", s.uiConnect)
	mux.HandleFunc("POST /overrides", s.uiSetOverride)
	mux.HandleFunc("POST /overrides/delete", s.uiDeleteOverride)
	mux.HandleFunc("POST /incidents/{id}/resolve", s.uiResolveIncident)
	mux.Handle("GET /assets/", http.StripPrefix("/assets/", http.FileServerFS(s.ui.assets)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		mux.ServeHTTP(w, r)
	})
}

type pageData struct {
	Title         string
	Nav           string
	OpenIncidents int
	Data          any
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, code int, page, title string, data any) {
	pd := pageData{Title: title, Nav: page, Data: data}
	if err := s.db.QueryRowContext(r.Context(), `SELECT count(*) FROM incidents WHERE resolved_at IS NULL`).Scan(&pd.OpenIncidents); err != nil {
		slog.Error("counting incidents", "err", err)
	}
	var buf bytes.Buffer
	if err := s.ui.pages[page].ExecuteTemplate(&buf, "layout.html", pd); err != nil {
		slog.Error("rendering page", "page", page, "err", err)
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

func (s *Server) uiOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	since := s.now().Add(-24 * time.Hour).Unix()
	counts := map[string]int{}
	rows, err := s.db.QueryContext(ctx, `SELECT action, count(*) FROM events WHERE ts>? GROUP BY action`, since)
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

	held, err := s.recentEvents(ctx,
		`id IN (SELECT max(id) FROM events WHERE action='held' AND ts>? GROUP BY eco, name, version)`, 8,
		s.now().Add(-s.cfg.Quarantine).Unix())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	recent, err := s.recentEvents(ctx, `action IN ('cleared','held','refused','incident')`, 12)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var pkgs, files int
	var stored int64
	var intelAt int64
	s.db.QueryRowContext(ctx, `SELECT count(*) FROM meta`).Scan(&pkgs)
	s.db.QueryRowContext(ctx, `SELECT count(*), coalesce(sum(size),0) FROM artifacts`).Scan(&files, &stored)
	s.db.QueryRowContext(ctx, `SELECT coalesce(max(fetched_at),0) FROM intel`).Scan(&intelAt)
	var intelTime time.Time
	if intelAt > 0 {
		intelTime = time.Unix(intelAt, 0)
	}
	s.render(w, r, http.StatusOK, "overview", "Overview", map[string]any{
		"Cleared": counts["cleared"], "Held": counts["held"], "Refused": counts["refused"],
		"HeldEvents": held, "Recent": recent, "Packages": pkgs, "Files": files, "Stored": stored,
		"Quarantine": span(s.cfg.Quarantine), "IntelAt": intelTime,
	})
}

type seenPackage struct {
	Eco, Name string
	FetchedAt time.Time
	Cleared   int
	Blocked   int
}

func (s *Server) uiPackages(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	eco := r.URL.Query().Get("eco")
	if eco != "pypi" {
		eco = "npm"
	}
	rows, err := s.db.QueryContext(r.Context(), `
		SELECT m.eco, m.name, m.fetched_at,
		  (SELECT count(*) FROM events e WHERE e.eco=m.eco AND e.name=m.name AND e.action='cleared'),
		  (SELECT count(*) FROM events e WHERE e.eco=m.eco AND e.name=m.name AND e.action IN ('held','refused'))
		FROM meta m WHERE ?='' OR instr(lower(m.name), lower(?))>0
		ORDER BY m.fetched_at DESC LIMIT 200`, q, q)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	defer rows.Close()
	var list []seenPackage
	exact := false
	lookupName := q
	if eco == "pypi" {
		lookupName = normalizePyPI(q)
	}
	for rows.Next() {
		var p seenPackage
		var ts int64
		if err := rows.Scan(&p.Eco, &p.Name, &ts, &p.Cleared, &p.Blocked); err != nil {
			s.serverError(w, r, err)
			return
		}
		p.FetchedAt = time.Unix(ts, 0)
		exact = exact || (p.Eco == eco && p.Name == lookupName)
		list = append(list, p)
	}
	s.render(w, r, http.StatusOK, "packages", "Packages", map[string]any{
		"Q": q, "Eco": eco, "List": list, "CanLookup": q != "" && !exact && validName(eco, lookupName), "LookupName": lookupName,
	})
}

func validName(eco, name string) bool {
	if eco == "npm" {
		return npmName.MatchString(name)
	}
	return eco == "pypi" && pypiNameRe.MatchString(name)
}

// release is one version as the UI shows it, with the same verdict clients get.
type release struct {
	Version   string
	Published time.Time
	Verdict   verdict
	Status    string
	PulledBy  []string
	Override  string
}

// releases evaluates every version of a package using the same check as the proxy paths. A
// Python version is judged by its newest file, the one most recently able to change.
func (s *Server) releases(ctx context.Context, eco, name string) ([]release, error) {
	body, err := s.fetchMeta(ctx, eco, name)
	if err != nil {
		return nil, err
	}
	pol, err := s.policyFor(ctx, eco, name)
	if err != nil {
		return nil, err
	}
	published := map[string]time.Time{}
	if eco == "npm" {
		doc, err := parseNPM(body)
		if err != nil {
			return nil, err
		}
		for v := range doc.versions {
			published[v] = doc.published(v)
		}
	} else {
		doc, err := parsePyPI(body)
		if err != nil {
			return nil, err
		}
		for _, f := range doc.Files {
			v := pypiVersion(f.Filename)
			if t := f.uploaded(); t.After(published[v]) {
				published[v] = t
			} else if _, ok := published[v]; !ok {
				published[v] = t
			}
		}
	}
	out := make([]release, 0, len(published))
	for v, t := range published {
		vd := pol.check(v, t)
		rel := release{Version: v, Published: t, Verdict: vd, Status: vd.Status()}
		if o, ok := pol.overrides[v]; ok {
			rel.Override = o.Action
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

func (s *Server) uiPackage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	eco, name := r.PathValue("eco"), r.PathValue("name")
	if eco == "pypi" {
		name = normalizePyPI(name)
	}
	if !validName(eco, name) {
		s.message(w, r, http.StatusNotFound, "No such package", "Package names may use letters, numbers, dots, dashes and underscores. npm scopes are also allowed.")
		return
	}
	if s.reserved(name) {
		s.message(w, r, http.StatusOK, name+" is reserved", "This name matches PRATIQUE_RESERVED, so Pratique never looks it up upstream. That is what stops dependency confusion.")
		return
	}
	rels, err := s.releases(ctx, eco, name)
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
	counts := map[string]int{}
	total := len(rels)
	for i := range rels {
		rels[i].PulledBy = pullers[rels[i].Version]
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
	events, err := s.recentEvents(ctx, `eco=? AND name=?`, 15, eco, name)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "package", name, map[string]any{
		"Eco": eco, "Name": name, "Releases": rels, "Total": total, "Shown": len(rels),
		"Cleared": counts["cleared"], "Held": counts["held"], "Refused": counts["refused"],
		"Overrides": ovs, "Events": events,
	})
}

func (s *Server) uiActivity(w http.ResponseWriter, r *http.Request) {
	const pageSize = 50
	filter := r.URL.Query().Get("status")
	where, args := []string{}, []any{}
	switch filter {
	case "cleared", "held", "refused", "incident", "override":
		where = append(where, "action=?")
		args = append(args, filter)
	default:
		filter = ""
	}
	if b, err := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64); err == nil && b > 0 {
		where = append(where, "id<?")
		args = append(args, b)
	}
	events, err := s.recentEvents(r.Context(), strings.Join(where, " AND "), pageSize+1, args...)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var next int64
	if len(events) > pageSize {
		events = events[:pageSize]
		next = events[pageSize-1].ID
	}
	s.render(w, r, http.StatusOK, "activity", "Activity", map[string]any{
		"Filter": filter, "Events": events, "Next": next,
		"Filters": []struct{ Value, Label string }{
			{"", "All"}, {"cleared", "Cleared"}, {"held", "Held"}, {"refused", "Refused"}, {"incident", "Incidents"}, {"override", "Exceptions"},
		},
	})
}

type incident struct {
	ID                               int64
	TS                               time.Time
	Kind, Eco, Name, Version, Detail string
	Resolved                         bool
	ResolvedAt                       time.Time
	Pulled                           []puller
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
		return "A download did not match its declared hash"
	}
	return kind
}

func (s *Server) uiIncidents(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rows, err := s.db.QueryContext(ctx, `SELECT id, ts, kind, eco, name, version, detail, coalesce(resolved_at,0) FROM incidents ORDER BY resolved_at IS NOT NULL, id DESC LIMIT 200`)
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
		list = append(list, in)
	}
	rows.Close()
	type view struct {
		incident
		Title string
	}
	out := make([]view, 0, len(list))
	for _, in := range list {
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
		out = append(out, view{in, incidentTitle(in.Kind)})
	}
	s.render(w, r, http.StatusOK, "incidents", "Incidents", map[string]any{"List": out})
}

func (s *Server) uiConnect(w http.ResponseWriter, r *http.Request) {
	u, err := url.Parse(s.cfg.PublicURL)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "connect", "Connect", map[string]any{
		"URL": s.cfg.PublicURL, "Host": u.Host, "TokensRequired": len(s.cfg.ClientTokens) > 0,
		"Insecure": u.Scheme == "http", "HostName": u.Hostname(),
	})
}

var versionRe = regexp.MustCompile(`^[A-Za-z0-9*][A-Za-z0-9.+!_~-]*$`)

func (s *Server) uiSetOverride(w http.ResponseWriter, r *http.Request) {
	eco, name := r.PostFormValue("eco"), r.PostFormValue("name")
	version, action := r.PostFormValue("version"), r.PostFormValue("action")
	reason := strings.TrimSpace(r.PostFormValue("reason"))
	back := "/packages/" + eco + "/" + name
	if !validName(eco, name) || !versionRe.MatchString(version) || (action != "allow" && action != "block") {
		s.message(w, r, http.StatusBadRequest, "That exception wasn't saved", "The package, version or action isn't valid. Go back to the package and try again.")
		return
	}
	if reason == "" || len(reason) > 500 {
		s.message(w, r, http.StatusBadRequest, "Add a reason", "Exceptions need a reason of up to 500 characters, so the audit log explains them.")
		return
	}
	_, err := s.db.ExecContext(r.Context(),
		`INSERT INTO overrides (eco, name, version, action, reason, actor, created_at) VALUES (?,?,?,?,?,?,?)
		 ON CONFLICT (eco, name, version) DO UPDATE SET action=excluded.action, reason=excluded.reason, actor=excluded.actor, created_at=excluded.created_at`,
		eco, name, version, action, reason, actorOf(r), s.now().Unix())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.logEvent(r.Context(), event{Actor: actorOf(r), IP: r.RemoteAddr, Eco: eco, Name: name, Version: version, Action: "override", Rule: action, Detail: reason})
	http.Redirect(w, r, back, http.StatusSeeOther)
}

func (s *Server) uiDeleteOverride(w http.ResponseWriter, r *http.Request) {
	eco, name, version := r.PostFormValue("eco"), r.PostFormValue("name"), r.PostFormValue("version")
	if !validName(eco, name) {
		s.message(w, r, http.StatusBadRequest, "That exception wasn't removed", "The package name isn't valid.")
		return
	}
	if _, err := s.db.ExecContext(r.Context(), `DELETE FROM overrides WHERE eco=? AND name=? AND version=?`, eco, name, version); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.logEvent(r.Context(), event{Actor: actorOf(r), IP: r.RemoteAddr, Eco: eco, Name: name, Version: version, Action: "override", Rule: "removed", Detail: "exception removed"})
	http.Redirect(w, r, "/packages/"+eco+"/"+name, http.StatusSeeOther)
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
	s.logEvent(r.Context(), event{Actor: actorOf(r), IP: r.RemoteAddr, Action: "override", Rule: "resolved", Detail: fmt.Sprintf("incident %d resolved", id)})
	http.Redirect(w, r, "/incidents", http.StatusSeeOther)
}
