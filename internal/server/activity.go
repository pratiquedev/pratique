package server

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pratiquedev/pratique/internal/policy"

	"golang.org/x/sync/singleflight"
)

const activityPageSize = 50

// activitySearch narrows the audit log. Every value is a bound parameter, and Status must be one of
// the fixed activityFilters.
type activitySearch struct {
	Status, Actor, Package, Version, Eco string
	Days                                 int // 0 means any time
	Hours                                int // a window shorter than a day, set by the range control
	Q                                    string
	Actions, Rules                       []string // from the query bar, matched exactly
	ActorPrefix                          string   // client:ci-bot* matches every client starting with ci-bot
	Unknown                              []string // query terms that weren't understood, so the page can say so
}

// activityRanges are the time range control's choices.
var activityRanges = []struct{ Key, Label string }{{"1h", "1h"}, {"24h", "24h"}, {"7d", "7d"}, {"30d", "30d"}, {"", "All"}}

func (f activitySearch) rangeKey() string {
	switch {
	case f.Hours == 1:
		return "1h"
	case f.Days == 1:
		return "24h"
	case f.Days == 7:
		return "7d"
	case f.Days == 30:
		return "30d"
	case f.Days == 0:
		return ""
	}
	return strconv.Itoa(f.Days) + "d"
}

var queryTerm = regexp.MustCompile(`(\w+):\(([^)]*)\)|(\w+):(\S+)|(\S+)`)
var termValue = regexp.MustCompile(`^[\w.@/:*+-]{1,200}$`)

// parseQuery reads the query bar's field syntax, such as decision:(held OR refused) client:ci-bot*.
// Every value ends up as a bound parameter.
func (f *activitySearch) parseQuery(q string) {
	for _, m := range queryTerm.FindAllStringSubmatch(q, 20) {
		key, values := m[1], strings.Fields(m[2])
		if key == "" {
			key, values = m[3], []string{m[4]}
		}
		if key == "" {
			if termValue.MatchString(m[5]) && f.Package == "" {
				f.Package = m[5]
			} else {
				f.Unknown = append(f.Unknown, m[5])
			}
			continue
		}
		var vs []string
		for _, v := range values {
			if !strings.EqualFold(v, "OR") && termValue.MatchString(v) {
				vs = append(vs, v)
			}
		}
		if len(vs) == 0 {
			f.Unknown = append(f.Unknown, m[0])
			continue
		}
		switch strings.ToLower(key) {
		case "decision", "status", "action":
			for _, v := range vs {
				f.Actions = append(f.Actions, strings.ToLower(v))
			}
		case "rule":
			f.Rules = append(f.Rules, vs...)
		case "client", "actor", "who":
			if p, ok := strings.CutSuffix(vs[0], "*"); ok {
				f.ActorPrefix = p
			} else {
				f.Actor = vs[0]
			}
		case "package", "name":
			f.Package = vs[0]
		case "version":
			f.Version = vs[0]
		case "registry", "eco":
			e := strings.ToLower(vs[0])
			if e == "python" {
				e = "pypi"
			}
			if ecoLabel(e) != "" {
				f.Eco = e
			} else {
				f.Unknown = append(f.Unknown, m[0])
			}
		default:
			f.Unknown = append(f.Unknown, m[0])
		}
	}
}

func parseActivitySearch(r *http.Request) activitySearch {
	q := r.URL.Query()
	f := activitySearch{Status: q.Get("status"), Actor: q.Get("actor"), Package: strings.TrimSpace(q.Get("package")), Version: strings.TrimSpace(q.Get("version")), Eco: q.Get("eco")}
	f.Days, _ = strconv.Atoi(q.Get("days"))
	if !slices.Contains(activityWindows, f.Days) {
		f.Days = 0
	}
	switch q.Get("range") {
	case "1h":
		f.Days, f.Hours = 0, 1
	case "24h":
		f.Days = 1
	case "7d":
		f.Days = 7
	case "30d":
		f.Days = 30
	case "all":
		f.Days = 0
	}
	if f.Q = strings.TrimSpace(q.Get("q")); f.Q != "" {
		f.parseQuery(f.Q)
	}
	if ecoLabel(f.Eco) == "" {
		f.Eco = ""
	}
	if !slices.ContainsFunc(activityFilters, func(a activityFilter) bool { return a.Value == f.Status }) {
		f.Status = ""
	}
	return f
}

var activityWindows = []int{0, 1, 7, 30, 90, 365}

func (f activitySearch) where(now time.Time) (string, []any) {
	var clauses []string
	var args []any
	for _, a := range activityFilters {
		if a.Value == f.Status && a.Actions != "" {
			clauses = append(clauses, "action IN ("+a.Actions+")")
		}
	}
	if f.Days > 0 {
		clauses = append(clauses, "ts>?")
		args = append(args, now.Add(-time.Duration(f.Days)*24*time.Hour).Unix())
	}
	if f.Hours > 0 {
		clauses = append(clauses, "ts>?")
		args = append(args, now.Add(-time.Duration(f.Hours)*time.Hour).Unix())
	}
	if len(f.Actions) > 0 {
		clauses = append(clauses, "action IN (?"+strings.Repeat(",?", len(f.Actions)-1)+")")
		for _, a := range f.Actions {
			args = append(args, a)
		}
	}
	if len(f.Rules) > 0 {
		clauses = append(clauses, "rule IN (?"+strings.Repeat(",?", len(f.Rules)-1)+")")
		for _, r := range f.Rules {
			args = append(args, r)
		}
	}
	if f.ActorPrefix != "" {
		clauses = append(clauses, "substr(actor, 1, ?) = ?")
		args = append(args, len(f.ActorPrefix), f.ActorPrefix)
	}
	if f.Actor != "" {
		clauses = append(clauses, "actor=?")
		args = append(args, f.Actor)
	}
	if f.Package != "" {
		clauses = append(clauses, "lower(name) LIKE '%' || lower(?) || '%'")
		args = append(args, f.Package)
	}
	if f.Version != "" {
		clauses = append(clauses, "version=?")
		args = append(args, f.Version)
	}
	if f.Eco != "" {
		clauses = append(clauses, "eco=?")
		args = append(args, f.Eco)
	}
	return strings.Join(clauses, " AND "), args
}

// query is this search as URL parameters, for the links that keep it.
func (f activitySearch) query() url.Values {
	v := url.Values{}
	for key, value := range map[string]string{"status": f.Status, "actor": f.Actor, "package": f.Package, "version": f.Version, "eco": f.Eco} {
		if value != "" {
			v.Set(key, value)
		}
	}
	if f.Q != "" {
		// The query bar's own terms win, so the fields it set aren't repeated.
		v = url.Values{"q": {f.Q}}
		if f.Status != "" {
			v.Set("status", f.Status)
		}
	}
	if f.Hours == 1 {
		v.Set("range", "1h")
	} else if f.Days > 0 {
		v.Set("days", strconv.Itoa(f.Days))
	}
	return v
}

func activityLink(path string, v url.Values) string {
	if len(v) == 0 {
		return path
	}
	return path + "?" + v.Encode()
}

type actorSummary struct {
	Actor               string
	Bot                 bool
	Downloads, Packages int
	Last                time.Time
	Href                string
}

// downloadActors sums up who pulled what, ignoring any person already picked, so the list still
// offers the others.
func (s *Server) downloadActors(ctx context.Context, f activitySearch) ([]actorSummary, error) {
	f.Actor = ""
	where, args := f.where(s.now())
	rows, err := s.db.QueryContext(ctx, `SELECT actor, count(*), count(DISTINCT eco || ':' || name), max(ts) FROM events WHERE `+where+` GROUP BY actor ORDER BY 2 DESC LIMIT 200`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []actorSummary
	for rows.Next() {
		var a actorSummary
		var ts int64
		if err := rows.Scan(&a.Actor, &a.Downloads, &a.Packages, &ts); err != nil {
			return nil, err
		}
		a.Last = time.Unix(ts, 0)
		a.Bot = strings.HasPrefix(a.Actor, policy.BotPrefix)
		v := f.query()
		v.Set("actor", a.Actor)
		a.Href = activityLink("/activity", v)
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Server) uiActivity(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	started := time.Now()
	f := parseActivitySearch(r)
	now := s.now()
	where, args := f.where(now)
	downloads := f.Status == "cleared"
	cond := ""
	if where != "" {
		cond = " WHERE " + where
	}
	var totals struct{ All, Cleared, Held, Refused, Clients int }
	err := s.db.QueryRowContext(ctx, `SELECT count(*),
		coalesce(sum(CASE WHEN action='cleared' THEN 1 ELSE 0 END),0),
		coalesce(sum(CASE WHEN action='held' THEN 1 ELSE 0 END),0),
		coalesce(sum(CASE WHEN action='refused' THEN 1 ELSE 0 END),0),
		count(DISTINCT actor) FROM events`+cond, args...).Scan(&totals.All, &totals.Cleared, &totals.Held, &totals.Refused, &totals.Clients)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	histo, err := s.activityHistogram(ctx, f, where, args)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	pageWhere, pageArgs := where, slices.Clone(args)
	if b, err := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64); err == nil && b > 0 {
		if pageWhere != "" {
			pageWhere += " AND "
		}
		pageWhere += "id<?"
		pageArgs = append(pageArgs, b)
	}
	events, err := s.recentEvents(ctx, pageWhere, activityPageSize+1, pageArgs...)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	nextLink := ""
	if len(events) > activityPageSize {
		events = events[:activityPageSize]
		v := f.query()
		v.Set("before", strconv.FormatInt(events[activityPageSize-1].ID, 10))
		nextLink = activityLink("/activity", v)
	}
	events = mergeWarnings(events)
	var actors []actorSummary
	anonymous := false
	if downloads {
		if actors, err = s.downloadActors(ctx, f); err != nil {
			s.serverError(w, r, err)
			return
		}
		for _, a := range actors {
			anonymous = anonymous || a.Actor == "anonymous"
		}
	}
	type tab struct {
		Label, Href string
		Current     bool
	}
	tabs := make([]tab, 0, len(activityFilters)+3)
	for _, a := range activityFilters {
		other := f
		other.Status, other.Q, other.Actions, other.Rules, other.ActorPrefix = a.Value, "", nil, nil, ""
		tabs = append(tabs, tab{a.Label, activityLink("/activity", other.query()), a.Value == f.Status && f.Q == ""})
	}
	for _, view := range []struct{ label, q string }{
		{"CI held or refused", "decision:(held OR refused) client:" + policy.BotPrefix + "*"},
		{"Malware hits", "rule:malware"},
		{"Hash mismatches", "rule:(hash-mismatch OR hash-changed OR changed-upstream)"},
	} {
		v := url.Values{"q": {view.q}}
		if r := f.query().Get("range"); r != "" {
			v.Set("range", r)
		} else if d := f.query().Get("days"); d != "" {
			v.Set("days", d)
		}
		tabs = append(tabs, tab{view.label, activityLink("/activity", v), f.Q == view.q})
	}
	ranges := make([]tab, 0, len(activityRanges))
	for _, rg := range activityRanges {
		v := f.query()
		v.Del("days")
		v.Del("before")
		if rg.Key == "" {
			v.Del("range")
		} else {
			v.Set("range", rg.Key)
		}
		ranges = append(ranges, tab{rg.Label, activityLink("/activity", v), rg.Key == f.rangeKey()})
	}
	var detail *eventDetail
	if id, err := strconv.ParseInt(r.URL.Query().Get("event"), 10, 64); err == nil {
		if detail, err = s.eventDetail(ctx, id); err != nil {
			s.serverError(w, r, err)
			return
		}
		if detail != nil {
			v := f.query()
			v.Set("actor", detail.Actor)
			v.Del("q")
			detail.SameClient = activityLink("/activity", v)
		}
	}
	base := f.query()
	if b := r.URL.Query().Get("before"); b != "" {
		base.Set("before", b)
	}
	s.render(w, r, http.StatusOK, "activity", "Activity", map[string]any{
		"Search": f, "Tabs": tabs, "Ranges": ranges, "Events": events, "NextLink": nextLink, "Totals": totals, "Histo": histo,
		"Downloads": downloads, "Actors": actors, "Anonymous": anonymous, "Windows": activityWindows,
		"CSVLink": activityLink("/activity.csv", f.query()), "Took": time.Since(started).Round(time.Millisecond),
		"Detail": detail, "Base": base.Encode(), "Now": now,
	})
}

// --- The histogram above the activity table

type histoBar struct {
	X, W                             float64
	ClearedY, ClearedH, HeldY, HeldH float64
	RefusedY, RefusedH               float64
	Tip                              string
}

type activityHisto struct {
	Bars    []histoBar
	Labels  []chartXLabel
	HasData bool
}

func (s *Server) activityHistogram(ctx context.Context, f activitySearch, where string, args []any) (activityHisto, error) {
	var h activityHisto
	span := 30 * 24 * time.Hour
	switch {
	case f.Hours > 0:
		span = time.Duration(f.Hours) * time.Hour
	case f.Days > 0:
		span = time.Duration(f.Days) * 24 * time.Hour
	}
	const n = 48
	step := max(int64(span/time.Second)/n, 60)
	end := s.now().Unix()
	start := end - step*n
	cond := "ts>=? AND action IN ('cleared','held','refused')"
	qargs := []any{start, step, start}
	if where != "" {
		cond += " AND " + where
	}
	qargs = append(qargs, args...)
	rows, err := s.db.QueryContext(ctx, `SELECT (ts-?)/?, action, count(*) FROM events WHERE ts>=? AND `+strings.TrimPrefix(cond, "ts>=? AND ")+` GROUP BY 1, action`, qargs...)
	if err != nil {
		return h, err
	}
	counts := make([][3]int, n)
	for rows.Next() {
		var b int64
		var action string
		var k int
		if err := rows.Scan(&b, &action, &k); err != nil {
			rows.Close()
			return h, err
		}
		if b < 0 || b >= n {
			continue
		}
		counts[b][map[string]int{"cleared": 0, "held": 1, "refused": 2}[action]] += k
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return h, err
	}
	top := 0
	for _, c := range counts {
		top = max(top, c[0]+c[1]+c[2])
	}
	h.HasData = top > 0
	const width, base, height = 1000.0, 92.0, 84.0
	slot := width / n
	format := "15:04"
	if span > 48*time.Hour {
		format = "2 Jan"
	}
	for i, c := range counts {
		x := float64(i) * slot
		b := histoBar{X: x + 1, W: slot - 2}
		scale := 0.0
		if top > 0 {
			scale = height / float64(top)
		}
		y := base
		b.ClearedH = float64(c[0]) * scale
		y -= b.ClearedH
		b.ClearedY = y
		b.HeldH = float64(c[1]) * scale
		y -= b.HeldH
		b.HeldY = y
		b.RefusedH = float64(c[2]) * scale
		y -= b.RefusedH
		b.RefusedY = y
		at := time.Unix(start+int64(i)*step, 0).UTC()
		b.Tip = fmt.Sprintf("%s UTC: %d cleared, %d held, %d refused", at.Format("2 Jan 15:04"), c[0], c[1], c[2])
		h.Bars = append(h.Bars, b)
		if i%12 == 0 {
			h.Labels = append(h.Labels, chartXLabel{x, at.Format(format)})
		}
	}
	h.Labels = append(h.Labels, chartXLabel{width, "now"})
	return h, nil
}

// --- One event in full

// Event is the exported name templates use for an embedded event.
type Event = event

type eventDetail struct {
	Event
	Hash, Prev, Signature string
	HashHidden            bool
	SameClient            string
}

func (s *Server) eventDetail(ctx context.Context, id int64) (*eventDetail, error) {
	evs, err := s.recentEvents(ctx, "id=?", 1, id)
	if err != nil || len(evs) == 0 {
		return nil, err
	}
	d := &eventDetail{Event: evs[0]}
	err = s.db.QueryRowContext(ctx, `SELECT coalesce(hash,''), coalesce(prev,''), coalesce(sig,'') FROM events WHERE id=?`, id).Scan(&d.Hash, &d.Prev, &d.Signature)
	// A hash covers the address, and every other field is shown, so a hash, or the next event's prev,
	// would give the address away. That holds for a viewer's own event too, whose prev is the hash of
	// someone else's, so only admins see hashes.
	if p, _ := ctx.Value(principalKey{}).(principal); !p.Admin {
		d.Hash, d.Prev, d.HashHidden = "", "", true
	}
	return d, err
}

// uiEventJSON gives one event as JSON, for copying into a ticket or a script.
func (s *Server) uiEventJSON(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
	if err != nil {
		http.Error(w, "pratique: add ?id= with an event number", http.StatusBadRequest)
		return
	}
	d, err := s.eventDetail(r.Context(), id)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	if d == nil {
		http.Error(w, "pratique: no such event", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.Encode(map[string]any{
		"seq": d.ID, "time": d.TS.UTC().Format(time.RFC3339), "actor": d.Actor, "ip": d.IP, "registry": d.Eco,
		"package": d.Name, "version": d.Version, "file": d.File, "action": d.Action, "rule": d.Rule, "detail": d.Detail,
		"hash": d.Hash, "prev": d.Prev, "signed": d.Signature != "",
	})
}

// redirectToDownloads keeps old links to the Downloads page working, with their search.
func redirectToDownloads(path string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		v := r.URL.Query()
		v.Set("status", "cleared")
		http.Redirect(w, r, activityLink(path, v), http.StatusMovedPermanently)
	}
}

// csvSafe stops a spreadsheet treating a value as a formula. Actor and package names can start
// with these characters, and this file is meant to be opened by people.
func csvSafe(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}

func (s *Server) uiActivityCSV(w http.ResponseWriter, r *http.Request) {
	where, args := parseActivitySearch(r).where(s.now())
	const maxRows = 200000
	events, err := s.recentEvents(r.Context(), where, maxRows+1, args...)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="pratique-activity.csv"`)
	stopped := len(events) > maxRows
	if stopped {
		events = events[:maxRows]
	}
	out := csv.NewWriter(w)
	out.Write([]string{"time_utc", "who", "address", "registry", "package", "version", "file", "action", "rule", "detail"})
	for _, e := range events {
		out.Write([]string{
			e.TS.UTC().Format(time.RFC3339), csvSafe(e.Actor), e.IP, ecoLabel(e.Eco), csvSafe(e.Name), csvSafe(e.Version), csvSafe(e.File),
			e.Action, csvSafe(e.Rule), csvSafe(e.Detail),
		})
	}
	if stopped {
		// An export that's missing rows has to say so. Narrow the search to get the rest.
		out.Write([]string{"", "", "", "", "", "", "", "", "", fmt.Sprintf("Export stopped at the newest %d rows. Older matching events weren't included.", maxRows)})
	}
	out.Flush()
}

// --- Exceptions overview

type blockedRow struct {
	Eco, Name, Version, Status, Rule, Detail string
	Instead                                  string // what clients are given instead, if anything
	Attempts                                 int
	LastActor                                string
	Last                                     time.Time
}

// maxBlockedPackages bounds this page's work, since each package's versions have to be evaluated.
var maxBlockedPackages = 1000

var maxBlockedRows = 5000 // refusals first, so that held releases can't push one off the page
const maxActiveExceptions = 500

type blockedLookup struct {
	versions map[string]versionInfo
	pol      *policy.Policy
	newest   string
	newestAt time.Time
}

func (s *Server) lookupBlocked(ctx context.Context, eco, name string) (*blockedLookup, error) {
	versions, err := s.packageVersions(ctx, eco, name)
	if err != nil {
		return nil, err
	}
	pol, err := s.policyFor(ctx, eco, name)
	if err != nil {
		return nil, err
	}
	l := &blockedLookup{versions: versions, pol: pol}
	for v, info := range versions {
		if v == "" || isPrerelease(eco, v) || !pol.Check(v, info.Published, info.Facts).OK {
			continue
		}
		if info.Published.After(l.newestAt) {
			l.newest, l.newestAt = v, info.Published
		}
	}
	return l, nil
}

// currentlyBlocked turns the log into what's true now. The log records what happened, but people
// reading this page want to know what's stopping someone today, so a row is dropped when:
//   - the version has since cleared, or no longer exists
//   - it was only left out of metadata and clients get something newer anyway, unless it's malware
//
// A direct attempt at a blocked version stays, because someone really asked for it.
func (s *Server) currentlyBlocked(ctx context.Context, rows []blockedRow) ([]blockedRow, bool) {
	// Refusals go first. Held releases are far more common, and if they used up the limit, this page
	// could wrongly report that nothing is refused.
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Status == "refused" && rows[j].Status != "refused" })
	cache := map[string]*blockedLookup{}
	var out []blockedRow
	truncated := false
	for _, b := range rows {
		key := b.Eco + "\x00" + b.Name
		l, seen := cache[key]
		if !seen {
			if len(cache) >= maxBlockedPackages {
				truncated = true
				continue
			}
			var err error
			if l, err = s.lookupBlocked(ctx, b.Eco, b.Name); err != nil {
				// If it can't be checked, showing the logged decision is the safer mistake.
				slog.Warn("could not check a blocked package's current state", "name", b.Name, "err", err)
			}
			cache[key] = l
		}
		if l == nil {
			out = append(out, b)
			continue
		}
		info, exists := l.versions[b.Version]
		if !exists || b.Version == "" {
			continue
		}
		v := l.pol.Check(b.Version, info.Published, info.Facts)
		if v.OK {
			continue
		}
		fromMetadata := strings.Contains(b.Detail, "withheld from metadata")
		if fromMetadata && !policy.WorthLogging(v, info.Published, l.newestAt) {
			continue
		}
		b.Status, b.Rule, b.Detail = v.Status(), v.Rule, v.Reason
		b.Instead = l.newest
		out = append(out, b)
	}
	return out, truncated
}

// activeExceptions lists every exception in force, from the UI and the config file.
func (s *Server) activeExceptions(ctx context.Context) ([]policy.Override, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT eco, name, version, action, reason, actor, owner, created_at, coalesce(expires_at, 0) FROM overrides
		WHERE expires_at IS NULL OR expires_at>? ORDER BY created_at DESC LIMIT ?`, s.now().Unix(), maxActiveExceptions+1)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []policy.Override
	if s.cfg.Managed != nil {
		for _, m := range s.cfg.Managed.Exceptions {
			if m.ExpiresAt.IsZero() || m.ExpiresAt.After(s.now()) {
				out = append(out, m)
			}
		}
	}
	for rows.Next() {
		var o policy.Override
		var created, expires int64
		if err := rows.Scan(&o.Eco, &o.Name, &o.Version, &o.Action, &o.Reason, &o.Actor, &o.Owner, &created, &expires); err != nil {
			return nil, err
		}
		o.CreatedAt = time.Unix(created, 0)
		if expires > 0 {
			o.ExpiresAt = time.Unix(expires, 0)
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// loggedBlocks returns the most recent held or refused decision for each version since a time.
func (s *Server) loggedBlocks(ctx context.Context, since int64) ([]blockedRow, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT e.eco, e.name, e.version, e.action, e.rule, e.detail, e.actor, e.ts,
		  (SELECT count(*) FROM events c WHERE c.eco=e.eco AND c.name=e.name AND c.version=e.version AND c.action IN ('held','refused') AND c.ts>?)
		FROM events e WHERE e.id IN (
		  SELECT max(id) FROM events WHERE action IN ('held','refused') AND ts>? AND name<>'' GROUP BY eco, name, version)
		ORDER BY CASE WHEN e.action='refused' THEN 0 ELSE 1 END, e.id DESC LIMIT ?`, since, since, maxBlockedRows)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []blockedRow
	for rows.Next() {
		var b blockedRow
		var ts int64
		if err := rows.Scan(&b.Eco, &b.Name, &b.Version, &b.Status, &b.Rule, &b.Detail, &b.LastActor, &ts, &b.Attempts); err != nil {
			return nil, err
		}
		b.Last = time.Unix(ts, 0)
		out = append(out, b)
	}
	return out, rows.Err()
}

// exceptionReminder is how long before an allow runs out that someone is told. Long enough to react,
// because the version stops being offered the moment it expires, which can break a build.
const exceptionReminder = 7 * 24 * time.Hour

// endingSoonSQL finds allows due a reminder: within the window, and past half their life, so that a
// 3-day exception doesn't raise an alarm the moment it's made. Parameters: now, now, window end.
const endingSoonSQL = `action='allow' AND expires_at>? AND expires_at<=? AND ? - created_at >= (expires_at - created_at) / 2`

func endingSoon(o policy.Override, now time.Time) bool {
	if o.ExpiresAt.IsZero() || !o.ExpiresAt.After(now) || o.ExpiresAt.After(now.Add(exceptionReminder)) {
		return false
	}
	return now.Sub(o.CreatedAt) >= o.ExpiresAt.Sub(o.CreatedAt)/2
}

// remindExpiringExceptions tells the alert channel once about allows that are about to run out. Fixed
// words and package names only: a reason is free text, and a chat message shouldn't relay it.
func (s *Server) remindExpiringExceptions(ctx context.Context) error {
	now := s.now()
	rows, err := s.db.QueryContext(ctx, `SELECT eco, name, version, owner, actor, expires_at FROM overrides
		WHERE reminded_at=0 AND `+endingSoonSQL+` ORDER BY expires_at LIMIT 200`, now.Unix(), now.Add(exceptionReminder).Unix(), now.Unix())
	if err != nil {
		return err
	}
	type due struct {
		eco, name, version, owner, actor string
		expires                          int64
	}
	var list []due
	for rows.Next() {
		var d due
		if err := rows.Scan(&d.eco, &d.name, &d.version, &d.owner, &d.actor, &d.expires); err != nil {
			rows.Close()
			return err
		}
		list = append(list, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if len(list) == 0 {
		return nil
	}
	lines := make([]string, 0, len(list))
	for i, d := range list {
		if _, err := s.db.ExecContext(ctx, `UPDATE overrides SET reminded_at=? WHERE eco=? AND name=? AND version=?`, now.Unix(), d.eco, d.name, d.version); err != nil {
			return err
		}
		if i < 20 {
			owner := d.owner
			if owner == "" {
				owner = d.actor
			}
			lines = append(lines, fmt.Sprintf("%s %s, %s, ends %s", d.name, d.version, owner, time.Unix(d.expires, 0).UTC().Format("2006-01-02")))
		}
	}
	if len(list) > 20 {
		lines = append(lines, fmt.Sprintf("and %d more", len(list)-20))
	}
	s.notify(fmt.Sprintf("Pratique: %s %s soon", plural(len(list), "exception"), map[bool]string{true: "expires", false: "expire"}[len(list) == 1]),
		strings.Join(lines, "\n")+"\nRenew or remove them at "+s.cfg.PublicURL+"/exceptions")
	return nil
}

// uiRenewOverride extends an allow, and can hand it to a new owner. A block has no end date to extend.
func (s *Server) uiRenewOverride(w http.ResponseWriter, r *http.Request) {
	defer s.forgetBlocked()
	eco, name, version := r.PostFormValue("eco"), policy.NormalizeName(r.PostFormValue("eco"), r.PostFormValue("name")), r.PostFormValue("version")
	if !validName(eco, name) {
		s.message(w, r, http.StatusBadRequest, "That exception wasn't renewed", "The package name isn't valid.")
		return
	}
	if s.managedException(eco, name, version) {
		s.managedConflict(w, r)
		return
	}
	expires, ok := s.parseExpiry(r.PostFormValue("expires_days"))
	if !ok || expires == nil {
		s.message(w, r, http.StatusBadRequest, "That exception wasn't renewed", "Choose how long it should last.")
		return
	}
	owner := strings.TrimSpace(r.PostFormValue("owner"))
	if len(owner) > 200 {
		s.message(w, r, http.StatusBadRequest, "That exception wasn't renewed", "Keep the owner to 200 characters.")
		return
	}
	ctx := r.Context()
	res, err := s.db.ExecContext(ctx, `UPDATE overrides SET expires_at=?, reminded_at=0, created_at=?, owner=CASE WHEN ?='' THEN owner ELSE ? END
		WHERE eco=? AND name=? AND version=? AND action='allow'`, expires, s.now().Unix(), owner, owner, eco, name, version)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		s.message(w, r, http.StatusNotFound, "That exception wasn't renewed", "It may have been removed. Set a new one on the package's page.")
		return
	}
	s.logEvent(ctx, event{Actor: actorOf(r), IP: s.clientIP(r), Eco: eco, Name: name, Version: version, Action: "override", Rule: "renewed", Detail: "allow renewed"})
	noticeRedirect(w, r, "/exceptions", "exception-renewed")
}

// mergeWarnings drops the cleared event that a flagged one follows. A download with warnings is logged
// twice, so filters and counts see both, but on the page it's one download. Events are newest first.
func mergeWarnings(events []event) []event {
	out := events[:0:0]
	for i := 0; i < len(events); i++ {
		e := events[i]
		out = append(out, e)
		if e.Action == "flagged" && i+1 < len(events) {
			n := events[i+1]
			if n.Action == "cleared" && n.Actor == e.Actor && n.Eco == e.Eco && n.Name == e.Name && n.Version == e.Version && n.File == e.File {
				i++
			}
		}
	}
	return out
}

// blockedSnapshot is what's blocked today, worked out for the whole list at once. Doing that takes a
// look at every package, too much to repeat each time someone opens or pages through the list.
type blockedSnapshot struct {
	at        time.Time
	rows      []blockedRow
	truncated bool
}

const blockedExceptionsPageSize = 25

// blockedWait is how long opening the list waits for a fresh one after a new refusal or hold.
const blockedWait = 3 * time.Second

// blockedList returns the snapshot. One that's a little old is shown straight away while a new one is
// worked out in the background, and only with none at all does a request wait.
func (s *Server) blockedList(ctx context.Context) (*blockedSnapshot, error) {
	snap := s.blockedSnap.Load()
	if snap != nil && s.blockedMaxAge > 0 {
		if s.now().Sub(snap.at) < s.blockedMaxAge {
			return snap, nil
		}
		fresh := s.refreshBlocked(context.WithoutCancel(ctx))
		// Something was refused or held since: the old list would say nothing is, so wait a little for
		// the new one. A slow refresh still shows the old list, with its time, rather than nothing.
		if !s.blockedDirty.Load() {
			return snap, nil
		}
		select {
		case r := <-fresh:
			if r.Err == nil {
				return r.Val.(*blockedSnapshot), nil
			}
		case <-time.After(blockedWait):
		case <-ctx.Done():
		}
		return snap, nil
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case r := <-s.refreshBlocked(context.WithoutCancel(ctx)):
		if r.Err != nil {
			return nil, r.Err
		}
		return r.Val.(*blockedSnapshot), nil
	}
}

func (s *Server) refreshBlocked(ctx context.Context) <-chan singleflight.Result {
	return s.blockedFlight.DoChan("blocked", func() (any, error) {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		defer cancel()
		s.blockedDirty.Store(false) // before reading, so a decision made during the refresh marks it again
		logged, err := s.loggedBlocks(ctx, s.now().Add(-30*24*time.Hour).Unix())
		if err != nil {
			return nil, err
		}
		// Describing a package shouldn't mean waiting on upstream for it. The hourly recheck keeps threat
		// data current, and the proxy's own decisions always use fresh data.
		current, truncated := s.currentlyBlocked(preferCached(ctx), logged)
		snap := &blockedSnapshot{at: s.now(), rows: current, truncated: truncated || len(logged) >= maxBlockedRows}
		s.blockedSnap.Store(snap)
		return snap, nil
	})
}

// forgetBlocked makes the next look at the list work it out again, so a change someone just made shows.
func (s *Server) forgetBlocked() { s.blockedSnap.Store(nil) }

func matchesPackage(q, name string) bool {
	return q == "" || strings.Contains(strings.ToLower(name), strings.ToLower(q))
}

func (s *Server) uiExceptions(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	snap, err := s.blockedList(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	var held, refused []blockedRow
	for _, b := range snap.rows {
		if !matchesPackage(q, b.Name) {
			continue
		}
		if b.Status == "held" {
			held = append(held, b)
		} else {
			refused = append(refused, b)
		}
	}
	active, err := s.activeExceptions(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	moreExceptions := len(active) > maxActiveExceptions
	if moreExceptions {
		active = active[:maxActiveExceptions]
	}
	var allows, blocks, expiring []policy.Override
	forever := 0
	for _, o := range active {
		if !matchesPackage(q, o.Name) {
			continue
		}
		if o.Action == "allow" {
			switch {
			case o.Managed:
				allows = append(allows, o)
			case o.ExpiresAt.IsZero():
				forever++
				allows = append(allows, o)
			case endingSoon(o, s.now()):
				expiring = append(expiring, o)
			default:
				allows = append(allows, o)
			}
		} else {
			blocks = append(blocks, o)
		}
	}
	refusedPage := namedPager(r, "refused", "refused", len(refused), blockedExceptionsPageSize)
	heldPage := namedPager(r, "held", "held", len(held), blockedExceptionsPageSize)
	allowPage := namedPager(r, "allowed", "allowed", len(allows), blockedExceptionsPageSize)
	blockPage := namedPager(r, "blocked", "blocked", len(blocks), blockedExceptionsPageSize)
	s.render(w, r, http.StatusOK, "exceptions", "Blocked and allowed", map[string]any{
		"Q": q, "CheckedAt": snap.at,
		"Refused": pageOf(refused, refusedPage), "RefusedPager": refusedPage, "RefusedTotal": len(refused),
		"Held": pageOf(held, heldPage), "HeldPager": heldPage, "HeldTotal": len(held),
		"Allows": pageOf(allows, allowPage), "AllowPager": allowPage, "AllowTotal": len(allows),
		"Blocks": pageOf(blocks, blockPage), "BlockPager": blockPage, "BlockTotal": len(blocks),
		"Expiring": expiring, "Forever": forever, "Expiries": expiryOptions[:len(expiryOptions)-1],
		"MoreExceptions": moreExceptions, "ExceptionLimit": maxActiveExceptions, "Truncated": snap.truncated, "Limit": maxBlockedPackages,
	})
}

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
