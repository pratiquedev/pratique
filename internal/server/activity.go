package server

import (
	"context"
	"encoding/csv"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/justpolidor/pratique/internal/policy"

	"golang.org/x/sync/singleflight"
)

const activityPageSize = 50

// activitySearch narrows the audit log. Every value is a bound parameter, and Status must be one of
// the fixed activityFilters.
type activitySearch struct {
	Status, Actor, Package, Version, Eco string
	Days                                 int // 0 means any time
}

func parseActivitySearch(r *http.Request) activitySearch {
	q := r.URL.Query()
	f := activitySearch{Status: q.Get("status"), Actor: q.Get("actor"), Package: strings.TrimSpace(q.Get("package")), Version: strings.TrimSpace(q.Get("version")), Eco: q.Get("eco")}
	f.Days, _ = strconv.Atoi(q.Get("days"))
	if !slices.Contains(activityWindows, f.Days) {
		f.Days = 0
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
	if f.Days > 0 {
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
	f := parseActivitySearch(r)
	where, args := f.where(s.now())
	searching := f.Actor != "" || f.Package != "" || f.Version != "" || f.Eco != "" || f.Days > 0
	downloads := f.Status == "cleared"
	total := 0
	if searching || downloads {
		q := `SELECT count(*) FROM events`
		if where != "" {
			q += " WHERE " + where
		}
		if err := s.db.QueryRowContext(ctx, q, args...).Scan(&total); err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	if b, err := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64); err == nil && b > 0 {
		if where != "" {
			where += " AND "
		}
		where += "id<?"
		args = append(args, b)
	}
	events, err := s.recentEvents(ctx, where, activityPageSize+1, args...)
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
	tabs := make([]tab, 0, len(activityFilters))
	for _, a := range activityFilters {
		other := f
		other.Status = a.Value
		tabs = append(tabs, tab{a.Label, activityLink("/activity", other.query()), a.Value == f.Status})
	}
	s.render(w, r, http.StatusOK, "activity", "Activity", map[string]any{
		"Search": f, "Tabs": tabs, "Events": events, "NextLink": nextLink, "Total": total, "ShowTotal": searching || downloads,
		"Downloads": downloads, "Actors": actors, "Anonymous": anonymous, "Windows": activityWindows,
		"CSVLink": activityLink("/activity.csv", f.query()),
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

// blockedSnapshot is what's blocked today, worked out for the whole list at once. Doing that takes a
// look at every package, too much to repeat each time someone opens or pages through the list.
type blockedSnapshot struct {
	at        time.Time
	rows      []blockedRow
	truncated bool
}

const blockedExceptionsPageSize = 25

// blockedList returns the snapshot. One that's a little old is shown straight away while a new one is
// worked out in the background, and only with none at all does a request wait.
func (s *Server) blockedList(ctx context.Context) (*blockedSnapshot, error) {
	snap := s.blockedSnap.Load()
	if snap != nil && s.blockedMaxAge > 0 {
		if s.now().Sub(snap.at) >= s.blockedMaxAge {
			s.refreshBlocked(context.WithoutCancel(ctx))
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
