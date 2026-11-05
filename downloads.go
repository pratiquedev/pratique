package main

import (
	"context"
	"encoding/csv"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

const downloadsPageSize = 50

// downloadFilter narrows the record of who pulled what. Every value is a bound parameter.
type downloadFilter struct {
	Actor, Package, Version, Eco string
	Days                         int
}

func parseDownloadFilter(r *http.Request) downloadFilter {
	q := r.URL.Query()
	f := downloadFilter{Actor: q.Get("actor"), Package: strings.TrimSpace(q.Get("package")), Version: strings.TrimSpace(q.Get("version")), Eco: q.Get("eco")}
	f.Days, _ = strconv.Atoi(q.Get("days"))
	if f.Days != 1 && f.Days != 7 && f.Days != 30 && f.Days != 90 && f.Days != 365 {
		f.Days = 30
	}
	if ecoLabel(f.Eco) == "" {
		f.Eco = ""
	}
	return f
}

func (f downloadFilter) where(now time.Time) (string, []any) {
	clauses := []string{"action='cleared'", "ts>?"}
	args := []any{now.Add(-time.Duration(f.Days) * 24 * time.Hour).Unix()}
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

type actorSummary struct {
	Actor               string
	Bot                 bool
	Downloads, Packages int
	Last                time.Time
}

func (s *Server) downloadActors(ctx context.Context, f downloadFilter) ([]actorSummary, error) {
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
		a.Bot = strings.HasPrefix(a.Actor, botPrefix)
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Server) uiDownloads(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	f := parseDownloadFilter(r)
	where, args := f.where(s.now())
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM events WHERE `+where, args...).Scan(&total); err != nil {
		s.serverError(w, r, err)
		return
	}
	if b, err := strconv.ParseInt(r.URL.Query().Get("before"), 10, 64); err == nil && b > 0 {
		where += " AND id<?"
		args = append(args, b)
	}
	events, err := s.recentEvents(ctx, where, downloadsPageSize+1, args...)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var next int64
	if len(events) > downloadsPageSize {
		events = events[:downloadsPageSize]
		next = events[downloadsPageSize-1].ID
	}
	actors, err := s.downloadActors(ctx, f)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	anonymous := false
	for _, a := range actors {
		anonymous = anonymous || a.Actor == "anonymous"
	}
	query := r.URL.Query()
	query.Del("before")
	s.render(w, r, http.StatusOK, "downloads", "Downloads", map[string]any{
		"Filter": f, "Events": events, "Next": next, "Total": total, "Actors": actors,
		"Anonymous": anonymous, "Query": query.Encode(), "HasQuery": len(query) > 0,
		"Windows": []int{1, 7, 30, 90, 365},
	})
}

// csvSafe stops a spreadsheet treating a value as a formula. Actor and package names can start
// with these characters, and this file is meant to be opened by people.
func csvSafe(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}

func (s *Server) uiDownloadsCSV(w http.ResponseWriter, r *http.Request) {
	f := parseDownloadFilter(r)
	where, args := f.where(s.now())
	const maxRows = 200000
	events, err := s.recentEvents(r.Context(), where, maxRows, args...)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="pratique-downloads.csv"`)
	out := csv.NewWriter(w)
	out.Write([]string{"time_utc", "who", "address", "registry", "package", "version", "file", "sha256"})
	for _, e := range events {
		out.Write([]string{
			e.TS.UTC().Format(time.RFC3339), csvSafe(e.Actor), e.IP, ecoLabel(e.Eco), csvSafe(e.Name), csvSafe(e.Version), csvSafe(e.File),
			strings.TrimPrefix(e.Detail, "sha256:"),
		})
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
const maxBlockedPackages = 60

type blockedLookup struct {
	versions map[string]versionInfo
	pol      *pkgPolicy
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
		if v == "" || isPrerelease(eco, v) || !pol.check(v, info.Published, info.Facts).OK {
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
		v := l.pol.check(b.Version, info.Published, info.Facts)
		if v.OK {
			continue
		}
		fromMetadata := strings.Contains(b.Detail, "withheld from metadata")
		if fromMetadata && !worthLogging(v, info.Published, l.newestAt) {
			continue
		}
		b.Status, b.Rule, b.Detail = v.Status(), v.Rule, v.Reason
		b.Instead = l.newest
		out = append(out, b)
	}
	return out, truncated
}

// activeExceptions lists every exception in force, from the UI and the config file.
func (s *Server) activeExceptions(ctx context.Context) ([]override, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT eco, name, version, action, reason, actor, created_at, coalesce(expires_at, 0) FROM overrides
		WHERE expires_at IS NULL OR expires_at>? ORDER BY created_at DESC LIMIT 500`, s.now().Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []override
	if s.cfg.Managed != nil {
		for _, m := range s.cfg.Managed.Exceptions {
			if m.ExpiresAt.IsZero() || m.ExpiresAt.After(s.now()) {
				out = append(out, m)
			}
		}
	}
	for rows.Next() {
		var o override
		var created, expires int64
		if err := rows.Scan(&o.Eco, &o.Name, &o.Version, &o.Action, &o.Reason, &o.Actor, &created, &expires); err != nil {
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
		ORDER BY e.id DESC LIMIT 200`, since, since)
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

func (s *Server) uiExceptions(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	logged, err := s.loggedBlocks(ctx, s.now().Add(-30*24*time.Hour).Unix())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	current, truncated := s.currentlyBlocked(ctx, logged)
	var held, refused []blockedRow
	for _, b := range current {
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
	var allows, blocks []override
	for _, o := range active {
		if o.Action == "allow" {
			allows = append(allows, o)
		} else {
			blocks = append(blocks, o)
		}
	}
	s.render(w, r, http.StatusOK, "exceptions", "Blocked and allowed", map[string]any{
		"Held": held, "Refused": refused, "Allows": allows, "Blocks": blocks, "Truncated": truncated, "Limit": maxBlockedPackages,
	})
}
