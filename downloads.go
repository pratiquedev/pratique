package main

import (
	"context"
	"encoding/csv"
	"net/http"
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
	Eco, Name, Version, Status, Rule, Detail, Scope string
	Attempts                                        int
	LastActor                                       string
	Last                                            time.Time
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

func (s *Server) uiExceptions(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	since := s.now().Add(-30 * 24 * time.Hour).Unix()
	rows, err := s.db.QueryContext(ctx, `SELECT e.eco, e.name, e.version, e.action, e.rule, e.detail, e.actor, e.ts,
		  (SELECT count(*) FROM events c WHERE c.eco=e.eco AND c.name=e.name AND c.version=e.version AND c.action IN ('held','refused') AND c.ts>?)
		FROM events e WHERE e.id IN (
		  SELECT max(id) FROM events WHERE action IN ('held','refused') AND ts>? AND name<>'' GROUP BY eco, name, version)
		ORDER BY e.id DESC LIMIT 200`, since, since)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var held, refused []blockedRow
	for rows.Next() {
		var b blockedRow
		var ts int64
		if err := rows.Scan(&b.Eco, &b.Name, &b.Version, &b.Status, &b.Rule, &b.Detail, &b.LastActor, &ts, &b.Attempts); err != nil {
			rows.Close()
			s.serverError(w, r, err)
			return
		}
		b.Last = time.Unix(ts, 0)
		// Metadata events say how much of a package was affected, then why. The why comes first here.
		if scope, why, ok := strings.Cut(b.Detail, " Newest: "); ok {
			b.Scope, b.Detail = strings.TrimSuffix(scope, "."), why
		}
		if b.Status == "held" {
			held = append(held, b)
		} else {
			refused = append(refused, b)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		s.serverError(w, r, err)
		return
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
		"Held": held, "Refused": refused, "Allows": allows, "Blocks": blocks,
	})
}
