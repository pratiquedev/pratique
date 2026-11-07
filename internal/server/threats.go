package server

import (
	"context"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"time"
)

// The Threats page answers "what would have happened without Pratique?". People will repeat its numbers,
// so each one only claims what the events prove. A version a client ever downloaded was not stopped, and
// hiding a version from a listing is not the same as refusing a client that asked for the file.

const (
	threatWindow    = 90 * 24 * time.Hour
	threatTopActors = 8
)

var (
	threatQuarantineDays = []int{1, 3, 7, 14, 30}
	osvReportID          = regexp.MustCompile(`^(MAL|GHSA|PYSEC|GO|CVE)-`) // a custom feed's id has no public page
)

type threatRow struct {
	Eco, Name, Version string
	Report, Summary    string
	ReportLink         bool
	How                string
	Requested          bool // a client asked for this file, rather than being shown a listing without it
	Blocked            time.Time
	Reported           time.Time // zero when the report has no date
	Margin             string    // how long before the report it was first blocked, if it was
}

type threatBar struct {
	Label string
	N, W  int // W is the bar's length out of 100
}

type threatReport struct {
	Rows         []threatRow
	Before       int // first blocked before the report was published
	Requested    int
	Reached      int // reported after being downloaded, so not stopped
	Checked      int // versions blocked in the window
	Unchecked    int // versions whose reports couldn't be read, so they aren't counted
	Actors       []threatBar
	Quarantines  []threatBar
	DatedRelease int // versions with both a release date and a report date
}

// reportedAt is when a report was published, or zero if it doesn't say or can't be read.
func (e malEntry) reportedAt() time.Time {
	t, err := time.Parse(time.RFC3339, e.Reported)
	if err != nil {
		return time.Time{}
	}
	return t
}

// firstReport picks the earliest dated report for a version, so the margin is never overstated. A report
// with no date is only used when none has one.
func firstReport(mal []malEntry, version string) (malEntry, bool) {
	var best malEntry
	found := false
	for _, m := range mal {
		if !m.Matches(version) {
			continue
		}
		t := m.reportedAt()
		if !found || (!t.IsZero() && (best.reportedAt().IsZero() || t.Before(best.reportedAt()))) {
			best, found = m, true
		}
	}
	return best, found
}

func threatHow(rule string) string {
	switch rule {
	case "quarantine":
		return "Quarantine"
	case "malware":
		return "Known malware"
	}
	return ruleLabel(rule)
}

// threats works out the page. Most versions are looked up once per package and nearly all have no report,
// so only the few that do cost further queries.
// ponytail: one threat data lookup per package blocked in the window, on every page view. Cache the result
// if that's slow on a large install.
func (s *Server) threats(ctx context.Context) (threatReport, error) {
	var rep threatReport
	since := s.now().Add(-threatWindow).Unix()
	rows, err := s.db.QueryContext(ctx, `SELECT eco, name, version, min(ts), max(CASE WHEN file<>'' THEN 1 ELSE 0 END) FROM events
		WHERE action IN ('held','refused') AND version<>'' AND ts>? GROUP BY eco, name, version`, since)
	if err != nil {
		return rep, err
	}
	type blocked struct {
		eco, name, version string
		first              int64
		requested          int
	}
	var all []blocked
	for rows.Next() {
		var b blocked
		if err := rows.Scan(&b.eco, &b.name, &b.version, &b.first, &b.requested); err != nil {
			rows.Close()
			return rep, err
		}
		all = append(all, b)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return rep, err
	}
	rep.Checked = len(all)

	type pkgKey struct{ eco, name string }
	reports := map[pkgKey][]malEntry{}
	failed := map[pkgKey]bool{}
	actors := map[string]int{}
	var ages []time.Duration
	for _, b := range all {
		key := pkgKey{b.eco, b.name}
		if _, done := reports[key]; !done && !failed[key] {
			mal, err := s.malware(preferCached(ctx), b.eco, b.name, false)
			if err != nil {
				slog.Warn("could not check a blocked package for reports", "name", b.name, "err", err)
				failed[key] = true
			} else {
				reports[key] = mal
			}
		}
		if failed[key] {
			rep.Unchecked++
			continue
		}
		report, ok := firstReport(reports[key], b.version)
		if !ok {
			continue
		}
		var downloads int
		if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM events WHERE eco=? AND name=? AND version=? AND action='cleared'`, b.eco, b.name, b.version).Scan(&downloads); err != nil {
			return rep, err
		}
		if downloads > 0 {
			continue
		}
		var rule string
		if err := s.db.QueryRowContext(ctx, `SELECT rule FROM events WHERE eco=? AND name=? AND version=? AND action IN ('held','refused') AND ts>? ORDER BY ts, id LIMIT 1`,
			b.eco, b.name, b.version, since).Scan(&rule); err != nil {
			return rep, err
		}
		row := threatRow{Eco: b.eco, Name: b.name, Version: b.version, Report: report.ID, Summary: report.Summary,
			ReportLink: osvReportID.MatchString(report.ID), How: threatHow(rule), Requested: b.requested == 1,
			Blocked: time.Unix(b.first, 0), Reported: report.reportedAt()}
		if row.Requested {
			rep.Requested++
		}
		if row.Reported.After(row.Blocked) {
			rep.Before++
			row.Margin = span(row.Reported.Sub(row.Blocked))
		}
		rep.Rows = append(rep.Rows, row)

		who, err := s.db.QueryContext(ctx, `SELECT actor, count(*) FROM events WHERE eco=? AND name=? AND version=? AND action IN ('held','refused') AND ts>? GROUP BY actor`, b.eco, b.name, b.version, since)
		if err != nil {
			return rep, err
		}
		for who.Next() {
			var actor string
			var n int
			if err := who.Scan(&actor, &n); err != nil {
				who.Close()
				return rep, err
			}
			actors[actor] += n
		}
		who.Close()
		if err := who.Err(); err != nil {
			return rep, err
		}

		// A removed release often has no date any more, so it's left out of this chart rather than guessed.
		if !row.Reported.IsZero() {
			if versions, err := s.packageVersions(preferCached(ctx), b.eco, b.name); err == nil {
				if info, ok := versions[b.version]; ok && !info.Published.IsZero() && !row.Reported.Before(info.Published) {
					ages = append(ages, row.Reported.Sub(info.Published))
				}
			}
		}
	}
	sort.Slice(rep.Rows, func(i, j int) bool { return rep.Rows[i].Blocked.After(rep.Rows[j].Blocked) })

	peak := 0
	for _, n := range actors {
		peak = max(peak, n)
	}
	for actor, n := range actors {
		rep.Actors = append(rep.Actors, threatBar{Label: actor, N: n, W: max(n*100/peak, 1)})
	}
	sort.Slice(rep.Actors, func(i, j int) bool {
		a, b := rep.Actors[i], rep.Actors[j]
		if a.N != b.N {
			return a.N > b.N
		}
		return a.Label < b.Label
	})
	rep.Actors = rep.Actors[:min(len(rep.Actors), threatTopActors)]

	rep.DatedRelease = len(ages)
	if len(ages) > 0 {
		for _, days := range threatQuarantineDays {
			limit := time.Duration(days) * 24 * time.Hour
			caught := len(slices.DeleteFunc(slices.Clone(ages), func(age time.Duration) bool { return age >= limit }))
			rep.Quarantines = append(rep.Quarantines, threatBar{Label: plural(days, "day"), N: caught, W: caught * 100 / len(ages)})
		}
	}

	err = s.db.QueryRowContext(ctx, `SELECT count(*) FROM incidents WHERE kind='malware-after-pull' AND ts>?`, since).Scan(&rep.Reached)
	return rep, err
}

func (s *Server) uiThreats(w http.ResponseWriter, r *http.Request) {
	rep, err := s.threats(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "threats", "Threats stopped", rep)
}
