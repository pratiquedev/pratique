package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"
)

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
