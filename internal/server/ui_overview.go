package server

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pratiquedev/pratique/internal/policy"
)

// --- Overview and its chart

// overviewRange is a window the overview can show, and the size of one bar in its chart.
type overviewRange struct {
	Key, Label string
	Span, Step time.Duration
	Unit       string // what one bar covers, for the chart's title
}

var overviewRanges = []overviewRange{
	{"24h", "24 hours", 24 * time.Hour, time.Hour, "hour"},
	{"7d", "7 days", 7 * 24 * time.Hour, 6 * time.Hour, "6 hours"},
	{"30d", "30 days", 30 * 24 * time.Hour, 24 * time.Hour, "day"},
}

func rangeFor(key string) overviewRange {
	for _, r := range overviewRanges {
		if r.Key == key {
			return r
		}
	}
	return overviewRanges[0]
}

// decisions counts what clients asked for in a window. Requests are file downloads. Held counts
// versions, because most holds happen in listings, where a client is shown an older version and never
// asks for the held file.
type decisions struct {
	Requested, Cleared, Refused, Held, HeldPackages, Clients, Malware, FirstSeen int
}

func (s *Server) countDecisions(ctx context.Context, from, to time.Time) (decisions, error) {
	var d decisions
	err := s.db.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM events WHERE ts>=? AND ts<? AND action IN ('cleared','held','refused') AND file<>''),
		(SELECT count(*) FROM events WHERE ts>=? AND ts<? AND action='cleared'),
		(SELECT count(*) FROM (SELECT DISTINCT eco, name, version FROM events WHERE ts>=? AND ts<? AND action='refused') r),
		(SELECT count(*) FROM (SELECT DISTINCT eco, name, version FROM events WHERE ts>=? AND ts<? AND action='held') h),
		(SELECT count(*) FROM (SELECT DISTINCT eco, name FROM events WHERE ts>=? AND ts<? AND action='held') p),
		(SELECT count(DISTINCT actor) FROM events WHERE ts>=? AND ts<? AND action IN ('cleared','held','refused')),
		(SELECT count(*) FROM events WHERE ts>=? AND ts<? AND action='refused' AND rule='malware'),
		(SELECT count(*) FROM artifacts WHERE first_seen>=? AND first_seen<?)`,
		from.Unix(), to.Unix(), from.Unix(), to.Unix(), from.Unix(), to.Unix(), from.Unix(), to.Unix(),
		from.Unix(), to.Unix(), from.Unix(), to.Unix(), from.Unix(), to.Unix(), from.Unix(), to.Unix()).
		Scan(&d.Requested, &d.Cleared, &d.Refused, &d.Held, &d.HeldPackages, &d.Clients, &d.Malware, &d.FirstSeen)
	return d, err
}

// trend says how a number moved against the window before, or nothing when there's nothing to compare.
func trend(now, before int) string {
	switch {
	case before == 0 && now == 0:
		return ""
	case before == 0:
		return "new"
	}
	pct := float64(now-before) / float64(before) * 100
	if math.Abs(pct) < 0.05 {
		return "0%"
	}
	return fmt.Sprintf("%+.1f%%", pct)
}

// --- Chart: cleared as an area on the left axis, held and refused as bars on the right one

type chartTick struct {
	Y     float64
	Label string
}

type chartXLabel struct {
	X     float64
	Label string
}

type chartSlot struct {
	X, W, BarX, BarW                 float64
	HeldY, HeldH, RefusedY, RefusedH float64
	Label, Tip                       string
	Cleared, Held, Refused           int
}

type decisionChart struct {
	W, H, Left, Right, Top, Base float64
	Mid, Lower                   float64 // the cleared band ends at Mid; held and refused start at Lower
	Line, Area                   string
	Slots                        []chartSlot
	LeftTicks, RightTicks        []chartTick
	XLabels                      []chartXLabel
	Cleared, Held, Refused       int
	HasData                      bool
	Unit                         string
}

func niceCeil(n int) int {
	if n <= 4 {
		return 4
	}
	for mag := 1; ; mag *= 10 {
		for _, m := range []int{1, 2, 5} {
			if v := m * mag; v >= n {
				return v
			}
		}
	}
}

func shortCount(n int) string {
	switch {
	case n >= 10000:
		return fmt.Sprintf("%.0fk", float64(n)/1000)
	case n >= 1000:
		return strings.TrimSuffix(fmt.Sprintf("%.1f", float64(n)/1000), ".0") + "k"
	}
	return strconv.Itoa(n)
}

// smoothPath draws a curve through the points without overshooting below the baseline.
func smoothPath(xs, ys []float64, base float64) string {
	if len(xs) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "M%.1f,%.1f", xs[0], ys[0])
	for i := 0; i < len(xs)-1; i++ {
		p0x, p0y := xs[max(i-1, 0)], ys[max(i-1, 0)]
		p1x, p1y := xs[i], ys[i]
		p2x, p2y := xs[i+1], ys[i+1]
		p3x, p3y := xs[min(i+2, len(xs)-1)], ys[min(i+2, len(xs)-1)]
		c1x, c1y := p1x+(p2x-p0x)/6, math.Min(p1y+(p2y-p0y)/6, base)
		c2x, c2y := p2x-(p3x-p1x)/6, math.Min(p2y-(p3y-p1y)/6, base)
		fmt.Fprintf(&b, " C%.1f,%.1f %.1f,%.1f %.1f,%.1f", c1x, c1y, c2x, c2y, p2x, p2y)
	}
	return b.String()
}

func (s *Server) buildDecisionChart(ctx context.Context, rg overviewRange) (decisionChart, error) {
	c := decisionChart{W: 1000, H: 250, Left: 44, Right: 956, Top: 14, Base: 214, Unit: rg.Unit}
	n := int(rg.Span / rg.Step)
	step := int64(rg.Step / time.Second)
	end := s.now().Truncate(rg.Step).Add(rg.Step)
	start := end.Add(-rg.Span)
	counts := make([][3]int, n)
	rows, err := s.db.QueryContext(ctx, `SELECT (ts-?)/?, action, count(*) FROM events
		WHERE ts>=? AND ts<? AND action IN ('cleared','held','refused') GROUP BY 1, action`,
		start.Unix(), step, start.Unix(), end.Unix())
	if err != nil {
		return c, err
	}
	defer rows.Close()
	for rows.Next() {
		var b int64
		var action string
		var k int
		if err := rows.Scan(&b, &action, &k); err != nil {
			return c, err
		}
		if b < 0 || b >= int64(n) {
			continue
		}
		switch action {
		case "cleared":
			counts[b][0] += k
		case "held":
			counts[b][1] += k
		case "refused":
			counts[b][2] += k
		}
	}
	if err := rows.Err(); err != nil {
		return c, err
	}
	maxCleared, maxBlocked := 0, 0
	for _, v := range counts {
		c.Cleared += v[0]
		c.Held += v[1]
		c.Refused += v[2]
		maxCleared = max(maxCleared, v[0])
		maxBlocked = max(maxBlocked, v[1]+v[2])
	}
	c.HasData = c.Cleared+c.Held+c.Refused > 0
	leftMax, rightMax := float64(niceCeil(maxCleared)), float64(niceCeil(maxBlocked))
	// Two bands on one time axis, each with its own scale: one chart with two axes is easy to misread.
	c.Mid, c.Lower = c.Top+112, c.Top+140
	topH, lowH := c.Mid-c.Top, c.Base-c.Lower
	for _, f := range []float64{0, 0.5, 1} {
		c.LeftTicks = append(c.LeftTicks, chartTick{c.Mid - f*topH, shortCount(int(f * leftMax))})
	}
	for _, f := range []float64{0, 1} {
		c.RightTicks = append(c.RightTicks, chartTick{c.Base - f*lowH, shortCount(int(f * rightMax))})
	}
	slotW := (c.Right - c.Left) / float64(n)
	barW := math.Max(2, math.Min(slotW*0.55, 22))
	var xs, ys []float64
	labelEvery := max(1, n/5)
	for i, v := range counts {
		at := start.Add(time.Duration(i) * rg.Step)
		x := c.Left + float64(i)*slotW
		cx := x + slotW/2
		sl := chartSlot{X: x, W: slotW, BarX: cx - barW/2, BarW: barW, Cleared: v[0], Held: v[1], Refused: v[2]}
		sl.HeldH = float64(v[1]) / rightMax * lowH
		sl.HeldY = c.Base - sl.HeldH
		sl.RefusedH = float64(v[2]) / rightMax * lowH
		sl.RefusedY = sl.HeldY - sl.RefusedH
		label := at.UTC().Format("15:04")
		if rg.Step >= 24*time.Hour {
			label = at.UTC().Format("2 Jan")
		} else if rg.Step > time.Hour {
			label = at.UTC().Format("2 Jan 15:04")
		}
		sl.Label = label
		sl.Tip = fmt.Sprintf("%s UTC: %d cleared, %d held, %d refused", label, v[0], v[1], v[2])
		if i%labelEvery == 0 {
			short := label
			if rg.Step > time.Hour && rg.Step < 24*time.Hour {
				short = at.UTC().Format("2 Jan")
			}
			c.XLabels = append(c.XLabels, chartXLabel{cx, short})
		}
		c.Slots = append(c.Slots, sl)
		xs = append(xs, cx)
		ys = append(ys, c.Mid-float64(v[0])/leftMax*topH)
	}
	c.Line = smoothPath(xs, ys, c.Mid)
	if len(xs) > 0 {
		c.Area = fmt.Sprintf("%s L%.1f,%.1f L%.1f,%.1f Z", c.Line, xs[len(xs)-1], c.Mid, xs[0], c.Mid)
	}
	return c, nil
}

// --- Registries

type registryRow struct {
	Eco, Name, Path, Kind, Upstream, Quarantine string
	Requests, Cleared, Held, Refused            int
	Stored                                      int64
	StoredKnown                                 bool
	Bar                                         []chartSegment
}

func hostOf(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return u.Host
	}
	return raw
}

// splitBar lays cleared, held and refused out along a 100-unit bar, keeping a sliver visible for any
// count above zero.
func splitBar(cleared, held, refused int) []chartSegment {
	total := cleared + held + refused
	if total == 0 {
		return nil
	}
	var out []chartSegment
	x := 0
	for _, p := range []struct {
		n     int
		class string
	}{{cleared, "cleared"}, {held, "held"}, {refused, "refused"}} {
		if p.n == 0 {
			continue
		}
		w := max(2, int(math.Round(float64(p.n)/float64(total)*100)))
		if x+w > 100 {
			w = 100 - x
		}
		out = append(out, chartSegment{Y: x, H: w, Class: p.class})
		x += w
	}
	return out
}

func (s *Server) registryRows(ctx context.Context, from time.Time) ([]registryRow, error) {
	type key struct {
		eco     string
		private bool
	}
	req := map[key][3]int{}
	rows, err := s.db.QueryContext(ctx, `SELECT eco, CASE WHEN rule='private' THEN 1 ELSE 0 END, action, count(*) FROM events
		WHERE ts>=? AND action IN ('cleared','held','refused') AND file<>'' GROUP BY eco, CASE WHEN rule='private' THEN 1 ELSE 0 END, action`, from.Unix())
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var eco, action string
		var private, n int
		if err := rows.Scan(&eco, &private, &action, &n); err != nil {
			rows.Close()
			return nil, err
		}
		k := key{eco, private == 1}
		v := req[k]
		switch action {
		case "cleared":
			v[0] += n
		case "held":
			v[1] += n
		case "refused":
			v[2] += n
		}
		req[k] = v
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	held := map[string]int{}
	rows, err = s.db.QueryContext(ctx, `SELECT eco, count(*) FROM (SELECT DISTINCT eco, name, version FROM events WHERE ts>=? AND action='held') h GROUP BY eco`, from.Unix())
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var eco string
		var n int
		if err := rows.Scan(&eco, &n); err != nil {
			rows.Close()
			return nil, err
		}
		held[eco] = n
	}
	rows.Close()
	stored := map[key]int64{}
	privateFiles := map[string]int{}
	for _, q := range []struct {
		sql     string
		private bool
	}{{`SELECT eco, CAST(coalesce(sum(size),0) AS BIGINT), count(*) FROM artifacts WHERE evicted_at=0 GROUP BY eco`, false},
		{`SELECT eco, CAST(coalesce(sum(size),0) AS BIGINT), count(*) FROM private_files GROUP BY eco`, true}} {
		rows, err := s.db.QueryContext(ctx, q.sql)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var eco string
			var size int64
			var n int
			if err := rows.Scan(&eco, &size, &n); err != nil {
				rows.Close()
				return nil, err
			}
			stored[key{eco, q.private}] = size
			if q.private {
				privateFiles[eco] = n
			}
		}
		rows.Close()
	}
	var out []registryRow
	for _, r := range []struct{ eco, name, path, upstream string }{
		{"npm", "npm", "/npm", s.conf().NPMUpstream},
		{"pypi", "Python", "/pypi", s.conf().PyPIUpstream},
		{"composer", "Composer", "/composer", s.conf().PackagistURL},
		{"go", "Go", "/go", s.conf().GoProxy},
		{"maven", "Maven", "/maven", s.conf().MavenUpstream},
		{"nuget", "NuGet", "/nuget/v3/index.json", s.conf().NuGetUpstream},
		{"terraform", "Terraform", "/terraform/v1", s.tfUpstream("terraform")},
		{"opentofu", "OpenTofu", "/opentofu/v1", s.tfUpstream("opentofu")},
		{"helm", "Helm", "/helm", ""},
	} {
		q, _, err := s.quarantineFor(ctx, r.eco, "")
		if err != nil {
			return nil, err
		}
		v := req[key{r.eco, false}]
		out = append(out, registryRow{Eco: r.eco, Name: r.name, Path: r.path, Kind: "proxy", Upstream: hostOf(r.upstream),
			Quarantine: quarantineLabel(q), Requests: v[0] + v[1] + v[2], Cleared: v[0], Held: held[r.eco], Refused: v[2],
			Stored: stored[key{r.eco, false}], StoredKnown: !s.cfg.Firewall, Bar: splitBar(v[0], v[1], v[2])})
	}
	for _, r := range []struct{ eco, name, path string }{{"npm", "Private npm", "/npm"}, {"pypi", "Private Python", "/pypi"}, {"composer", "Private Composer", "/composer"}} {
		v := req[key{r.eco, true}]
		if privateFiles[r.eco] == 0 && v[0]+v[1]+v[2] == 0 {
			continue
		}
		out = append(out, registryRow{Eco: r.eco, Name: r.name, Path: r.path, Kind: "hosted", Upstream: strings.Join(s.conf().Reserved, ", "),
			Quarantine: "None", Requests: v[0] + v[1] + v[2], Cleared: v[0], Refused: v[2],
			Stored: stored[key{r.eco, true}], StoredKnown: true, Bar: splitBar(v[0], v[1], v[2])})
	}
	return out, nil
}

// --- Quarantine queue, from what held events recorded

var heldUntil = regexp.MustCompile(`in quarantine until (\d{4}-\d{2}-\d{2} \d{2}:\d{2}) UTC`)

type queuedRelease struct {
	Eco, Name, Version string
	Until              time.Time
	Left               string // time to go, from the server's clock
	Progress           int    // percent of the quarantine served, rounded to 5 for a width class
}

func (s *Server) quarantineQueue(ctx context.Context, limit int) ([]queuedRelease, int, error) {
	now := s.now()
	rows, err := s.db.QueryContext(ctx, `SELECT e.eco, e.name, e.version, e.detail FROM events e
		WHERE e.action='held' AND e.ts>? AND e.version<>''
		  AND NOT EXISTS (SELECT 1 FROM events c WHERE c.eco=e.eco AND c.name=e.name AND c.version=e.version AND c.action='cleared' AND c.ts>=e.ts)
		ORDER BY e.id DESC LIMIT 2000`, now.Add(-30*24*time.Hour).Unix())
	if err != nil {
		return nil, 0, err
	}
	seen := map[string]bool{}
	var all []queuedRelease
	for rows.Next() {
		var r queuedRelease
		var detail string
		if err := rows.Scan(&r.Eco, &r.Name, &r.Version, &detail); err != nil {
			rows.Close()
			return nil, 0, err
		}
		k := r.Eco + "\x00" + r.Name + "\x00" + r.Version
		if seen[k] {
			continue
		}
		seen[k] = true
		m := heldUntil.FindStringSubmatch(detail)
		if m == nil {
			continue
		}
		until, err := time.Parse("2006-01-02 15:04", m[1])
		if err != nil || !until.After(now) {
			continue
		}
		r.Until = until
		all = append(all, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	// Stable releases first, then by when they clear, so the few shown aren't nightly or canary builds.
	sort.Slice(all, func(i, j int) bool {
		if pi, pj := isPrerelease(all[i].Eco, all[i].Version), isPrerelease(all[j].Eco, all[j].Version); pi != pj {
			return pj
		}
		return all[i].Until.Before(all[j].Until)
	})
	total := len(all)
	if len(all) > limit {
		all = all[:limit]
	}
	for i := range all {
		q, _, err := s.quarantineFor(ctx, all[i].Eco, all[i].Name)
		if err != nil {
			return nil, 0, err
		}
		all[i].Left = timeLeft(all[i].Until.Sub(now))
		if q > 0 {
			served := 1 - float64(all[i].Until.Sub(now))/float64(q)
			all[i].Progress = int(math.Round(math.Max(0, math.Min(1, served))*20)) * 5
		}
	}
	return all, total, nil
}

// --- System health

type healthChip struct {
	Label, Value, Title, Class string
}

func (s *Server) healthChips(ctx context.Context) ([]healthChip, error) {
	now := s.now()
	var chips []healthChip
	fetched := map[string]int64{}
	rows, err := s.db.QueryContext(ctx, `SELECT eco, max(fetched_at) FROM meta GROUP BY eco`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var eco string
		var ts int64
		if err := rows.Scan(&eco, &ts); err != nil {
			rows.Close()
			return nil, err
		}
		fetched[eco] = ts
	}
	rows.Close()
	for _, r := range []struct{ eco, name, upstream string }{{"npm", "npm", s.conf().NPMUpstream}, {"pypi", "PyPI", s.conf().PyPIUpstream}, {"composer", "Packagist", s.conf().PackagistURL}, {"go", "Go proxy", s.conf().GoProxy}, {"maven", "Maven Central", s.conf().MavenUpstream}, {mavenPortalKey, "Gradle Plugin Portal", s.conf().GradlePluginsUpstream}, {"nuget", "nuget.org", s.conf().NuGetUpstream}, {"terraform", "Terraform Registry", s.cfg.TerraformUpstream}, {"opentofu", "OpenTofu Registry", s.cfg.OpenTofuUpstream}} {
		ts := fetched[r.eco]
		if r.eco == "pypi" {
			ts = max(ts, fetched["pypi-json"])
		}
		if ts == 0 {
			chips = append(chips, healthChip{r.name, "idle", "Pratique hasn't fetched anything from " + hostOf(r.upstream) + " yet", "idle"})
			continue
		}
		chips = append(chips, healthChip{r.name, shortAgo(now.Sub(time.Unix(ts, 0))), "Last listing fetched from " + hostOf(r.upstream), ""})
	}
	var intelAt int64
	if err := s.db.QueryRowContext(ctx, `SELECT coalesce(max(fetched_at),0) FROM intel`).Scan(&intelAt); err != nil {
		return nil, err
	}
	switch {
	case s.conf().OSVURL == "":
		chips = append(chips, healthChip{"OSV", "off", "OSV is turned off", "warn"})
	case intelAt == 0:
		chips = append(chips, healthChip{"OSV", "never", "No threat data fetched yet", "warn"})
	default:
		class := ""
		if now.Sub(time.Unix(intelAt, 0)) > 6*time.Hour {
			class = "warn"
		}
		chips = append(chips, healthChip{"OSV", shortAgo(now.Sub(time.Unix(intelAt, 0))), "Last threat data fetched", class})
	}
	if s.cfg.AuditKey != nil {
		chips = append(chips, healthChip{"Audit chain", "signed", "Events are chained and signed", ""})
	} else {
		chips = append(chips, healthChip{"Audit chain", "unsigned", "Events are chained but not signed. Set PRATIQUE_AUDIT_KEY", "warn"})
	}
	if s.cfg.Firewall {
		chips = append(chips, healthChip{"Storage", "none kept", "Firewall mode", ""})
	} else {
		var stored int64
		if err := s.db.QueryRowContext(ctx, `SELECT CAST(coalesce(sum(size),0) AS BIGINT) FROM artifacts WHERE evicted_at=0`).Scan(&stored); err != nil {
			return nil, err
		}
		chips = append(chips, healthChip{"Storage", humanBytes(stored), storageLabel(s.store), ""})
	}
	chips = append(chips, healthChip{databaseLabel(s.db), "", "Database", ""})
	return chips, nil
}

type openIncident struct {
	ID                       int64
	Kind, Eco, Name, Version string
	Detail                   string
	Title                    string
}

type recentRefusal struct {
	Eco, Name, Version, Actor, Rule, RuleLabel string
	At                                         time.Time
}

func (s *Server) uiOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	rg := rangeFor(r.URL.Query().Get("range"))
	now := s.now()
	cur, err1 := s.countDecisions(ctx, now.Add(-rg.Span), now.Add(time.Minute))
	prev, err2 := s.countDecisions(ctx, now.Add(-2*rg.Span), now.Add(-rg.Span))
	if err := errors.Join(err1, err2); err != nil {
		s.serverError(w, r, err)
		return
	}
	chart, err := s.buildDecisionChart(ctx, rg)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	registries, err := s.registryRows(ctx, now.Add(-rg.Span))
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	queue, queued, err := s.quarantineQueue(ctx, 5)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	health, err := s.healthChips(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var incident *openIncident
	var inc openIncident
	err = s.db.QueryRowContext(ctx, `SELECT id, kind, eco, name, version, detail FROM incidents WHERE resolved_at IS NULL ORDER BY id DESC LIMIT 1`).
		Scan(&inc.ID, &inc.Kind, &inc.Eco, &inc.Name, &inc.Version, &inc.Detail)
	if err == nil {
		inc.Title = incidentTitle(inc.Kind)
		incident = &inc
	}
	var refusals []recentRefusal
	rows, err := s.db.QueryContext(ctx, `SELECT eco, name, version, actor, rule, ts FROM events WHERE action='refused' AND ts>=? ORDER BY id DESC LIMIT 5`, now.Add(-rg.Span).Unix())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	for rows.Next() {
		var f recentRefusal
		var ts int64
		if err := rows.Scan(&f.Eco, &f.Name, &f.Version, &f.Actor, &f.Rule, &ts); err != nil {
			rows.Close()
			s.serverError(w, r, err)
			return
		}
		f.At = time.Unix(ts, 0)
		f.RuleLabel = refusalLabel(f.Rule)
		refusals = append(refusals, f)
	}
	rows.Close()
	var expiring int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM overrides WHERE `+endingSoonSQL, now.Unix(), now.Add(exceptionReminder).Unix(), now.Unix()).Scan(&expiring); err != nil {
		s.serverError(w, r, err)
		return
	}
	nextClear := ""
	if len(queue) > 0 {
		nextClear = queue[0].Left
	}
	clearedShare := ""
	if cur.Requested > 0 {
		clearedShare = fmt.Sprintf("%.1f%%", float64(cur.Cleared)/float64(cur.Requested)*100)
	}
	s.render(w, r, http.StatusOK, "overview", "Overview", map[string]any{
		"Range": rg, "Ranges": overviewRanges, "Cur": cur, "Prev": prev,
		"RequestedTrend": trend(cur.Requested, prev.Requested), "ClearedShare": clearedShare,
		"HeldDelta": cur.Held - prev.Held, "Chart": chart, "Registries": registries,
		"Queue": queue, "Queued": queued, "NextClear": nextClear, "Health": health,
		"Incident": incident, "Refusals": refusals, "Expiring": expiring,
	})
}

// refusalLabel names the rule behind a refusal in a few words, for a badge.
func refusalLabel(rule string) string {
	switch rule {
	case "malware":
		return "Malware"
	case "override":
		return "Blocked by a person"
	case "hash-mismatch", "hash-changed", "changed-upstream":
		return "Hash changed"
	case "quarantine":
		return "Quarantine"
	case "no-publish-time":
		return "No publish time"
	case "no-version":
		return "Unknown version"
	case "private":
		return "Reserved name"
	}
	if l := policy.RuleLabel(rule); l != "" && l != rule {
		return l
	}
	return titleCase(strings.ReplaceAll(rule, "-", " "))
}

// chartSegment is one part of a split bar: an offset and a width out of 100.
type chartSegment struct {
	Y, H  int
	Class string
}

// shortAgo is a compact age, such as 6m ago or 25h ago, so the health strip fits on one line.
func shortAgo(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	case d < 72*time.Hour:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	}
	return fmt.Sprintf("%dd ago", int(d.Hours())/24)
}
