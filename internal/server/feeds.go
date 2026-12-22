package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/pratiquedev/pratique/internal/policy"
)

const (
	customFeedEvery  = 15 * time.Minute
	maxCustomFeed    = 64 << 20
	maxCustomEntries = 500000
)

var feedNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,40}$`)

type feedKey struct{ eco, name string }

// parseBlocklist reads lines of `registry name version reason`, where version may be *.
func parseBlocklist(feed string, r io.Reader) (map[feedKey][]policy.Advisory, error) {
	out := map[feedKey][]policy.Advisory{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) < 3 {
			return nil, fmt.Errorf("line %d: expected: registry name version reason", n)
		}
		eco, ok := registryToEco(parts[0])
		if !ok {
			return nil, fmt.Errorf("line %d: unknown registry", n) // the feed's text isn't repeated: this error is shown in the UI
		}
		name := policy.NormalizeName(eco, parts[1])
		if !validName(eco, name) {
			return nil, fmt.Errorf("line %d: invalid package name", n)
		}
		e := policy.Advisory{ID: feed + ":" + name, Summary: strings.Join(parts[3:], " ")}
		if parts[2] == "*" {
			e.All = true
		} else {
			e.Versions = []string{parts[2]}
		}
		key := feedKey{eco, name}
		out[key] = append(out[key], e)
	}
	return out, sc.Err()
}

// parseOSVFeed reads OSV records as an array or {"vulns": [...]}. Everything in a custom OSV feed
// counts as a reason to refuse, because adding the feed is the decision to trust it.
func parseOSVFeed(feed string, data []byte) (map[feedKey][]policy.Advisory, error) {
	// Records are read one by one, so a single bad record is skipped instead of failing the feed.
	var raw []json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		var wrapped struct {
			Vulns []json.RawMessage `json:"vulns"`
		}
		if err2 := json.Unmarshal(data, &wrapped); err2 != nil {
			return nil, errors.New("not OSV JSON")
		}
		raw = wrapped.Vulns
	}
	out := map[feedKey][]policy.Advisory{}
	for i, r := range raw {
		var v policy.OSVRecord
		if err := json.Unmarshal(r, &v); err != nil {
			slog.Warn("skipping an unreadable record in a custom OSV feed", "feed", feed, "index", i, "err", err)
			continue
		}
		if v.Withdrawn != "" {
			continue
		}
		for _, a := range v.Affected {
			eco, ok := policy.EcoFromOSV[a.Package.Ecosystem]
			if !ok {
				continue // other ecosystems aren't handled here
			}
			name := policy.NormalizeName(eco, a.Package.Name)
			if !validName(eco, name) {
				continue
			}
			e, found := policy.AffectedEntry(v, a.Package.Name, a.Package.Ecosystem)
			if !found {
				continue
			}
			e.ID = feed + ":" + v.ID
			e.All = len(e.Versions) == 0 && len(e.Ranges) == 0
			key := feedKey{eco, name}
			out[key] = append(out[key], e)
		}
	}
	return out, nil
}

// syncCustomFeeds refreshes each feed on its own, so one broken source doesn't affect the rest, and
// a failed refresh keeps the last good list rather than dropping protection.
func (s *Server) syncCustomFeeds(ctx context.Context) error {
	if s.cfg.Managed == nil {
		return nil
	}
	// A feed removed from the config file stops counting, which is how a feed is retired.
	configured := map[string]bool{}
	for _, feed := range s.cfg.Managed.Feeds {
		configured[feed.Name] = true
	}
	rows, err := s.db.QueryContext(ctx, `SELECT feed FROM feed_status UNION SELECT DISTINCT feed FROM feed_entries`)
	if err != nil {
		return err
	}
	var retired []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return err
		}
		if !configured[name] {
			retired = append(retired, name)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, name := range retired {
		if _, err := s.db.ExecContext(ctx, `DELETE FROM feed_entries WHERE feed=?`, name); err != nil {
			return err
		}
		if _, err := s.db.ExecContext(ctx, `DELETE FROM feed_status WHERE feed=?`, name); err != nil {
			return err
		}
	}
	for _, feed := range s.cfg.Managed.Feeds {
		count, err := s.syncCustomFeed(ctx, feed)
		errText := ""
		if err != nil {
			slog.Warn("custom threat feed failed, keeping the last good copy", "feed", feed.Name, "err", err)
			errText = err.Error()
		}
		now := s.now().Unix()
		okAt := now
		if err != nil {
			okAt = 0
		}
		if _, dbErr := s.db.ExecContext(ctx, `INSERT INTO feed_status (feed, entries, last_ok, last_try, last_error) VALUES (?,?,?,?,?)
			ON CONFLICT (feed) DO UPDATE SET
			  entries=CASE WHEN excluded.last_ok>0 THEN excluded.entries ELSE feed_status.entries END,
			  last_ok=CASE WHEN excluded.last_ok>0 THEN excluded.last_ok ELSE feed_status.last_ok END,
			  last_try=excluded.last_try, last_error=excluded.last_error`,
			feed.Name, count, okAt, now, errText); dbErr != nil {
			return dbErr
		}
	}
	return nil
}

// feedURLAllowed requires HTTPS, so nobody on the path can rewrite the list. Plain HTTP is only for a
// feed on this machine.
func feedURLAllowed(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	if u.Scheme == "https" {
		return true
	}
	if u.Scheme != "http" {
		return false
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

func (s *Server) syncCustomFeed(ctx context.Context, feed customFeed) (int, error) {
	if !feedURLAllowed(feed.URL) {
		return 0, errors.New("the feed URL must use https")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, feed.URL, nil)
	if err != nil {
		return 0, errors.New("invalid URL")
	}
	req.Header.Set("User-Agent", "pratique/0.4")
	// Adding a feed trusts its host, not wherever that host points, which could be an internal address.
	client := *s.plain
	client.CheckRedirect = func(next *http.Request, via []*http.Request) error {
		if len(via) >= 5 || next.URL.Host != via[0].URL.Host {
			return errors.New("the feed redirects to another host")
		}
		if next.URL.Scheme != via[0].URL.Scheme {
			return errors.New("the feed redirects to another scheme")
		}
		return nil
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, errors.New("could not reach the feed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("the feed returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxCustomFeed+1))
	if err != nil {
		return 0, errors.New("could not read the feed")
	}
	if len(data) > maxCustomFeed {
		return 0, errors.New("the feed is larger than 64 MB")
	}
	var entries map[feedKey][]policy.Advisory
	if feed.Format == "osv" {
		entries, err = parseOSVFeed(feed.Name, data)
	} else {
		entries, err = parseBlocklist(feed.Name, bytes.NewReader(data))
	}
	if err != nil {
		return 0, err
	}
	if len(entries) > maxCustomEntries {
		return 0, errors.New("the feed has too many packages")
	}

	known := map[feedKey]bool{}
	rows, err := s.db.QueryContext(ctx, `SELECT eco, name FROM feed_entries WHERE feed=?`, feed.Name)
	if err != nil {
		return 0, err
	}
	for rows.Next() {
		var k feedKey
		if err := rows.Scan(&k.eco, &k.name); err != nil {
			rows.Close()
			return 0, err
		}
		known[k] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	// A list that suddenly empties is more likely a broken export than a real all-clear.
	if len(entries) == 0 && len(known) > 0 {
		return 0, errors.New("the feed has no entries now. To retire it, remove it from the config file")
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM feed_entries WHERE feed=?`, feed.Name); err != nil {
		return 0, err
	}
	for k, list := range entries {
		body, err := json.Marshal(list)
		if err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO feed_entries (feed, eco, name, body) VALUES (?,?,?,?)`, feed.Name, k.eco, k.name, string(body)); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	// A newly listed package may already have been pulled.
	for k := range entries {
		if known[k] {
			continue
		}
		// A large list mostly names packages this server has never seen, which need no work at all.
		seen, err := s.packageSeen(ctx, k.eco, k.name)
		if err != nil {
			return 0, err
		}
		if !seen {
			continue
		}
		if err := s.recheckPackage(ctx, k.eco, k.name); err != nil {
			slog.Warn("could not recheck a package from a custom feed", "feed", feed.Name, "name", k.name, "err", err)
		}
	}
	return len(entries), nil
}

func (s *Server) customFeedEntries(ctx context.Context, eco, name string) ([]policy.Advisory, error) {
	if s.cfg.Managed == nil || len(s.cfg.Managed.Feeds) == 0 {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT body FROM feed_entries WHERE eco=? AND name=?`, eco, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []policy.Advisory
	for rows.Next() {
		var body string
		if err := rows.Scan(&body); err != nil {
			return nil, err
		}
		var list []policy.Advisory
		if err := json.Unmarshal([]byte(body), &list); err != nil {
			return nil, err
		}
		out = append(out, list...)
	}
	return out, rows.Err()
}

type feedView struct {
	Name, Type, Covers, Source string
	Enabled                    bool
	LastOK                     time.Time
	Entries                    int
	HasEntries                 bool
	Error                      string
	Note                       string
}

func (s *Server) uiFeeds(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	osvOff := s.cfg.Managed != nil && s.cfg.Managed.OSVDisabled
	var views []feedView
	rows, err := s.db.QueryContext(ctx, `SELECT eco, synced_at FROM feed_cursor`)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	synced := map[string]time.Time{}
	for rows.Next() {
		var eco string
		var at int64
		if err := rows.Scan(&eco, &at); err != nil {
			rows.Close()
			s.serverError(w, r, err)
			return
		}
		synced[eco] = time.Unix(at, 0)
	}
	rows.Close()
	for _, eco := range []string{"npm", "pypi", "composer", "go", "maven", "nuget"} {
		views = append(views, feedView{
			Name: "OSV: " + ecoLabel(eco), Type: "Built in", Covers: "Malware reports and known vulnerabilities",
			Source: s.conf().OSVFeedURL, Enabled: !osvOff, LastOK: synced[eco],
			Note: "Checked per package when requested, with changes picked up every 5 minutes.",
		})
	}
	statuses := map[string]feedView{}
	rows, err = s.db.QueryContext(ctx, `SELECT feed, entries, last_ok, last_error FROM feed_status`)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	for rows.Next() {
		var name, errText string
		var entries int
		var ok int64
		if err := rows.Scan(&name, &entries, &ok, &errText); err != nil {
			rows.Close()
			s.serverError(w, r, err)
			return
		}
		v := feedView{Entries: entries, HasEntries: true, Error: errText}
		if ok > 0 {
			v.LastOK = time.Unix(ok, 0)
		}
		statuses[name] = v
	}
	rows.Close()
	custom := 0
	if s.cfg.Managed != nil {
		for _, f := range s.cfg.Managed.Feeds {
			v := statuses[f.Name]
			v.Name, v.Type, v.Source, v.Enabled = f.Name, "Custom", redactFeedURL(f.URL), true
			v.Covers = "Your list. Everything in it is refused"
			views = append(views, v)
			custom++
		}
	}
	sort.SliceStable(views, func(i, j int) bool { return views[i].Type < views[j].Type })
	s.render(w, r, http.StatusOK, "feeds", "Threat feeds", map[string]any{
		"Feeds": views, "OSVOff": osvOff, "Custom": custom, "Managed": s.cfg.Managed != nil,
		"Popular": strings.Count(policy.PopularData, "\n"),
	})
}

// redactFeedURL hides a query string or credentials, which often hold an API key.
func redactFeedURL(u string) string {
	if i := strings.IndexAny(u, "?#"); i >= 0 {
		u = u[:i] + "?…"
	}
	if i := strings.Index(u, "@"); i >= 0 {
		if j := strings.Index(u, "://"); j >= 0 && j < i {
			u = u[:j+3] + "…@" + u[i+1:]
		}
	}
	return u
}
