package server

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/pratiquedev/pratique/internal/policy"
)

const (
	feedEvery     = 5 * time.Minute
	maxFeedIDs    = 5000
	maxFeedRecord = 8 << 20
)

// syncFeed watches OSV's change feed, so a new report reaches cached packages within minutes instead
// of waiting for the hourly recheck.
func (s *Server) syncFeed(ctx context.Context) error {
	if s.cfg.Managed != nil && s.cfg.Managed.OSVDisabled {
		return nil
	}
	var errs []error
	for _, eco := range []string{"npm", "pypi", "composer", "go", "maven", "nuget"} {
		if err := s.syncFeedEcosystem(ctx, eco); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", eco, err))
		}
	}
	return errors.Join(errs...)
}

// syncFeedEcosystem reads modified_id.csv, which lists the newest changes first, only as far as the
// saved position. The position moves only after every record is handled, so a failed run retries.
func (s *Server) syncFeedEcosystem(ctx context.Context, eco string) error {
	cursor, err := s.feedCursor(ctx, eco)
	firstRun := errors.Is(err, errNoFeedCursor)
	if err != nil && !firstRun {
		return err
	}
	base := s.conf().OSVFeedURL + "/" + url.PathEscape(policy.OSVEcosystem(eco))
	body, err := s.feedGet(ctx, base+"/modified_id.csv")
	if err != nil {
		return err
	}
	defer body.Close()

	var newest time.Time
	var ids []string
	sc := bufio.NewScanner(body)
	for sc.Scan() {
		tsText, id, ok := strings.Cut(strings.TrimSpace(sc.Text()), ",")
		if !ok {
			continue
		}
		ts, err := time.Parse(time.RFC3339Nano, tsText)
		if err != nil {
			continue
		}
		if ts.After(newest) {
			newest = ts
		}
		// Per-package queries already cover the past, so a new install starts from now.
		if firstRun || !ts.After(cursor) {
			break
		}
		ids = append(ids, id)
		if len(ids) >= maxFeedIDs {
			break // the rest is picked up by the hourly recheck
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if newest.IsZero() {
		return errors.New("the feed had no readable entries")
	}
	for _, id := range ids {
		if err := s.handleFeedRecord(ctx, eco, base, id); err != nil {
			return err
		}
	}
	if !newest.After(cursor) {
		newest = cursor
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO feed_cursor (eco, cursor, synced_at) VALUES (?,?,?)
		 ON CONFLICT (eco) DO UPDATE SET cursor=excluded.cursor, synced_at=excluded.synced_at`,
		eco, newest.UTC().Format(time.RFC3339Nano), s.now().Unix())
	return err
}

// packageSeen reports whether this server has dealt with a package, which is the only time a feed
// entry about it needs any work.
func (s *Server) packageSeen(ctx context.Context, eco, name string) (bool, error) {
	var seen int
	err := s.db.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM meta WHERE eco=? AND name=?) + (SELECT count(*) FROM artifacts WHERE eco=? AND name=?)`,
		eco, name, eco, name).Scan(&seen)
	return seen > 0, err
}

func (s *Server) feedGet(ctx context.Context, u string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "pratique/0.3")
	resp, err := s.http.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("feed returned %d for %s", resp.StatusCode, u)
	}
	return resp.Body, nil
}

// handleFeedRecord refreshes every package a changed record affects, if this server has seen it.
func (s *Server) handleFeedRecord(ctx context.Context, eco, base, id string) error {
	body, err := s.feedGet(ctx, base+"/"+url.PathEscape(id)+".json")
	if err != nil {
		return err
	}
	defer body.Close()
	var v policy.OSVRecord
	if err := json.NewDecoder(io.LimitReader(body, maxFeedRecord)).Decode(&v); err != nil {
		// One unreadable record mustn't hold back every change after it. The hourly recheck still
		// queries each package directly.
		slog.Warn("skipping an unreadable OSV feed record", "id", id, "eco", eco, "err", err)
		return nil
	}
	ecosystem := policy.OSVEcosystem(eco)
	for _, a := range v.Affected {
		if a.Package.Ecosystem != ecosystem {
			continue
		}
		name := policy.NormalizeName(eco, a.Package.Name)
		seen, err := s.packageSeen(ctx, eco, name)
		if err != nil {
			return err
		}
		if !seen {
			continue
		}
		slog.Info("threat feed changed a known package", "id", id, "eco", eco, "name", name)
		if err := s.recheckPackage(ctx, eco, name); err != nil {
			return err
		}
	}
	return nil
}
