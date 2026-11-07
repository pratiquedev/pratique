package server

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Cleanup frees storage by forgetting files that could be fetched again. A file's record stays, with
// the hash it was first seen with, so if someone asks for it later it has to come back identical. What
// can't come back, or would be missed, is left alone: private packages, Composer archives whose bytes
// aren't stable, and what a project or recent build depends on, because upstream might remove it.

const (
	cleanupEvery       = 24 * time.Hour
	maxCleanupDays     = 3650
	maxCleanupKeep     = 1000
	maxCleanupGB       = 1 << 20
	cleanupPreviewRows = 200
	firewallKeep       = 15 * time.Minute // long enough for installs in a burst and the manifest check
	firewallSweep      = 5 * time.Minute
)

type cleanupPolicy struct {
	Enabled         bool
	UnusedDays      int // remove what nobody has downloaded for this long, 0 to skip
	KeepNewest      int // newest versions of each package kept whatever else applies
	UndeliveredDays int // remove what was stored but no client ever received, 0 to skip
	MaxGB           int // remove the least recently used until under this, 0 for no limit
	BuildDays       int // forget build records older than this, 0 to keep them
	Managed         bool
	Actor           string
	UpdatedAt       time.Time
}

func defaultCleanupPolicy() cleanupPolicy {
	return cleanupPolicy{UnusedDays: 90, KeepNewest: 3, UndeliveredDays: 30}
}

func (s *Server) cleanupPolicy(ctx context.Context) (cleanupPolicy, error) {
	if s.cfg.Managed != nil && s.cfg.Managed.Cleanup != nil {
		p := *s.cfg.Managed.Cleanup
		p.Managed = true
		return p, nil
	}
	p := defaultCleanupPolicy()
	var ts int64
	err := s.db.QueryRowContext(ctx, `SELECT enabled, unused_days, keep_newest, undelivered_days, max_gb, build_days, actor, updated_at FROM cleanup_policy WHERE id=1`).
		Scan(&p.Enabled, &p.UnusedDays, &p.KeepNewest, &p.UndeliveredDays, &p.MaxGB, &p.BuildDays, &p.Actor, &ts)
	if errors.Is(err, sql.ErrNoRows) {
		return p, nil
	}
	if err != nil {
		return p, err
	}
	p.UpdatedAt = time.Unix(ts, 0)
	return p, nil
}

// validate says what's wrong with a policy, or nothing.
func (p cleanupPolicy) validate() string {
	if p.UnusedDays < 0 || p.UnusedDays > maxCleanupDays || p.UndeliveredDays < 0 || p.UndeliveredDays > maxCleanupDays || p.BuildDays < 0 || p.BuildDays > maxCleanupDays {
		return fmt.Sprintf("Enter a number of days from 0 to %d, where 0 turns that part off.", maxCleanupDays)
	}
	if p.KeepNewest < 0 || p.KeepNewest > maxCleanupKeep {
		return fmt.Sprintf("Keep from 0 to %d newest versions.", maxCleanupKeep)
	}
	if p.MaxGB < 0 || p.MaxGB > maxCleanupGB {
		return "Enter a size in GB, or 0 for no limit."
	}
	return ""
}

type cleanupFile struct {
	Eco, Name, Version, File string
	Size                     int64
	Reason                   string
	LastUsed                 time.Time
	Delivered                bool
}

type cleanupPlan struct {
	Remove                                                   []cleanupFile
	RemoveBytes, StoredBytes, ProtectedBytes                 int64
	StoredFiles, ProtectedFiles, UnstableFiles, PrivateFiles int
	Builds                                                   int
}

// planCleanup works out what a policy would remove. It changes nothing.
func (s *Server) planCleanup(ctx context.Context, p cleanupPolicy) (*cleanupPlan, error) {
	now := s.now()
	plan := &cleanupPlan{}
	lookback := now.Add(-buildLookback).Unix()
	rows, err := s.db.QueryContext(ctx, `SELECT a.eco, a.name, a.version, a.file, a.size, a.first_seen, a.declared,
		  coalesce((SELECT max(e.ts) FROM events e WHERE e.eco=a.eco AND e.name=a.name AND e.version=a.version AND e.action='cleared'), 0),
		  (SELECT count(*) FROM project_packages x WHERE x.eco=a.eco AND x.name=a.name AND x.version=a.version)
		   + (SELECT count(*) FROM build_items i JOIN builds b ON b.id=i.build_id WHERE i.eco=a.eco AND i.name=a.name AND i.version=a.version AND b.created_at>?)
		FROM artifacts a WHERE a.evicted_at=0 ORDER BY a.eco, a.name`, lookback)
	if err != nil {
		return nil, err
	}
	type stored struct {
		cleanupFile
		firstSeen time.Time
		protected bool
		unstable  bool
	}
	var all []stored
	newest := map[string]map[string]time.Time{}
	for rows.Next() {
		var f stored
		var size, first, last, uses int64
		var declared string
		if err := rows.Scan(&f.Eco, &f.Name, &f.Version, &f.File, &size, &first, &declared, &last, &uses); err != nil {
			rows.Close()
			return nil, err
		}
		f.Size, f.firstSeen, f.protected = size, time.Unix(first, 0), uses > 0
		f.unstable = strings.HasPrefix(declared, "ref-")
		f.Delivered = last > 0
		if f.Delivered {
			f.LastUsed = time.Unix(last, 0)
		}
		key := f.Eco + "\x00" + f.Name
		if newest[key] == nil {
			newest[key] = map[string]time.Time{}
		}
		if f.firstSeen.After(newest[key][f.Version]) {
			newest[key][f.Version] = f.firstSeen
		}
		all = append(all, f)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	kept := map[string]bool{}
	for key, versions := range newest {
		list := make([]string, 0, len(versions))
		for v := range versions {
			list = append(list, v)
		}
		sort.Slice(list, func(i, j int) bool {
			if !versions[list[i]].Equal(versions[list[j]]) {
				return versions[list[i]].After(versions[list[j]])
			}
			return list[i] > list[j]
		})
		for i := 0; i < min(p.KeepNewest, len(list)); i++ {
			kept[key+"\x00"+list[i]] = true
		}
	}
	var candidates []stored // what a size limit can still remove
	var total int64
	for _, f := range all {
		plan.StoredFiles++
		plan.StoredBytes += f.Size
		total += f.Size
		switch {
		case f.unstable:
			plan.UnstableFiles++
			continue
		case f.protected:
			plan.ProtectedFiles++
			plan.ProtectedBytes += f.Size
			continue
		}
		// Stored, but no client ever received it, such as a file only fetched to compare or inspect.
		if !f.Delivered && p.UndeliveredDays > 0 && now.Sub(f.firstSeen) > time.Duration(p.UndeliveredDays)*24*time.Hour {
			f.Reason = fmt.Sprintf("No client received it, and it's been stored over %d days", p.UndeliveredDays)
			plan.Remove = append(plan.Remove, f.cleanupFile)
			plan.RemoveBytes += f.Size
			total -= f.Size
			continue
		}
		if kept[f.Eco+"\x00"+f.Name+"\x00"+f.Version] {
			continue
		}
		lastUse := f.LastUsed
		if !f.Delivered {
			lastUse = f.firstSeen
		}
		if p.UnusedDays > 0 && f.Delivered && now.Sub(lastUse) > time.Duration(p.UnusedDays)*24*time.Hour {
			f.Reason = fmt.Sprintf("Not downloaded for over %d days", p.UnusedDays)
			plan.Remove = append(plan.Remove, f.cleanupFile)
			plan.RemoveBytes += f.Size
			total -= f.Size
			continue
		}
		f.LastUsed = lastUse
		candidates = append(candidates, f)
	}
	if limit := int64(p.MaxGB) << 30; p.MaxGB > 0 && total > limit {
		sort.Slice(candidates, func(i, j int) bool { return candidates[i].LastUsed.Before(candidates[j].LastUsed) })
		for _, f := range candidates {
			if total <= limit {
				break
			}
			f.Reason = fmt.Sprintf("Least recently used, and storage is over %d GB", p.MaxGB)
			plan.Remove = append(plan.Remove, f.cleanupFile)
			plan.RemoveBytes += f.Size
			total -= f.Size
		}
	}
	slices.SortStableFunc(plan.Remove, func(a, b cleanupFile) int { return cmp.Compare(b.Size, a.Size) })
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM private_files`).Scan(&plan.PrivateFiles); err != nil {
		return nil, err
	}
	if p.BuildDays > 0 {
		if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM builds WHERE created_at<?`, now.Add(-time.Duration(p.BuildDays)*24*time.Hour).Unix()).Scan(&plan.Builds); err != nil {
			return nil, err
		}
	}
	return plan, nil
}

// runCleanup applies a policy. Files are marked first, then the existing collector removes whatever
// nothing refers to, so a file two records share is only deleted once neither needs it.
func (s *Server) runCleanup(ctx context.Context, p cleanupPolicy, actor string) (*cleanupPlan, error) {
	plan, err := s.planCleanup(ctx, p)
	if err != nil {
		return nil, err
	}
	now := s.now().Unix()
	for _, f := range plan.Remove {
		if _, err := s.db.ExecContext(ctx, `UPDATE artifacts SET evicted_at=? WHERE eco=? AND name=? AND file=?`, now, f.Eco, f.Name, f.File); err != nil {
			return nil, err
		}
	}
	if p.BuildDays > 0 && plan.Builds > 0 {
		cutoff := s.now().Add(-time.Duration(p.BuildDays) * 24 * time.Hour).Unix()
		if _, err := s.db.ExecContext(ctx, `DELETE FROM build_items WHERE build_id IN (SELECT id FROM builds WHERE created_at<?)`, cutoff); err != nil {
			return nil, err
		}
		if _, err := s.db.ExecContext(ctx, `DELETE FROM builds WHERE created_at<?`, cutoff); err != nil {
			return nil, err
		}
	}
	if _, err := s.gc(ctx); err != nil {
		return nil, err
	}
	if len(plan.Remove) > 0 || plan.Builds > 0 {
		s.logEvent(ctx, event{Actor: actor, Action: "setting", Rule: "cleanup", Detail: fmt.Sprintf("storage cleanup removed %s (%s) and %s", plural(len(plan.Remove), "file"), humanBytes(plan.RemoveBytes), plural(plan.Builds, "build record"))})
	}
	return plan, nil
}

// refetch brings back a file whose copy has been removed. It has to match the hash first seen, except
// a Composer archive with no published hash in firewall mode, where no copy pins its bytes: the commit
// it's built from is still checked by the caller, but GitHub's archives can differ byte for byte.
func (s *Server) refetch(ctx context.Context, a artifactReq, sum string) (string, error) {
	if s.cfg.Firewall {
		// A burst of installs shares one download while the short-lived copy is still here.
		if rc, _, err := s.store.Open(ctx, sum); err == nil {
			rc.Close()
			return sum, nil
		}
	}
	if !s.cfg.Firewall || !strings.HasPrefix(a.Declared, "ref-") {
		a.Repin = sum
	}
	return s.download(ctx, a)
}

// enterFirewallMode lets go of the files already stored. It refuses to start while private packages
// exist, because this copy is the only one.
func (s *Server) enterFirewallMode(ctx context.Context) error {
	var private int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM private_files`).Scan(&private); err != nil {
		return err
	}
	if private > 0 {
		return fmt.Errorf("firewall mode keeps no files, and this server hosts %s that exist nowhere else. Move them to your own registry first, or leave PRATIQUE_MODE unset", plural(private, "private file"))
	}
	_, err := s.db.ExecContext(ctx, `UPDATE artifacts SET evicted_at=? WHERE evicted_at=0`, s.now().Unix())
	return err
}

// sweepFirewallFiles removes short-lived copies. Each server has its own, so this isn't a leased job.
func (s *Server) sweepFirewallFiles(ctx context.Context) {
	t := time.NewTicker(firewallSweep)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := s.gc(ctx); err != nil {
				slog.Warn("removing short-lived files failed", "err", err)
			}
		}
	}
}

// cleanupJob runs daily, and does nothing until someone turns it on.
func (s *Server) cleanupJob(ctx context.Context) error {
	p, err := s.cleanupPolicy(ctx)
	if err != nil || !p.Enabled {
		return err
	}
	plan, err := s.runCleanup(ctx, p, "system")
	if err == nil && len(plan.Remove) > 0 {
		slog.Info("storage cleanup finished", "files", len(plan.Remove), "bytes", plan.RemoveBytes)
	}
	return err
}

// --- The page

func cleanupFromForm(get func(string) string, p cleanupPolicy) (cleanupPolicy, string) {
	number := func(name string, dst *int) string {
		v := strings.TrimSpace(get(name))
		if v == "" {
			return ""
		}
		n, err := strconv.Atoi(v)
		if err != nil {
			return "Enter whole numbers only."
		}
		*dst = n
		return ""
	}
	for _, f := range []struct {
		name string
		dst  *int
	}{{"unused_days", &p.UnusedDays}, {"keep_newest", &p.KeepNewest}, {"undelivered_days", &p.UndeliveredDays}, {"max_gb", &p.MaxGB}, {"build_days", &p.BuildDays}} {
		if problem := number(f.name, f.dst); problem != "" {
			return p, problem
		}
	}
	return p, p.validate()
}

func (s *Server) uiStorage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	saved, err := s.cleanupPolicy(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	q := r.URL.Query()
	previewing := q.Has("preview")
	p := saved
	if previewing {
		var problem string
		if p, problem = cleanupFromForm(q.Get, saved); problem != "" {
			s.message(w, r, http.StatusBadRequest, "That preview isn't valid", problem)
			return
		}
	}
	plan, err := s.planCleanup(ctx, p)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	rows := plan.Remove
	if len(rows) > cleanupPreviewRows {
		rows = rows[:cleanupPreviewRows]
	}
	s.render(w, r, http.StatusOK, "storage", "Storage", map[string]any{
		"Policy": p, "Saved": saved, "Plan": plan, "Rows": rows, "RowLimit": cleanupPreviewRows, "Previewing": previewing, "RemoveCount": len(plan.Remove),
	})
}

func (s *Server) uiSaveCleanup(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if s.cfg.Managed != nil && s.cfg.Managed.Cleanup != nil {
		s.managedConflict(w, r)
		return
	}
	current, err := s.cleanupPolicy(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	p, problem := cleanupFromForm(r.PostFormValue, current)
	if problem != "" {
		s.message(w, r, http.StatusBadRequest, "That policy wasn't saved", problem)
		return
	}
	p.Enabled = r.PostFormValue("enabled") == "on"
	_, err = s.db.ExecContext(ctx, `INSERT INTO cleanup_policy (id, enabled, unused_days, keep_newest, undelivered_days, max_gb, build_days, actor, updated_at) VALUES (1,?,?,?,?,?,?,?,?)
		ON CONFLICT (id) DO UPDATE SET enabled=excluded.enabled, unused_days=excluded.unused_days, keep_newest=excluded.keep_newest, undelivered_days=excluded.undelivered_days, max_gb=excluded.max_gb, build_days=excluded.build_days, actor=excluded.actor, updated_at=excluded.updated_at`,
		boolInt(p.Enabled), p.UnusedDays, p.KeepNewest, p.UndeliveredDays, p.MaxGB, p.BuildDays, actorOf(r), s.now().Unix())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	state := "off"
	if p.Enabled {
		state = "on"
	}
	s.logEvent(ctx, event{Actor: actorOf(r), IP: s.clientIP(r), Action: "setting", Rule: "cleanup", Detail: fmt.Sprintf("storage cleanup is %s: unused %d days, keep %d newest, undelivered %d days, limit %d GB, build records %d days", state, p.UnusedDays, p.KeepNewest, p.UndeliveredDays, p.MaxGB, p.BuildDays)})
	noticeRedirect(w, r, "/storage", "cleanup-saved")
}

// uiRunCleanup applies the saved policy now, once. It works when the daily run is off, so someone can
// clean up once without leaving it on.
func (s *Server) uiRunCleanup(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, err := s.cleanupPolicy(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if _, err := s.runCleanup(ctx, p, actorOf(r)); err != nil {
		s.serverError(w, r, err)
		return
	}
	noticeRedirect(w, r, "/storage", "cleanup-ran")
}

// orphanGrace protects files that have been stored but not recorded yet.
const orphanGrace = time.Hour

// gc deletes stored files nothing refers to, and temp files left by interrupted requests. Cached
// packages stay unless a cleanup policy marks them removed, in cleanup.go.
func (s *Server) gc(ctx context.Context) (int, error) {
	used := map[string]bool{}
	for _, q := range []string{`SELECT sha256 FROM artifacts WHERE evicted_at=0`, `SELECT sha256 FROM private_files`} {
		rows, err := s.db.QueryContext(ctx, q)
		if err != nil {
			return 0, err
		}
		for rows.Next() {
			var sum string
			if err := rows.Scan(&sum); err != nil {
				rows.Close()
				return 0, err
			}
			used[sum] = true
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return 0, err
		}
	}
	grace := orphanGrace
	if s.cfg.Firewall {
		grace = firewallKeep
	}
	cutoff := s.now().Add(-grace)
	removed := 0
	var orphans []string
	err := s.store.List(ctx, func(sum string, modified time.Time) error {
		if !used[sum] && modified.Before(cutoff) {
			orphans = append(orphans, sum)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	for _, sum := range orphans {
		if err := s.store.Delete(ctx, sum); err != nil {
			return removed, fmt.Errorf("deleting %s: %w", sum, err)
		}
		removed++
	}
	entries, err := os.ReadDir(s.scratch)
	if err != nil {
		return removed, err
	}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), "incoming-") {
			continue
		}
		info, err := e.Info()
		if err == nil && info.ModTime().Before(cutoff) {
			if err := os.Remove(filepath.Join(s.scratch, e.Name())); err != nil {
				slog.Warn("could not remove a temp file", "name", e.Name(), "err", err)
			}
		}
	}
	return removed, nil
}
