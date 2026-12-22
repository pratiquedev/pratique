package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pratiquedev/pratique/internal/database"
)

const maxAuditBytes = 64 << 20

// npmAudit forwards npm's bulk advisory request upstream. Private names are removed first, so the
// names of internal packages never leave the building.
func (s *Server) npmAudit(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var src io.Reader = http.MaxBytesReader(w, r.Body, maxAuditBytes)
	if r.Header.Get("Content-Encoding") == "gzip" {
		zr, err := gzip.NewReader(src)
		if err != nil {
			http.Error(w, "pratique: invalid gzip body", http.StatusBadRequest)
			return
		}
		defer zr.Close()
		src = io.LimitReader(zr, maxAuditBytes)
	}
	var pkgs map[string]json.RawMessage
	if err := json.NewDecoder(src).Decode(&pkgs); err != nil {
		http.Error(w, "pratique: invalid audit request", http.StatusBadRequest)
		return
	}
	// One query for every published name, rather than one per package in the lockfile.
	published := map[string]bool{}
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT name FROM private_files WHERE eco='npm'`)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			s.unavailable(w, err)
			return
		}
		published[name] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		s.unavailable(w, err)
		return
	}
	for name := range pkgs {
		if published[name] || s.reserved(name) {
			delete(pkgs, name)
		}
	}
	body, err := json.Marshal(pkgs)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.conf().NPMUpstream+"/-/npm/v1/security/advisories/bulk", bytes.NewReader(body))
	if err != nil {
		s.unavailable(w, err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "pratique/0.2")
	resp, err := s.http.Do(req)
	if err != nil {
		slog.Warn("npm audit upstream failed", "err", err)
		http.Error(w, "pratique: the upstream audit service is unavailable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.StatusCode)
	if _, err := io.Copy(w, io.LimitReader(resp.Body, maxAuditBytes)); err != nil {
		slog.Warn("npm audit response interrupted", "err", err)
	}
}

// notify sends an alert without blocking the request that raised it.
// ponytail: retries live in memory, so an alert can be lost on restart. The incident itself is
// stored, so nothing is lost from the UI. Add an outbox table if missed alerts become a problem.
var chatEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

func (s *Server) notify(title, body string) {
	if s.conf().WebhookURL == "" {
		return
	}
	go func() {
		// Chat apps treat <...> as links and mentions, and these messages can quote package names and requests.
		payload := map[string]string{"text": chatEscaper.Replace(title + "\n" + body)}
		if u, err := url.Parse(s.conf().WebhookURL); err == nil && u.Host != "hooks.slack.com" {
			payload["title"], payload["body"] = title, body
		}
		b, err := json.Marshal(payload)
		if err != nil {
			slog.Error("webhook encoding failed", "err", err)
			return
		}
		for attempt := range 3 {
			if attempt > 0 {
				time.Sleep(time.Duration(attempt) * 5 * time.Second)
			}
			resp, err := s.plain.Post(s.conf().WebhookURL, "application/json", bytes.NewReader(b))
			if err == nil {
				resp.Body.Close()
				if resp.StatusCode < 300 {
					return
				}
				err = fmt.Errorf("webhook returned %d", resp.StatusCode)
			}
			// The URL often contains a secret, so only the error's kind is logged.
			var uerr *url.Error
			if errors.As(err, &uerr) {
				err = uerr.Err
			}
			slog.Warn("webhook delivery failed", "attempt", attempt+1, "err", err)
		}
	}()
}

// handleReady checks what package traffic depends on. Upstreams are excluded on purpose: a
// registry outage shouldn't restart this server, which can still serve its cached files.
const (
	readyTimeout = 3 * time.Second
	storageOKFor = 30 * time.Second
)

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	if s.draining.Load() {
		http.Error(w, "shutting down", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), readyTimeout)
	defer cancel()
	if err := s.db.PingContext(ctx); err != nil {
		slog.Error("readiness: database", "err", err)
		http.Error(w, "database unavailable", http.StatusServiceUnavailable)
		return
	}
	// Every replica shares the storage, so one failed call would take them all out together. Storage
	// that answered in the last storageOKFor is taken as working: an outage shows once it lasts.
	if now := s.now(); now.Sub(time.Unix(0, s.storageOK.Load())) >= storageOKFor {
		if err := s.store.Ready(ctx); err != nil {
			slog.Error("readiness: storage", "err", err)
			http.Error(w, "storage unavailable", http.StatusServiceUnavailable)
			return
		}
		s.storageOK.Store(now.UnixNano())
	}
	fmt.Fprintln(w, "ready")
}

// handleMetrics writes Prometheus text format. It stays off until a token is configured.
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	if !tokenEqual(requestToken(r), s.conf().MetricsToken) {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	var b strings.Builder
	gauge := func(name, help string, value float64) {
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s gauge\n%s %g\n", name, help, name, name, value)
	}
	scalar := func(q string) float64 {
		var v float64
		if err := s.db.QueryRowContext(ctx, q).Scan(&v); err != nil {
			slog.Error("metrics query failed", "err", err)
		}
		return v
	}
	b.WriteString("# HELP pratique_events_total Audit events by action.\n# TYPE pratique_events_total counter\n")
	rows, err := s.db.QueryContext(ctx, `SELECT action, count(*) FROM events GROUP BY action ORDER BY action`)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	defer rows.Close()
	for rows.Next() {
		var action string
		var n int64
		if err := rows.Scan(&action, &n); err != nil {
			s.unavailable(w, err)
			return
		}
		fmt.Fprintf(&b, "pratique_events_total{action=%q} %d\n", action, n)
	}
	fmt.Fprintf(&b, "# HELP pratique_audit_write_failures_total Events this instance couldn't write to the audit log since it started.\n# TYPE pratique_audit_write_failures_total counter\npratique_audit_write_failures_total %d\n", s.auditFailures.Load())
	gauge("pratique_incidents_open", "Incidents waiting for review.", scalar(`SELECT count(*) FROM incidents WHERE resolved_at IS NULL`))
	gauge("pratique_requests_pending", "Exception requests waiting for a decision.", scalar(`SELECT count(*) FROM requests WHERE status='pending'`))
	gauge("pratique_artifacts", "Cached upstream files.", scalar(`SELECT count(*) FROM artifacts WHERE evicted_at=0`))
	gauge("pratique_artifact_bytes", "Size of cached upstream files.", scalar(`SELECT coalesce(sum(size),0) FROM artifacts WHERE evicted_at=0`))
	gauge("pratique_private_files", "Published private files.", scalar(`SELECT count(*) FROM private_files`))
	gauge("pratique_feed_last_sync_timestamp_seconds", "When the threat feed last synced.", scalar(`SELECT coalesce(max(synced_at),0) FROM feed_cursor`))
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	io.WriteString(w, b.String())
}

// runBackup makes a consistent copy while the server runs: VACUUM INTO for the database, then any
// blobs not already in the destination. Blobs are immutable, so repeat runs copy only what's new.
func runBackup(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: pratique backup DIR")
	}
	if os.Getenv("PRATIQUE_DATABASE_URL") != "" {
		return errors.New("this server uses Postgres, so back up with pg_dump. See docs/OPERATIONS.md")
	}
	src := env("PRATIQUE_DATA", "./data")
	dst := args[0]
	if err := os.MkdirAll(filepath.Join(dst, "blobs"), 0o700); err != nil {
		return err
	}
	dbPath := filepath.Join(dst, "pratique.db")
	tmp := dbPath + ".new"
	os.Remove(tmp)
	db, err := database.OpenSQLite(filepath.Join(src, "pratique.db"))
	if err != nil {
		return err
	}
	defer db.Close()
	if _, err := db.Exec(`VACUUM INTO ?`, tmp); err != nil {
		return fmt.Errorf("copying database: %w", err)
	}
	if err := os.Rename(tmp, dbPath); err != nil {
		return err
	}
	// The key decrypts the secrets saved in the UI, so a backup without it would lose them.
	if err := copyFile(filepath.Join(src, secretsKeyFile), filepath.Join(dst, secretsKeyFile)); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("copying the secrets key: %w", err)
	}
	copied, err := copyNewBlobs(filepath.Join(src, "blobs"), filepath.Join(dst, "blobs"))
	if err != nil {
		return fmt.Errorf("copying blobs: %w", err)
	}
	fmt.Printf("Backed up the database and %d new files to %s\n", copied, dst)
	return nil
}

func copyFile(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
		return err
	}
	out, err := os.CreateTemp(filepath.Dir(to), "incoming-*")
	if err != nil {
		return err
	}
	defer os.Remove(out.Name())
	defer out.Close()
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Rename(out.Name(), to)
}

// runGC removes stored files nothing refers to. The server also does this daily.
func runGC(configPath string) error {
	managed, err := loadConfigFile(configPath)
	if err != nil {
		return err
	}
	cfg, err := configFromEnv()
	if err != nil {
		return err
	}
	cfg.Managed = managed
	s, err := newServer(cfg)
	if err != nil {
		return err
	}
	defer s.db.Close()
	n, err := s.gc(context.Background())
	if err != nil {
		return err
	}
	fmt.Printf("Removed %d unreferenced files\n", n)
	return nil
}

// runHealthcheck is for container images with no shell or curl.
func runHealthcheck(configPath string) error {
	if _, err := loadConfigFile(configPath); err != nil {
		return err
	}
	host, port, err := net.SplitHostPort(env("PRATIQUE_LISTEN", "127.0.0.1:8484"))
	if err != nil {
		return err
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	scheme, client := "http://", http.DefaultClient
	if os.Getenv("PRATIQUE_TLS_CERT") != "" {
		// It's only asking this machine whether the server is up, and the name won't match a loopback address.
		scheme = "https://"
		client = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+net.JoinHostPort(host, port)+"/readyz", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("readiness returned %d", resp.StatusCode)
	}
	return nil
}
