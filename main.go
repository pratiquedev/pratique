// Pratique is a self-hosted package proxy that decides what enters from public registries.
package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type Config struct {
	Listen       string
	PublicURL    string
	DataDir      string
	Quarantine   time.Duration
	Reserved     []string
	ClientTokens map[string]string // actor name -> token
	AdminToken   string

	NPMUpstream  string
	PyPIUpstream string
	PyPIFiles    string
	OSVURL       string
}

type Server struct {
	cfg   Config
	db    *sql.DB
	blobs string
	http  *http.Client
	now   func() time.Time
	ui    *uiT
}

func configFromEnv() (Config, error) {
	c := Config{
		Listen:       env("PRATIQUE_LISTEN", "127.0.0.1:8484"),
		DataDir:      env("PRATIQUE_DATA", "./data"),
		AdminToken:   os.Getenv("PRATIQUE_ADMIN_TOKEN"),
		ClientTokens: map[string]string{},
		NPMUpstream:  env("PRATIQUE_NPM_UPSTREAM", "https://registry.npmjs.org"),
		PyPIUpstream: env("PRATIQUE_PYPI_UPSTREAM", "https://pypi.org"),
		PyPIFiles:    env("PRATIQUE_PYPI_FILES", "https://files.pythonhosted.org"),
		OSVURL:       env("PRATIQUE_OSV_URL", "https://api.osv.dev"),
	}
	c.PublicURL = strings.TrimRight(env("PRATIQUE_PUBLIC_URL", "http://"+c.Listen), "/")

	var err error
	if c.Quarantine, err = time.ParseDuration(env("PRATIQUE_QUARANTINE", "168h")); err != nil || c.Quarantine < 0 {
		return c, fmt.Errorf("PRATIQUE_QUARANTINE must be a duration such as 168h")
	}
	for _, p := range strings.Split(os.Getenv("PRATIQUE_RESERVED"), ",") {
		if p = strings.TrimSpace(p); p != "" {
			c.Reserved = append(c.Reserved, p)
		}
	}
	for _, p := range strings.Split(os.Getenv("PRATIQUE_CLIENT_TOKENS"), ",") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		name, tok, ok := strings.Cut(p, ":")
		if !ok || name == "" || len(tok) < 16 {
			return c, fmt.Errorf("PRATIQUE_CLIENT_TOKENS entries must be name:token, with a token of at least 16 characters")
		}
		c.ClientTokens[name] = tok
	}

	host, _, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return c, fmt.Errorf("PRATIQUE_LISTEN: %w", err)
	}
	ip := net.ParseIP(host)
	loopback := host == "localhost" || (ip != nil && ip.IsLoopback())
	if !loopback && len(c.ClientTokens) == 0 {
		return c, errors.New("refusing to listen on a non-loopback address without PRATIQUE_CLIENT_TOKENS")
	}
	return c, nil
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func newServer(cfg Config) (*Server, error) {
	blobs := filepath.Join(cfg.DataDir, "blobs")
	if err := os.MkdirAll(blobs, 0o700); err != nil {
		return nil, err
	}
	db, err := openDB(filepath.Join(cfg.DataDir, "pratique.db"))
	if err != nil {
		return nil, err
	}
	ui, err := newUI()
	if err != nil {
		return nil, err
	}
	s := &Server{cfg: cfg, db: db, blobs: blobs, now: time.Now, ui: ui}
	s.http = &http.Client{
		Timeout: 10 * time.Minute,
		// Metadata must not be able to walk Pratique to arbitrary hosts through a redirect.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if !s.upstreamAllowed(req.URL.String()) && !strings.HasPrefix(req.URL.String(), cfg.OSVURL+"/") {
				return fmt.Errorf("redirect to disallowed host %s", req.URL.Host)
			}
			return nil
		},
	}
	return s, nil
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	mux.Handle("/npm/", s.clientAuth(http.HandlerFunc(s.handleNPM)))
	mux.Handle("/pypi/", s.clientAuth(http.HandlerFunc(s.handlePyPI)))
	mux.Handle("/", s.adminAuth(new(http.CrossOriginProtection).Handler(s.uiRoutes())))
	return mux
}

// clientAuth identifies the caller. With no tokens configured, which main only allows on
// loopback, callers are anonymous.
func (s *Server) clientAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(s.cfg.ClientTokens) == 0 {
			next.ServeHTTP(w, withActor(r, "anonymous"))
			return
		}
		tok := requestToken(r)
		for name, want := range s.cfg.ClientTokens {
			if subtle.ConstantTimeCompare([]byte(tok), []byte(want)) == 1 {
				next.ServeHTTP(w, withActor(r, name))
				return
			}
		}
		w.Header().Set("WWW-Authenticate", `Basic realm="pratique"`)
		http.Error(w, "pratique: a valid client token is required", http.StatusUnauthorized)
	})
}

func (s *Server) adminAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(requestToken(r)), []byte(s.cfg.AdminToken)) != 1 {
			w.Header().Set("WWW-Authenticate", `Basic realm="pratique admin", charset="UTF-8"`)
			http.Error(w, "Enter any username and the admin token as the password.", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, withActor(r, "admin"))
	})
}

// requestToken reads a bearer token (npm) or a Basic password (pip, uv, browsers).
func requestToken(r *http.Request) string {
	if _, pw, ok := r.BasicAuth(); ok {
		return pw
	}
	if t, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		return t
	}
	return ""
}

type actorKey struct{}

func withActor(r *http.Request, name string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), actorKey{}, name))
}

func actorOf(r *http.Request) string {
	a, _ := r.Context().Value(actorKey{}).(string)
	return a
}

func main() {
	if err := run(); err != nil {
		slog.Error("pratique stopped", "err", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := configFromEnv()
	if err != nil {
		return err
	}
	if cfg.AdminToken == "" {
		b := make([]byte, 24)
		if _, err := rand.Read(b); err != nil {
			return err
		}
		cfg.AdminToken = hex.EncodeToString(b)
		fmt.Fprintf(os.Stderr, "\nGenerated admin token for this run (set PRATIQUE_ADMIN_TOKEN to keep one):\n  %s\n\n", cfg.AdminToken)
	}
	s, err := newServer(cfg)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go s.recheckLoop(ctx)

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           s.routes(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		srv.Shutdown(shutdown)
	}()
	slog.Info("pratique listening", "url", cfg.PublicURL, "quarantine", cfg.Quarantine.String())
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
