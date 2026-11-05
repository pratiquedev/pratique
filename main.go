// Pratique is a self-hosted package proxy that decides what enters from public registries.
package main

import (
	"context"
	"crypto/rand"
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
	"sync"
	"syscall"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

type Config struct {
	Listen         string
	PublicURL      string
	DataDir        string
	Quarantine     time.Duration // default; registry and package rules live in the database
	Reserved       []string
	ClientTokens   map[string]string // CI identities from the environment: name -> token
	AllowAnonymous bool              // only ever true on loopback with no configured client tokens
	AdminToken     string            // break-glass and automation; empty disables it
	TrustProxy     bool

	OIDCIssuer       string
	OIDCClientID     string
	OIDCClientSecret string
	OIDCTrustEmail   bool     // for providers such as Entra ID that omit email_verified
	Admins           []string // emails with the admin role
	Allowed          []string // emails or @domains that may sign in

	WebhookURL   string
	MetricsToken string

	NPMUpstream       string
	PyPIUpstream      string
	PyPIFiles         string
	OSVURL            string
	OSVFeedURL        string
	PackagistURL      string
	PackagistAPI      string
	ComposerDistHosts []string // HTTPS hosts Composer archives may come from
}

type Server struct {
	cfg     Config
	db      *sql.DB
	blobs   string
	http    *http.Client
	plain   *http.Client // webhooks and the identity provider, which pick their own hosts
	now     func() time.Time
	ui      *uiT
	limiter loginLimiter

	oidcMu       sync.Mutex
	oidcProvider *oidc.Provider
}

func csvList(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func configFromEnv() (Config, error) {
	c := Config{
		Listen:            env("PRATIQUE_LISTEN", "127.0.0.1:8484"),
		DataDir:           env("PRATIQUE_DATA", "./data"),
		AdminToken:        os.Getenv("PRATIQUE_ADMIN_TOKEN"),
		ClientTokens:      map[string]string{},
		Reserved:          csvList(os.Getenv("PRATIQUE_RESERVED")),
		TrustProxy:        os.Getenv("PRATIQUE_TRUST_PROXY") == "true",
		OIDCIssuer:        os.Getenv("PRATIQUE_OIDC_ISSUER"),
		OIDCClientID:      os.Getenv("PRATIQUE_OIDC_CLIENT_ID"),
		OIDCClientSecret:  os.Getenv("PRATIQUE_OIDC_CLIENT_SECRET"),
		OIDCTrustEmail:    os.Getenv("PRATIQUE_OIDC_TRUST_EMAIL") == "true",
		Admins:            csvList(strings.ToLower(os.Getenv("PRATIQUE_ADMINS"))),
		Allowed:           csvList(strings.ToLower(os.Getenv("PRATIQUE_OIDC_ALLOWED"))),
		WebhookURL:        os.Getenv("PRATIQUE_WEBHOOK_URL"),
		MetricsToken:      os.Getenv("PRATIQUE_METRICS_TOKEN"),
		NPMUpstream:       env("PRATIQUE_NPM_UPSTREAM", "https://registry.npmjs.org"),
		PyPIUpstream:      env("PRATIQUE_PYPI_UPSTREAM", "https://pypi.org"),
		PyPIFiles:         env("PRATIQUE_PYPI_FILES", "https://files.pythonhosted.org"),
		OSVURL:            env("PRATIQUE_OSV_URL", "https://api.osv.dev"),
		OSVFeedURL:        env("PRATIQUE_OSV_FEED_URL", "https://osv-vulnerabilities.storage.googleapis.com"),
		PackagistURL:      env("PRATIQUE_PACKAGIST_URL", "https://repo.packagist.org"),
		PackagistAPI:      env("PRATIQUE_PACKAGIST_API", "https://packagist.org"),
		ComposerDistHosts: csvList(env("PRATIQUE_COMPOSER_DIST_HOSTS", "codeload.github.com,api.github.com,gitlab.com,bitbucket.org")),
	}

	var err error
	if c.Quarantine, err = time.ParseDuration(env("PRATIQUE_QUARANTINE", "168h")); err != nil || c.Quarantine < 0 || c.Quarantine > maxQuarantine {
		return c, fmt.Errorf("PRATIQUE_QUARANTINE must be a duration from 0h to %s", maxQuarantine)
	}
	for _, p := range csvList(os.Getenv("PRATIQUE_CLIENT_TOKENS")) {
		name, tok, ok := strings.Cut(p, ":")
		if !ok || name == "" || len(tok) < 16 {
			return c, errors.New("PRATIQUE_CLIENT_TOKENS entries must be name:token, with a token of at least 16 characters")
		}
		c.ClientTokens[name] = tok
	}
	if c.AdminToken != "" && len(c.AdminToken) < 16 {
		return c, errors.New("PRATIQUE_ADMIN_TOKEN must be at least 16 characters")
	}
	if c.OIDCIssuer != "" {
		if c.OIDCClientID == "" || c.OIDCClientSecret == "" {
			return c, errors.New("PRATIQUE_OIDC_ISSUER also needs PRATIQUE_OIDC_CLIENT_ID and PRATIQUE_OIDC_CLIENT_SECRET")
		}
		// Without this, anyone with an account at a public provider could sign in.
		if len(c.Allowed) == 0 {
			return c, errors.New("PRATIQUE_OIDC_ISSUER also needs PRATIQUE_OIDC_ALLOWED, such as @example.com")
		}
	}

	host, _, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return c, fmt.Errorf("PRATIQUE_LISTEN: %w", err)
	}
	ip := net.ParseIP(host)
	loopback := host == "localhost" || (ip != nil && ip.IsLoopback())
	c.AllowAnonymous = loopback && len(c.ClientTokens) == 0

	c.PublicURL = strings.TrimRight(os.Getenv("PRATIQUE_PUBLIC_URL"), "/")
	if c.PublicURL == "" {
		if !loopback {
			return c, errors.New("PRATIQUE_PUBLIC_URL is required on a non-loopback address, because clients download from it")
		}
		c.PublicURL = "http://" + c.Listen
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
	s := &Server{cfg: cfg, db: db, blobs: blobs, now: time.Now, ui: ui, plain: &http.Client{Timeout: 15 * time.Second}}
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
	mux.HandleFunc("GET /readyz", s.handleReady)
	mux.HandleFunc("GET /metrics", s.handleMetrics)
	mux.Handle("/npm/", s.clientAuth(http.HandlerFunc(s.handleNPM)))
	mux.Handle("/pypi/", s.clientAuth(http.HandlerFunc(s.handlePyPI)))
	mux.Handle("/composer/", s.clientAuth(http.HandlerFunc(s.handleComposer)))
	cop := http.NewCrossOriginProtection()
	if s.cfg.PublicURL != "" {
		if err := cop.AddTrustedOrigin(s.cfg.PublicURL); err != nil {
			slog.Warn("PRATIQUE_PUBLIC_URL is not a valid origin", "err", err)
		}
	}
	mux.Handle("/", cop.Handler(s.uiRoutes()))
	return mux
}

// clientIP returns the caller's address. Behind a proxy the right-most forwarded address is the
// only one the proxy itself vouches for; earlier entries are supplied by the client.
func (s *Server) clientIP(r *http.Request) string {
	if s.cfg.TrustProxy {
		if f := r.Header.Get("X-Forwarded-For"); f != "" {
			parts := strings.Split(f, ",")
			return strings.TrimSpace(parts[len(parts)-1])
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func main() {
	var err error
	cmd := "serve"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	switch cmd {
	case "serve":
		err = run()
	case "lockcheck":
		err = runLockcheck(os.Args[2:])
	case "backup":
		err = runBackup(os.Args[2:])
	case "healthcheck":
		err = runHealthcheck()
	default:
		fmt.Fprintln(os.Stderr, "usage: pratique [serve | lockcheck --registry URL [path...] | backup DIR | healthcheck]")
		os.Exit(2)
	}
	if err != nil {
		slog.Error("pratique "+cmd+" failed", "err", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := configFromEnv()
	if err != nil {
		return err
	}
	if cfg.AdminToken == "" && cfg.OIDCIssuer == "" {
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
	go s.feedLoop(ctx)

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
	slog.Info("pratique listening", "url", cfg.PublicURL, "quarantine", cfg.Quarantine.String(), "sso", cfg.OIDCIssuer != "")
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
