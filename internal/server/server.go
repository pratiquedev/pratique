// Package server is Pratique: a self-hosted package proxy that decides what enters from public registries.
package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/pratiquedev/pratique/internal/version"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/pratiquedev/pratique/internal/blobstore"
	"github.com/pratiquedev/pratique/internal/database"
	"github.com/pratiquedev/pratique/internal/tlsreload"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/sync/singleflight"
)

type Config struct {
	Listen          string
	PublicURL       string
	TLSCert, TLSKey string
	Firewall        bool // decide and deliver, but keep no package files
	DataDir         string
	ClientsDir      string        // pratique-connect builds served at /connect/download
	DrainDelay      time.Duration // how long /readyz fails before the server stops, so a load balancer notices
	Quarantine      time.Duration // default; registry and package rules live in the database
	Reserved        []string
	ClientTokens    map[string]string // CI identities from the environment: name -> token
	AllowAnonymous  bool              // only ever true on loopback with no configured client tokens
	AdminToken      string            // break-glass and automation; empty disables it
	ClaimNeedsTeam  bool              // someone with no team can't claim a new project or build name
	TrustProxy      bool

	OIDCIssuer                                                                                     string
	OIDCClientID                                                                                   string
	OIDCClientSecret                                                                               string
	OIDCTrustEmail                                                                                 bool   // for providers such as Entra ID that omit email_verified
	SAMLMetadata                                                                                   string // a URL or file holding the identity provider's metadata
	SAMLEntityID                                                                                   string
	LDAPURL, LDAPBindDN, LDAPBindPassword, LDAPUserBase, LDAPUserFilter, LDAPEmailAttr, LDAPCAFile string
	SCIMToken                                                                                      string
	SCIMRequired                                                                                   bool     // sign-in needs someone SCIM has provisioned
	AdminGroups                                                                                    []string // groups from SAML, LDAP or SCIM that make someone an admin
	Admins                                                                                         []string // emails with the admin role
	Allowed                                                                                        []string // emails or @domains that may sign in

	WebhookURL   string
	MetricsToken string
	SecretsKey   string // encrypts secrets saved in the UI; without it, SQLite keeps a key file in DataDir

	AuditKey   ed25519.PrivateKey
	EventsDays int              // audit events older than this are removed; 0 keeps them forever
	Managed    *managedSettings // policy from the config file, if there is one

	DatabaseURL string // Postgres, for running more than one instance
	S3Bucket    string
	S3Endpoint  string
	S3Region    string
	S3Prefix    string
	S3AccessKey string
	S3SecretKey string
	S3Insecure  bool

	NPMUpstream       string
	PyPIUpstream      string
	PyPIFiles         string
	OSVURL            string
	OSVFeedURL        string
	PackagistURL      string
	GoProxy           string
	GoSumDB           string
	PackagistAPI      string
	ComposerDistHosts []string // HTTPS hosts Composer archives may come from

	MavenUpstream         string
	GradlePluginsUpstream string // asked only for artifacts Maven Central doesn't have
	NuGetUpstream         string // a NuGet V3 service index

	TerraformUpstream      string   // a Terraform registry that also has the v2 API, for dates
	OpenTofuUpstream       string   // an OpenTofu registry, whose version lists say when a version was discovered
	TerraformDownloadHosts []string // HTTPS hosts provider files may come from

	HelmRepos         []string // classic chart repositories, each name=https://address
	HelmRegistries    []string // OCI registries charts may come from
	HelmDownloadHosts []string // HTTPS hosts chart files and registry tokens may come from
	ModuleCommitAge   bool     // a module version is as old as its commit's merge on GitHub
	GitHubToken       string   // optional, for GitHub's higher rate limit
}

type Server struct {
	cfg               Config
	db                *database.DB
	store             blobstore.Store
	scratch           string // local temp files, on the same filesystem as a local store
	http              *http.Client
	plain             *http.Client // webhooks and the identity provider, which pick their own hosts
	metaFlight        singleflight.Group
	samlSP            samlState
	goSumOnce         sync.Once
	goSum             *goSumDB
	goSumLookup       func(path, version string) (string, string, error) // replaced in tests
	blockedFlight     singleflight.Group
	blockedSnap       atomic.Pointer[blockedSnapshot]
	blockedMaxAge     time.Duration // how long the blocked list is reused; 0 always works it out
	blockedDirty      atomic.Bool   // a refusal or hold was logged since the blocked list was worked out
	draining          atomic.Bool   // shutting down: /readyz fails so a load balancer stops sending requests
	storageOK         atomic.Int64  // when /readyz last found the storage working, in Unix nanoseconds
	auditFailures     atomic.Int64  // events that weren't written to the audit log
	provenanceQueued  sync.Map      // releases already asked about, to spare the database
	sigstore          sigstoreVerifier
	verifyAttestation func(bundle []byte, algorithm string, digest []byte) (buildIdentity, error) // replaced in tests
	npmDocs           npmDocCache
	nuget             nugetService
	githubArchives    string       // where a Terraform module's commit is downloaded from; replaced in tests
	ociScheme         string       // https, except in tests
	helmIndexes       sync.Map     // repository -> its parsed index
	githubAPI         string       // replaced in tests
	githubLimited     atomic.Int64 // until when GitHub's API isn't asked
	watching          sync.Map     // modules whose commits are being recorded
	linkKey           []byte       // signs download links
	now               func() time.Time
	ui                *uiT
	limiter           loginLimiter
	holder            string // identifies this instance for leases

	oidcMu       sync.Mutex
	oidcProvider *oidc.Provider

	// Settings saved in the UI change s.cfg while it runs: read those through s.conf().
	cfgMu       sync.RWMutex
	base        Config          // the configuration from the environment and the config file
	locked      map[string]bool // settings set outside Pratique, which the UI shows read-only
	secretsKey  []byte
	settingsSig string // what applyStored last saw, so watchSettings knows when another replica changed it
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
		ClientsDir:        env("PRATIQUE_CLIENTS_DIR", ""),
		AdminToken:        os.Getenv("PRATIQUE_ADMIN_TOKEN"),
		ClaimNeedsTeam:    os.Getenv("PRATIQUE_CLAIM_NEEDS_TEAM") == "true",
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
		SAMLMetadata:      os.Getenv("PRATIQUE_SAML_METADATA"),
		SAMLEntityID:      os.Getenv("PRATIQUE_SAML_ENTITY_ID"),
		LDAPURL:           os.Getenv("PRATIQUE_LDAP_URL"),
		LDAPBindDN:        os.Getenv("PRATIQUE_LDAP_BIND_DN"),
		LDAPBindPassword:  os.Getenv("PRATIQUE_LDAP_BIND_PASSWORD"),
		LDAPUserBase:      os.Getenv("PRATIQUE_LDAP_USER_BASE"),
		LDAPUserFilter:    env("PRATIQUE_LDAP_USER_FILTER", "(|(mail={login})(uid={login}))"),
		LDAPEmailAttr:     env("PRATIQUE_LDAP_EMAIL_ATTR", "mail"),
		LDAPCAFile:        os.Getenv("PRATIQUE_LDAP_CA"),
		SCIMToken:         os.Getenv("PRATIQUE_SCIM_TOKEN"),
		SCIMRequired:      os.Getenv("PRATIQUE_SCIM_REQUIRED") == "true",
		AdminGroups:       csvList(os.Getenv("PRATIQUE_ADMIN_GROUPS")),
		MetricsToken:      os.Getenv("PRATIQUE_METRICS_TOKEN"),
		SecretsKey:        os.Getenv("PRATIQUE_SECRETS_KEY"),
		DatabaseURL:       os.Getenv("PRATIQUE_DATABASE_URL"),
		S3Bucket:          os.Getenv("PRATIQUE_S3_BUCKET"),
		S3Endpoint:        env("PRATIQUE_S3_ENDPOINT", "s3.amazonaws.com"),
		S3Region:          os.Getenv("PRATIQUE_S3_REGION"),
		S3Prefix:          os.Getenv("PRATIQUE_S3_PREFIX"),
		S3AccessKey:       os.Getenv("PRATIQUE_S3_ACCESS_KEY"),
		S3SecretKey:       os.Getenv("PRATIQUE_S3_SECRET_KEY"),
		S3Insecure:        os.Getenv("PRATIQUE_S3_INSECURE") == "true",
		NPMUpstream:       env("PRATIQUE_NPM_UPSTREAM", "https://registry.npmjs.org"),
		PyPIUpstream:      env("PRATIQUE_PYPI_UPSTREAM", "https://pypi.org"),
		PyPIFiles:         env("PRATIQUE_PYPI_FILES", "https://files.pythonhosted.org"),
		OSVURL:            env("PRATIQUE_OSV_URL", "https://api.osv.dev"),
		OSVFeedURL:        env("PRATIQUE_OSV_FEED_URL", "https://osv-vulnerabilities.storage.googleapis.com"),
		PackagistURL:      env("PRATIQUE_PACKAGIST_URL", "https://repo.packagist.org"),
		GoProxy:           env("PRATIQUE_GO_UPSTREAM", "https://proxy.golang.org"),
		GoSumDB:           env("PRATIQUE_GO_SUMDB", "https://sum.golang.org"),
		PackagistAPI:      env("PRATIQUE_PACKAGIST_API", "https://packagist.org"),
		ComposerDistHosts: csvList(env("PRATIQUE_COMPOSER_DIST_HOSTS", "codeload.github.com,api.github.com,gitlab.com,bitbucket.org")),

		MavenUpstream:         strings.TrimRight(env("PRATIQUE_MAVEN_UPSTREAM", "https://repo1.maven.org/maven2"), "/"),
		GradlePluginsUpstream: strings.TrimRight(env("PRATIQUE_GRADLE_PLUGINS_UPSTREAM", "https://plugins.gradle.org/m2"), "/"),
		NuGetUpstream:         env("PRATIQUE_NUGET_UPSTREAM", "https://api.nuget.org/v3/index.json"),

		TerraformUpstream: strings.TrimRight(env("PRATIQUE_TERRAFORM_UPSTREAM", "https://registry.terraform.io"), "/"),
		OpenTofuUpstream:  strings.TrimRight(env("PRATIQUE_OPENTOFU_UPSTREAM", "https://registry.opentofu.org"), "/"),
		// HashiCorp's own providers, and GitHub releases for everyone else's, which redirect to a storage host.
		ModuleCommitAge:        os.Getenv("PRATIQUE_MODULE_COMMIT_AGE") != "false",
		GitHubToken:            os.Getenv("PRATIQUE_GITHUB_TOKEN"),
		TerraformDownloadHosts: csvList(env("PRATIQUE_TERRAFORM_DOWNLOAD_HOSTS", "releases.hashicorp.com,github.com,release-assets.githubusercontent.com,objects.githubusercontent.com")),

		HelmRepos:      csvList(os.Getenv("PRATIQUE_HELM_REPOS")),
		HelmRegistries: csvList(env("PRATIQUE_HELM_REGISTRIES", "ghcr.io,registry-1.docker.io,quay.io,public.ecr.aws")),
		// GitHub releases, where chart-releaser puts a repository's files, and where the registries above
		// keep their tokens and their files.
		HelmDownloadHosts: csvList(env("PRATIQUE_HELM_DOWNLOAD_HOSTS", "github.com,release-assets.githubusercontent.com,objects.githubusercontent.com,pkg-containers.githubusercontent.com,auth.docker.io,production.cloudflare.docker.com,production.cloudfront.docker.com,cdn01.quay.io,cdn02.quay.io,cdn03.quay.io,d2glxqk2uabbnd.cloudfront.net")),
	}

	var err error
	if v := os.Getenv("PRATIQUE_AUDIT_KEY"); v != "" {
		if c.AuditKey, err = parseAuditKey(v); err != nil {
			return c, err
		}
	}
	if c.DatabaseURL != "" && !strings.HasPrefix(c.DatabaseURL, "postgres://") && !strings.HasPrefix(c.DatabaseURL, "postgresql://") {
		return c, errors.New("PRATIQUE_DATABASE_URL must be a postgres:// URL")
	}
	if c.EventsDays, err = strconv.Atoi(env("PRATIQUE_EVENTS_DAYS", "0")); err != nil || c.EventsDays < 0 {
		return c, errors.New("PRATIQUE_EVENTS_DAYS must be a number of days, or 0 to keep events forever")
	}
	if c.DrainDelay, err = time.ParseDuration(env("PRATIQUE_DRAIN_DELAY", "0s")); err != nil || c.DrainDelay < 0 || c.DrainDelay > 5*time.Minute {
		return c, errors.New("PRATIQUE_DRAIN_DELAY must be a duration from 0s to 5m, such as 15s")
	}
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
	if c.AdminToken != "" && len(c.AdminToken) < 32 {
		// A later release will refuse it, as it does below 16.
		slog.Warn("PRATIQUE_ADMIN_TOKEN is shorter than 32 characters; generate one with: openssl rand -hex 24")
	}
	if c.LDAPURL != "" {
		u, err := url.Parse(c.LDAPURL)
		if err != nil || (u.Scheme != "ldap" && u.Scheme != "ldaps") || u.Host == "" {
			return c, errors.New("PRATIQUE_LDAP_URL must be an address such as ldaps://ldap.example.com")
		}
		if c.LDAPUserBase == "" {
			return c, errors.New("PRATIQUE_LDAP_URL also needs PRATIQUE_LDAP_USER_BASE, such as ou=people,dc=example,dc=com")
		}
		if !strings.Contains(c.LDAPUserFilter, "{login}") {
			return c, errors.New("PRATIQUE_LDAP_USER_FILTER must contain {login}")
		}
	}
	if c.SecretsKey != "" && len(c.SecretsKey) < 32 {
		return c, errors.New("PRATIQUE_SECRETS_KEY must be at least 32 characters; generate one with: openssl rand -hex 32")
	}
	if c.SCIMToken != "" && len(c.SCIMToken) < 32 {
		return c, errors.New("PRATIQUE_SCIM_TOKEN must be at least 32 characters")
	}
	if c.SCIMRequired && c.SCIMToken == "" {
		return c, errors.New("PRATIQUE_SCIM_REQUIRED also needs PRATIQUE_SCIM_TOKEN, or nobody could ever sign in")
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

	switch os.Getenv("PRATIQUE_MODE") {
	case "", "artifactory":
	case "firewall":
		c.Firewall = true
		if c.S3Bucket != "" {
			return c, errors.New("firewall mode keeps no package files, so remove the S3 storage settings")
		}
	default:
		return c, fmt.Errorf("PRATIQUE_MODE: %q must be artifactory or firewall", os.Getenv("PRATIQUE_MODE"))
	}
	c.TLSCert, c.TLSKey = os.Getenv("PRATIQUE_TLS_CERT"), os.Getenv("PRATIQUE_TLS_KEY")
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return c, errors.New("set both PRATIQUE_TLS_CERT and PRATIQUE_TLS_KEY, or neither")
	}
	scheme := "http://"
	if c.TLSCert != "" {
		scheme = "https://"
	}
	c.PublicURL = strings.TrimRight(os.Getenv("PRATIQUE_PUBLIC_URL"), "/")
	if c.PublicURL == "" {
		if !loopback {
			return c, errors.New("PRATIQUE_PUBLIC_URL is required on a non-loopback address, because clients download from it")
		}
		c.PublicURL = scheme + c.Listen
	}
	if c.TLSCert != "" && !strings.HasPrefix(c.PublicURL, "https://") {
		return c, errors.New("PRATIQUE_PUBLIC_URL must start with https:// when Pratique serves HTTPS, because clients download from it")
	}
	// A reverse proxy makes a loopback listener reachable from anywhere, so loopback alone isn't enough.
	localOnly := loopback && !c.TrustProxy && publicURLIsLocal(c.PublicURL)
	c.AllowAnonymous = localOnly && len(c.ClientTokens) == 0 && os.Getenv("PRATIQUE_REQUIRE_TOKENS") != "true"

	for _, p := range c.Reserved {
		if _, err := path.Match(p, ""); err != nil {
			return c, fmt.Errorf("PRATIQUE_RESERVED: %q isn't a valid pattern. A pattern that can't match would send internal names upstream", p)
		}
	}
	return c, nil
}

func publicURLIsLocal(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	ip := net.ParseIP(u.Hostname())
	return u.Hostname() == "localhost" || (ip != nil && ip.IsLoopback())
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func (c Config) s3Options() blobstore.S3Options {
	return blobstore.S3Options{Endpoint: c.S3Endpoint, Region: c.S3Region, Bucket: c.S3Bucket, Prefix: c.S3Prefix,
		AccessKey: c.S3AccessKey, SecretKey: c.S3SecretKey, Insecure: c.S3Insecure}
}

func newServer(cfg Config) (*Server, error) {
	scratch := filepath.Join(cfg.DataDir, "blobs")
	if err := os.MkdirAll(scratch, 0o700); err != nil {
		return nil, err
	}
	db, err := database.Open(cfg.DatabaseURL, filepath.Join(cfg.DataDir, "pratique.db"))
	if err != nil {
		return nil, err
	}
	var store blobstore.Store = blobstore.NewLocal(scratch)
	if cfg.S3Bucket != "" {
		if store, err = blobstore.NewS3(cfg.s3Options()); err != nil {
			return nil, err
		}
	}
	holder, err := randomHex(8)
	if err != nil {
		return nil, err
	}
	ui, err := newUI()
	if err != nil {
		return nil, err
	}
	s := &Server{blockedMaxAge: 30 * time.Second, cfg: cfg, db: db, store: store, scratch: scratch, holder: holder, now: time.Now, ui: ui, plain: &http.Client{Timeout: 15 * time.Second}}
	s.githubArchives, s.githubAPI, s.ociScheme = "https://codeload.github.com", "https://api.github.com", "https"
	s.http = &http.Client{
		Timeout:   10 * time.Minute,
		Transport: &ociTransport{s: s, base: http.DefaultTransport},
		// Metadata must not be able to walk Pratique to arbitrary hosts through a redirect.
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if !s.upstreamAllowed(req.URL.String()) && !strings.HasPrefix(req.URL.String(), s.conf().OSVURL+"/") && !s.goProxyStorage(req.URL, via[len(via)-1].URL) && !s.mavenPortalRedirect(req.URL, via[len(via)-1].URL) {
				return fmt.Errorf("redirect to disallowed host %s", req.URL.Host)
			}
			return nil
		},
	}
	if cfg.Firewall {
		if err := s.enterFirewallMode(context.Background()); err != nil {
			return nil, err
		}
	}
	if s.secretsKey, err = loadSecretsKey(cfg); err != nil {
		return nil, err
	}
	if s.linkKey, err = s.loadLinkKey(context.Background()); err != nil {
		return nil, err
	}
	s.base, s.locked = cfg, map[string]bool{}
	for _, d := range settingDefs {
		s.locked[d.Name] = os.Getenv(d.Env) != ""
	}
	if err := s.applyStored(context.Background()); err != nil {
		slog.Warn("settings saved in the UI weren't applied", "err", err)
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
	mux.Handle("/go/", s.clientAuth(http.HandlerFunc(s.handleGo)))
	mux.Handle("/maven/", s.clientAuth(http.HandlerFunc(s.handleMaven)))
	mux.Handle("/nuget/", s.clientAuth(http.HandlerFunc(s.handleNuGet)))
	mux.Handle("/terraform/v1/", s.clientAuth(http.HandlerFunc(s.handleTerraform)))
	mux.HandleFunc("/terraform/files/", s.handleTerraformFile) // a signed link, or a token
	mux.Handle("/opentofu/v1/", s.clientAuth(http.HandlerFunc(s.handleTerraform)))
	mux.HandleFunc("/opentofu/files/", s.handleTerraformFile)
	mux.HandleFunc("GET /.well-known/terraform.json", s.terraformDiscovery)
	mux.Handle("/helm/", s.clientAuth(http.HandlerFunc(s.handleHelm)))
	mux.Handle("/v2/", s.clientAuth(http.HandlerFunc(s.handleOCI))) // the only place an OCI registry can be
	mux.Handle("/mcp", s.mcpEndpoint())
	mux.Handle("/api/inventory", s.clientAuth(http.HandlerFunc(s.handleInventory)))
	mux.Handle("/api/builds", s.clientAuth(http.HandlerFunc(s.handleBuildReport)))
	mux.HandleFunc("/scim/v2/", s.handleSCIM)
	// The identity provider's answer is a cross-site POST by design, so it's outside the origin check.
	mux.HandleFunc("POST /auth/saml/acs", s.uiSAMLACS)
	cop := http.NewCrossOriginProtection()
	if s.cfg.PublicURL != "" {
		if err := cop.AddTrustedOrigin(s.cfg.PublicURL); err != nil {
			slog.Warn("PRATIQUE_PUBLIC_URL is not a valid origin", "err", err)
		}
	}
	mux.Handle("/", cop.Handler(s.uiRoutes()))
	return limitBodies(mux)
}

const (
	maxFormBytes  = 1 << 20
	uploadTimeout = 30 * time.Minute
)

// bodyTimeout is how long anything other than a package route has to send its request body.
var bodyTimeout = time.Minute

// limitBodies applies to every route, so that nothing reads an endless or very slow body. Only package
// routes take uploads, and those check their own, larger limits. Forms are small, including /login,
// where anyone can send one, and Go would otherwise spool a multipart body of any size to disk.
func limitBodies(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		timeout := uploadTimeout
		if p := r.URL.Path; !strings.HasPrefix(p, "/npm/") && !strings.HasPrefix(p, "/pypi/") && !strings.HasPrefix(p, "/composer/") && !strings.HasPrefix(p, "/go/") && !strings.HasPrefix(p, "/helm/") && !strings.HasPrefix(p, "/v2/") && p != "/api/inventory" && p != "/api/builds" && p != "/projects/upload" && !strings.HasPrefix(p, "/scim/") {
			timeout = bodyTimeout
			r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
		}
		// No deadline without a body: it would also cut off a download that takes longer.
		if r.ContentLength != 0 {
			rc := http.NewResponseController(w)
			if rc.SetReadDeadline(time.Now().Add(timeout)) == nil {
				r.Body = &deadlineBody{ReadCloser: r.Body, rc: rc}
			}
		}
		next.ServeHTTP(w, r)
	})
}

// deadlineBody lifts the read deadline once the body has arrived. Left in place, it would end up
// cancelling the request while the handler is still working.
type deadlineBody struct {
	io.ReadCloser
	rc *http.ResponseController
}

func (b *deadlineBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if errors.Is(err, io.EOF) {
		_ = b.rc.SetReadDeadline(time.Time{})
	}
	return n, err
}

// clientIP returns the caller's address. Behind a proxy the right-most forwarded address is the
// only one the proxy itself vouches for; earlier entries are supplied by the client.
func (s *Server) clientIP(r *http.Request) string {
	if s.cfg.TrustProxy {
		// A proxy may add its own header line rather than extend the client's, so the last
		// address across every line is the one the proxy vouches for.
		if f := strings.Join(r.Header.Values("X-Forwarded-For"), ","); f != "" {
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

// jobTick is how often each replica checks whether a job is due, which is also how quickly another
// replica takes over from one that stopped.
const jobTick = time.Minute

// runJob runs a background job once per interval across all replicas: whichever replica first finds
// the lease expired does the work, so the schedule survives restarts and crashes.
func (s *Server) runJob(ctx context.Context, name string, every time.Duration, job func(context.Context) error) {
	run := func() { s.runJobOnce(ctx, name, every, job) }
	run()
	t := time.NewTicker(min(every, jobTick))
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			run()
		}
	}
}

// jobRetry is how soon a job runs again after it failed, or after the replica that ran it crashed, when
// its schedule would make it wait longer.
const jobRetry = time.Hour

func (s *Server) runJobOnce(ctx context.Context, name string, every time.Duration, job func(context.Context) error) {
	// The lease is claimed for jobRetry at most, renewed while the job runs, and only moved to the next
	// scheduled run once the job has succeeded. A failure or a crash leaves the short claim to expire.
	start, claim := s.now(), min(every, jobRetry)
	ok, err := s.acquireLease(ctx, name, claim)
	if err != nil {
		if ctx.Err() == nil {
			slog.Warn("could not check a job lease", "job", name, "err", err)
		}
		return
	}
	if !ok {
		return
	}
	// ponytail: if the database can't be reached for a whole claim, the lease lapses and another replica
	// starts the job too. The jobs are safe to run twice.
	running, finished := context.WithCancel(ctx)
	renewing := make(chan struct{})
	go func() {
		defer close(renewing)
		t := time.NewTicker(claim / 2)
		defer t.Stop()
		for {
			select {
			case <-running.Done():
				return
			case <-t.C:
				if _, err := s.db.ExecContext(running, `UPDATE leases SET expires_at=? WHERE name=? AND holder=?`, s.now().Add(claim).Unix(), name, s.holder); err != nil && running.Err() == nil {
					slog.Warn("could not renew a job lease", "job", name, "err", err)
				}
			}
		}
	}()
	err = job(ctx)
	finished()
	<-renewing
	if err != nil {
		if ctx.Err() == nil {
			slog.Warn("background job failed, will retry", "job", name, "err", err)
		}
		return
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE leases SET expires_at=? WHERE name=? AND holder=?`, start.Add(every).Unix(), name, s.holder); err != nil && ctx.Err() == nil {
		slog.Warn("could not schedule a job's next run", "job", name, "err", err)
	}
}

func (s *Server) acquireLease(ctx context.Context, name string, ttl time.Duration) (bool, error) {
	now := s.now().Unix()
	if _, err := s.db.ExecContext(ctx, `INSERT INTO leases (name, holder, expires_at) VALUES (?,'',0) ON CONFLICT DO NOTHING`, name); err != nil {
		return false, err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE leases SET holder=?, expires_at=? WHERE name=? AND expires_at<=?`,
		s.holder, now+int64(ttl/time.Second), name, now)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// releaseLeases lets a restarted server pick its jobs up straight away, for example to load a feed
// added to the config file. After a crash, they wait for the lease to expire instead, which is at most
// jobRetry for a job that was running.
func (s *Server) releaseLeases() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := s.db.ExecContext(ctx, `UPDATE leases SET expires_at=0 WHERE holder=?`, s.holder); err != nil {
		slog.Warn("could not release job leases", "err", err)
	}
}

// Main runs the pratique command: the server by default, or one of its subcommands.
const usage = "usage: pratique [--config FILE] [serve | config check FILE | config export | lockcheck --registry URL [path...] | inventory --registry URL --project NAME [path...] | report [--days N] | build record --registry URL [path...] | backup DIR | restore [--force] DIR | token create|list|revoke | gc | audit-keygen | verify-log | healthcheck | version]"

func Main() {
	var err error
	args := os.Args[1:]
	configPath := ""
	if len(args) >= 2 && args[0] == "--config" {
		configPath, args = args[1], args[2:]
	}
	cmd := "serve"
	if len(args) > 0 {
		cmd = args[0]
		args = args[1:]
	}
	switch cmd {
	case "serve":
		err = run(configPath)
	case "lockcheck":
		err = runLockcheck(args)
	case "inventory":
		err = runInventory(args)
	case "report":
		err = runReport(configPath, args)
	case "build":
		err = runBuild(args)
	case "backup":
		err = runBackup(args)
	case "restore":
		err = runRestore(args)
	case "token":
		err = runToken(configPath, args)
	case "healthcheck":
		err = runHealthcheck(configPath)
	case "gc":
		err = runGC(configPath)
	case "audit-keygen":
		err = runAuditKeygen()
	case "verify-log":
		_, err = loadConfigFile(configPath)
		if err == nil {
			err = runVerifyLog(args)
		}
	case "config":
		if configPath != "" {
			if _, err = loadConfigFile(configPath); err != nil {
				break
			}
		}
		err = runConfig(args)
	case "version", "--version":
		fmt.Println("pratique", version.Version)
	case "help", "-h", "--help":
		fmt.Println(usage)
	default:
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		slog.Error("pratique "+cmd+" failed", "err", err)
		os.Exit(1)
	}
}

func run(configPath string) error {
	managed, err := loadConfigFile(configPath)
	if err != nil {
		return err
	}
	cfg, err := configFromEnv()
	if err != nil {
		return err
	}
	cfg.Managed = managed
	if cfg.AdminToken == "" && cfg.OIDCIssuer == "" && cfg.SAMLMetadata == "" && cfg.LDAPURL == "" {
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
	// Rotating the admin token takes a restart, and that has to end what the old token signed in.
	if _, err := s.db.ExecContext(context.Background(), `DELETE FROM sessions WHERE email=?`, adminActor); err != nil {
		slog.Warn("could not end admin token sessions", "err", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	s.recordConfigLoad(ctx)
	go s.watchSettings(ctx, 30*time.Second)
	go s.runJob(ctx, "feed", feedEvery, s.syncFeed)
	go s.runJob(ctx, "custom-feeds", customFeedEvery, s.syncCustomFeeds)
	go s.runJob(ctx, "recheck", recheckEvery, s.recheck)
	s.refreshBlocked(ctx) // so the first person to open the list doesn't wait for it
	go s.runJob(ctx, "exception-reminders", time.Hour, s.remindExpiringExceptions)
	go s.runJob(ctx, "storage-cleanup", cleanupEvery, s.cleanupJob)
	if cfg.Firewall {
		go s.sweepFirewallFiles(ctx)
	}
	go s.runJob(ctx, "manifest-checks", manifestEvery, s.runManifestChecks)
	go s.runJob(ctx, "provenance-checks", provenanceEvery, s.runProvenanceChecks)
	go s.runJob(ctx, "daily", 24*time.Hour, func(ctx context.Context) error {
		_, err := s.gc(ctx)
		return errors.Join(err, s.pruneEvents(ctx), s.publishAnchor(ctx))
	})

	srv := &http.Server{
		Addr:              cfg.Listen,
		Handler:           s.routes(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-ctx.Done()
		s.drain(cfg.DrainDelay)
		shutdown, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdown); err != nil {
			slog.Warn("shutdown cut off requests still in progress", "err", err)
		}
		s.releaseLeases()
	}()
	if cfg.DatabaseURL != "" && cfg.DrainDelay == 0 {
		slog.Warn("PRATIQUE_DRAIN_DELAY is 0s: behind a load balancer, requests are refused while this server restarts. Set it to a bit more than the load balancer needs to notice a failed health check, such as 15s")
	}
	slog.Info("pratique listening", "url", cfg.PublicURL, "quarantine", cfg.Quarantine.String(), "sso", cfg.OIDCIssuer != "")
	if cfg.TLSCert != "" {
		srv.TLSConfig, err = tlsreload.Config(cfg.TLSCert, cfg.TLSKey)
		if err != nil {
			return err
		}
		err = srv.ListenAndServeTLS("", "")
	} else {
		err = srv.ListenAndServe()
	}
	if !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	// ListenAndServe returns as soon as shutdown begins, so wait for it to finish, or downloads in
	// progress get cut off and job leases stay held.
	<-stopped
	return nil
}

// drain makes /readyz fail, then keeps serving for delay, so a load balancer stops sending new requests
// before the listener closes. Requests already in progress then get up to 30 seconds to finish.
func (s *Server) drain(delay time.Duration) {
	s.draining.Store(true)
	if delay > 0 {
		slog.Info("shutting down: failing /readyz, then stopping", "after", delay.String())
		time.Sleep(delay)
	}
}
