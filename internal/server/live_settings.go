package server

import (
	"cmp"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/crewjam/saml/samlsp"
)

// Sign-in, access and integration settings can be set in three places. An environment variable or the
// config file wins, and the UI shows it read-only. Otherwise the UI stores it in the config table, which
// is in the database and so in every backup. Secrets in that table are encrypted with the secrets key.

type settingKind int

const (
	kindText settingKind = iota
	kindSecret
	kindBool
	kindList
	kindPEM
)

type settingDef struct {
	Name, Env, Section, Label, Help string
	Kind                            settingKind
	lower                           bool // list items are compared in lower case
	url                             bool // an https address; saved empty, it goes back to the server's default
	hosts                           bool // a list of host names
	repos                           bool // a list of chart repositories, each name=address
	str                             func(*Config) *string
	flag                            func(*Config) *bool
	list                            func(*Config) *[]string
}

// Tab is the tab of the Settings page a section is on. A section that folds is one way to sign in among
// several: it's shown closed until it has a value.
type settingSection struct {
	Name, Title, Intro, Tab string
	Fold                    bool
}

var settingSections = []settingSection{
	{"oidc", "Single sign-on (OIDC)", "Sign in with Microsoft Entra ID, Google, Okta, Keycloak or any OpenID Connect provider. Register Pratique there with the callback address below.", "sign-in", true},
	{"saml", "Single sign-on (SAML)", "For identity providers that speak SAML. Give the provider the service provider metadata below.", "sign-in", true},
	{"ldap", "LDAP directory", "Sign in with a directory username and password. Pratique only connects over TLS, unless the directory is on this machine.", "sign-in", true},
	{"people", "Who may sign in", "Needed with any single sign-on, so that an account at a public provider isn't enough.", "sign-in", false},
	{"scim", "Provisioning (SCIM)", "Lets your identity provider create and remove people, and end access when someone leaves.", "sign-in", true},
	{"access", "Names and claims", "Internal names are never asked for upstream, so nobody can publish a lookalike there.", "registries", false},
	{"upstreams", "Registries and threat data", "Where Pratique fetches packages and threat data from. Leave a field empty for the server's default. A file that was already pinned must still have the same hash at a new address.", "registries", false},
	{"terraform", "Terraform and OpenTofu", "Where providers and modules come from, and how the age of a module version is found.", "registries", false},
	{"helm", "Helm charts", "Helm has no central registry, so charts only come from the sources listed here. Developers use /helm/NAME for a repository, and oci://THIS-HOST/helm/REGISTRY/PATH for a registry.", "registries", false},
	{"integrations", "Alerts and metrics", "Where Pratique sends alerts, and the token Prometheus uses to scrape /metrics.", "alerts", false},
}

var settingDefs = []settingDef{
	{Name: "oidc_issuer", Env: "PRATIQUE_OIDC_ISSUER", Section: "oidc", Label: "Issuer URL", Help: "Such as https://login.microsoftonline.com/TENANT/v2.0", str: func(c *Config) *string { return &c.OIDCIssuer }},
	{Name: "oidc_client_id", Env: "PRATIQUE_OIDC_CLIENT_ID", Section: "oidc", Label: "Client ID", str: func(c *Config) *string { return &c.OIDCClientID }},
	{Name: "oidc_client_secret", Env: "PRATIQUE_OIDC_CLIENT_SECRET", Section: "oidc", Label: "Client secret", Kind: kindSecret, str: func(c *Config) *string { return &c.OIDCClientSecret }},
	{Name: "oidc_trust_email", Env: "PRATIQUE_OIDC_TRUST_EMAIL", Section: "oidc", Label: "Trust the email without email_verified", Help: "Only for providers such as Entra ID that leave it out", Kind: kindBool, flag: func(c *Config) *bool { return &c.OIDCTrustEmail }},

	{Name: "saml_metadata", Env: "PRATIQUE_SAML_METADATA", Section: "saml", Label: "Identity provider metadata URL", Help: "An https address", str: func(c *Config) *string { return &c.SAMLMetadata }},
	{Name: "saml_entity_id", Env: "PRATIQUE_SAML_ENTITY_ID", Section: "saml", Label: "Entity ID", Help: "Leave empty to use the metadata address above", str: func(c *Config) *string { return &c.SAMLEntityID }},

	{Name: "ldap_url", Env: "PRATIQUE_LDAP_URL", Section: "ldap", Label: "Directory URL", Help: "Such as ldaps://ldap.example.com", str: func(c *Config) *string { return &c.LDAPURL }},
	{Name: "ldap_bind_dn", Env: "PRATIQUE_LDAP_BIND_DN", Section: "ldap", Label: "Bind DN", Help: "The account Pratique searches with. Empty binds anonymously", str: func(c *Config) *string { return &c.LDAPBindDN }},
	{Name: "ldap_bind_password", Env: "PRATIQUE_LDAP_BIND_PASSWORD", Section: "ldap", Label: "Bind password", Kind: kindSecret, str: func(c *Config) *string { return &c.LDAPBindPassword }},
	{Name: "ldap_user_base", Env: "PRATIQUE_LDAP_USER_BASE", Section: "ldap", Label: "User base", Help: "Such as ou=people,dc=example,dc=com", str: func(c *Config) *string { return &c.LDAPUserBase }},
	{Name: "ldap_user_filter", Env: "PRATIQUE_LDAP_USER_FILTER", Section: "ldap", Label: "User filter", Help: "{login} is what the person types", str: func(c *Config) *string { return &c.LDAPUserFilter }},
	{Name: "ldap_email_attr", Env: "PRATIQUE_LDAP_EMAIL_ATTR", Section: "ldap", Label: "Email attribute", str: func(c *Config) *string { return &c.LDAPEmailAttr }},
	{Name: "ldap_ca", Env: "PRATIQUE_LDAP_CA", Section: "ldap", Label: "CA certificate", Help: "PEM, if the directory's certificate isn't publicly trusted", Kind: kindPEM, str: func(c *Config) *string { return &c.LDAPCAFile }},

	{Name: "allowed", Env: "PRATIQUE_OIDC_ALLOWED", Section: "people", Label: "Allowed emails and domains", Help: "One per line: someone@example.com or @example.com", Kind: kindList, lower: true, list: func(c *Config) *[]string { return &c.Allowed }},
	{Name: "admins", Env: "PRATIQUE_ADMINS", Section: "people", Label: "Admins", Help: "Emails, one per line", Kind: kindList, lower: true, list: func(c *Config) *[]string { return &c.Admins }},
	{Name: "admin_groups", Env: "PRATIQUE_ADMIN_GROUPS", Section: "people", Label: "Admin groups", Help: "Groups from SAML, LDAP or SCIM whose members are admins", Kind: kindList, list: func(c *Config) *[]string { return &c.AdminGroups }},

	{Name: "scim_token", Env: "PRATIQUE_SCIM_TOKEN", Section: "scim", Label: "SCIM token", Help: "At least 32 characters. Generate one with: openssl rand -hex 24", Kind: kindSecret, str: func(c *Config) *string { return &c.SCIMToken }},
	{Name: "scim_required", Env: "PRATIQUE_SCIM_REQUIRED", Section: "scim", Label: "Only people SCIM has provisioned can sign in", Kind: kindBool, flag: func(c *Config) *bool { return &c.SCIMRequired }},

	{Name: "reserved", Env: "PRATIQUE_RESERVED", Section: "access", Label: "Internal name patterns", Help: "One per line, such as @acme/* or acme-*", Kind: kindList, list: func(c *Config) *[]string { return &c.Reserved }},
	{Name: "claim_needs_team", Env: "PRATIQUE_CLAIM_NEEDS_TEAM", Section: "access", Label: "Only people in a team can claim a new project or build name", Kind: kindBool, flag: func(c *Config) *bool { return &c.ClaimNeedsTeam }},

	{Name: "npm_upstream", Env: "PRATIQUE_NPM_UPSTREAM", Section: "upstreams", Label: "npm registry", Help: "", url: true, str: func(c *Config) *string { return &c.NPMUpstream }},
	{Name: "pypi_upstream", Env: "PRATIQUE_PYPI_UPSTREAM", Section: "upstreams", Label: "Python index", Help: "", url: true, str: func(c *Config) *string { return &c.PyPIUpstream }},
	{Name: "pypi_files", Env: "PRATIQUE_PYPI_FILES", Section: "upstreams", Label: "Python file host", Help: "Where the index's files are downloaded from", url: true, str: func(c *Config) *string { return &c.PyPIFiles }},
	{Name: "packagist_url", Env: "PRATIQUE_PACKAGIST_URL", Section: "upstreams", Label: "Composer repository", Help: "", url: true, str: func(c *Config) *string { return &c.PackagistURL }},
	{Name: "packagist_api", Env: "PRATIQUE_PACKAGIST_API", Section: "upstreams", Label: "Packagist API", Help: "For security advisories", url: true, str: func(c *Config) *string { return &c.PackagistAPI }},
	{Name: "composer_dist_hosts", Env: "PRATIQUE_COMPOSER_DIST_HOSTS", Section: "upstreams", Label: "Hosts Composer archives may come from", Help: "Host names, one per line", Kind: kindList, lower: true, hosts: true, list: func(c *Config) *[]string { return &c.ComposerDistHosts }},
	{Name: "go_upstream", Env: "PRATIQUE_GO_UPSTREAM", Section: "upstreams", Label: "Go module proxy", Help: "", url: true, str: func(c *Config) *string { return &c.GoProxy }},
	{Name: "go_sumdb", Env: "PRATIQUE_GO_SUMDB", Section: "upstreams", Label: "Go checksum database", Help: "A mirror of sum.golang.org. Its answers are still checked against that database's key", url: true, str: func(c *Config) *string { return &c.GoSumDB }},
	{Name: "maven_upstream", Env: "PRATIQUE_MAVEN_UPSTREAM", Section: "upstreams", Label: "Maven repository", Help: "", url: true, str: func(c *Config) *string { return &c.MavenUpstream }},
	{Name: "gradle_plugins_upstream", Env: "PRATIQUE_GRADLE_PLUGINS_UPSTREAM", Section: "upstreams", Label: "Gradle plugin repository", Help: "Asked only for what the Maven repository doesn't have", url: true, str: func(c *Config) *string { return &c.GradlePluginsUpstream }},
	{Name: "nuget_upstream", Env: "PRATIQUE_NUGET_UPSTREAM", Section: "upstreams", Label: "NuGet service index", Help: "A V3 index, such as https://api.nuget.org/v3/index.json", url: true, str: func(c *Config) *string { return &c.NuGetUpstream }},
	{Name: "osv_url", Env: "PRATIQUE_OSV_URL", Section: "upstreams", Label: "OSV API", Help: "For known vulnerabilities", url: true, str: func(c *Config) *string { return &c.OSVURL }},
	{Name: "osv_feed_url", Env: "PRATIQUE_OSV_FEED_URL", Section: "upstreams", Label: "OSV feed", Help: "For known malware", url: true, str: func(c *Config) *string { return &c.OSVFeedURL }},

	{Name: "terraform_upstream", Env: "PRATIQUE_TERRAFORM_UPSTREAM", Section: "terraform", Label: "Terraform registry", Help: "It must also have the public registry's v2 API, for dates", url: true, str: func(c *Config) *string { return &c.TerraformUpstream }},
	{Name: "opentofu_upstream", Env: "PRATIQUE_OPENTOFU_UPSTREAM", Section: "terraform", Label: "OpenTofu registry", Help: "Its version lists must say when each version was discovered", url: true, str: func(c *Config) *string { return &c.OpenTofuUpstream }},
	{Name: "terraform_download_hosts", Env: "PRATIQUE_TERRAFORM_DOWNLOAD_HOSTS", Section: "terraform", Label: "Hosts provider files may come from", Help: "Host names, one per line. Pratique downloads a provider only from these, over HTTPS", Kind: kindList, lower: true, hosts: true, list: func(c *Config) *[]string { return &c.TerraformDownloadHosts }},
	{Name: "module_commit_age", Env: "PRATIQUE_MODULE_COMMIT_AGE", Section: "terraform", Label: "A module version is as old as the merge of its commit on GitHub", Help: "Without it, only the registry's date and Pratique's own record count", Kind: kindBool, flag: func(c *Config) *bool { return &c.ModuleCommitAge }},
	{Name: "github_token", Env: "PRATIQUE_GITHUB_TOKEN", Section: "terraform", Label: "GitHub token", Help: "Optional, with no scopes. It raises GitHub's limit from 60 to 5,000 questions an hour, and is sent only to api.github.com", Kind: kindSecret, str: func(c *Config) *string { return &c.GitHubToken }},

	{Name: "helm_repos", Env: "PRATIQUE_HELM_REPOS", Section: "helm", Label: "Chart repositories", Help: "One per line, as name=https://address, such as jetstack=https://charts.jetstack.io", Kind: kindList, repos: true, list: func(c *Config) *[]string { return &c.HelmRepos }},
	{Name: "helm_registries", Env: "PRATIQUE_HELM_REGISTRIES", Section: "helm", Label: "OCI registries charts may come from", Help: "Host names, one per line. Only Helm charts pass, not container images", Kind: kindList, lower: true, hosts: true, list: func(c *Config) *[]string { return &c.HelmRegistries }},
	{Name: "helm_download_hosts", Env: "PRATIQUE_HELM_DOWNLOAD_HOSTS", Section: "helm", Label: "Hosts chart files may come from", Help: "Host names, one per line: where a repository's index points, and where a registry sends Pratique for a token or a file", Kind: kindList, lower: true, hosts: true, list: func(c *Config) *[]string { return &c.HelmDownloadHosts }},

	{Name: "webhook_url", Env: "PRATIQUE_WEBHOOK_URL", Section: "integrations", Label: "Alert webhook URL", Help: "Slack, Teams or any https endpoint. Kept secret, because the URL is the credential", Kind: kindSecret, str: func(c *Config) *string { return &c.WebhookURL }},
	{Name: "metrics_token", Env: "PRATIQUE_METRICS_TOKEN", Section: "integrations", Label: "Metrics token", Help: "At least 16 characters. Empty turns /metrics off", Kind: kindSecret, str: func(c *Config) *string { return &c.MetricsToken }},
}

// check refuses a value typed in the UI that the kind of setting can't take. The environment's own
// values aren't checked here, so an http mirror set there keeps working.
func (d settingDef) check(v string) error {
	if d.url {
		if p, err := url.Parse(v); !feedURLAllowed(v) || err != nil || p.User != nil || p.RawQuery != "" || p.Fragment != "" {
			return fmt.Errorf("%s must be an https address, without a login or a query", d.Label)
		}
	}
	if d.repos {
		for _, l := range strings.Split(v, "\n") {
			name, u, _ := strings.Cut(l, "=")
			if p, err := url.Parse(u); v != "" && (!helmRepoRe.MatchString(name) || err != nil || p.Scheme != "https" || p.Host == "" || p.User != nil || p.RawQuery != "") {
				return fmt.Errorf("%q isn't a repository: write a short lowercase name, =, and an https address", l)
			}
		}
	}
	if d.hosts {
		for _, h := range strings.Split(v, "\n") {
			if p, err := url.Parse("https://" + h); v != "" && (err != nil || p.Host != h || p.Port() != "") {
				return fmt.Errorf("%q isn't a host name, such as github.com", h)
			}
		}
	}
	return nil
}

func settingDefByName(name string) (settingDef, bool) {
	for _, d := range settingDefs {
		if d.Name == name {
			return d, true
		}
	}
	return settingDef{}, false
}

// conf is the configuration as it is now. Use it for any setting in settingDefs, which can change while
// the server runs; take it once per request, so one request sees one version.
func (s *Server) conf() Config {
	s.cfgMu.RLock()
	defer s.cfgMu.RUnlock()
	return s.cfg
}

// copySettings copies the editable settings from src to dst.
func copySettings(dst, src *Config) {
	for _, d := range settingDefs {
		switch {
		case d.str != nil:
			*d.str(dst) = *d.str(src)
		case d.flag != nil:
			*d.flag(dst) = *d.flag(src)
		default:
			*d.list(dst) = slices.Clone(*d.list(src))
		}
	}
}

// encode turns a setting into the text stored in the config table, and decode back.
func (d settingDef) encode(c *Config) string {
	switch {
	case d.str != nil:
		return *d.str(c)
	case d.flag != nil:
		if *d.flag(c) {
			return "true"
		}
		return "false"
	}
	return strings.Join(*d.list(c), "\n")
}

func (d settingDef) decode(c *Config, v string) {
	switch {
	case d.str != nil:
		*d.str(c) = v
	case d.flag != nil:
		*d.flag(c) = v == "true"
	default:
		*d.list(c) = parseList(v, d.lower)
	}
}

func parseList(v string, lower bool) []string {
	var out []string
	for _, item := range strings.FieldsFunc(v, func(r rune) bool { return r == '\n' || r == ',' || r == '\r' }) {
		if item = strings.TrimSpace(item); item != "" {
			if lower {
				item = strings.ToLower(item)
			}
			if !slices.Contains(out, item) {
				out = append(out, item)
			}
		}
	}
	return out
}

// --- secrets

const sealedPrefix = "sealed:v1:"

// loadSecretsKey returns the key for secrets kept in the database: PRATIQUE_SECRETS_KEY, or with SQLite a key
// file next to the database, made on first start, so the backup command and a copy of the data directory
// carry both. Replicas on Postgres don't share a directory, so there the variable is the only source.
func loadSecretsKey(cfg Config) ([]byte, error) {
	if cfg.SecretsKey != "" {
		sum := sha256.Sum256([]byte(cfg.SecretsKey))
		return sum[:], nil
	}
	if cfg.DatabaseURL != "" {
		return nil, nil
	}
	file := filepath.Join(cfg.DataDir, secretsKeyFile)
	raw, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			return nil, err
		}
		raw = []byte(hex.EncodeToString(b) + "\n")
		if err := os.WriteFile(file, raw, 0o600); err != nil {
			return nil, fmt.Errorf("writing %s: %w", file, err)
		}
	} else if err != nil {
		return nil, err
	}
	sum := sha256.Sum256([]byte(strings.TrimSpace(string(raw))))
	return sum[:], nil
}

const secretsKeyFile = "secrets.key"

func (s *Server) seal(plain string) (string, error) {
	if s.secretsKey == nil {
		return "", errNoSecretsKey
	}
	block, err := aes.NewCipher(s.secretsKey)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return sealedPrefix + base64.StdEncoding.EncodeToString(gcm.Seal(nonce, nonce, []byte(plain), nil)), nil
}

func (s *Server) unseal(stored string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, sealedPrefix))
	if err != nil || !strings.HasPrefix(stored, sealedPrefix) {
		return "", errors.New("not a sealed value")
	}
	if s.secretsKey == nil {
		return "", errNoSecretsKey
	}
	block, err := aes.NewCipher(s.secretsKey)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("sealed value too short")
	}
	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
	if err != nil {
		return "", errors.New("it can't be read with the current secrets key")
	}
	return string(plain), nil
}

var errNoSecretsKey = errors.New("set PRATIQUE_SECRETS_KEY to keep secrets in the database")

// --- loading

type storedSetting struct {
	Value, Actor string
	UpdatedAt    time.Time
}

func (s *Server) storedSettings(ctx context.Context) (map[string]storedSetting, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT name, value, actor, updated_at FROM config`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]storedSetting{}
	for rows.Next() {
		var name string
		var st storedSetting
		var ts int64
		if err := rows.Scan(&name, &st.Value, &st.Actor, &ts); err != nil {
			return nil, err
		}
		st.UpdatedAt = time.Unix(ts, 0)
		out[name] = st
	}
	return out, rows.Err()
}

// withStored is the configuration from the environment with the stored settings on top, for the settings
// nothing outside Pratique sets. A secret that can't be decrypted is left out, with a warning.
func (s *Server) withStored(stored map[string]storedSetting) Config {
	c := s.conf()
	copySettings(&c, &s.base)
	for _, d := range settingDefs {
		st, ok := stored[d.Name]
		if !ok || s.locked[d.Name] {
			continue
		}
		v := st.Value
		if d.Kind == kindSecret {
			var err error
			if v, err = s.unseal(v); err != nil {
				slog.Warn("a stored setting was skipped", "setting", d.Name, "err", err)
				continue
			}
		}
		d.decode(&c, v)
	}
	return c
}

// applyStored makes the stored settings take effect, and forgets identity provider state built from old ones.
func (s *Server) applyStored(ctx context.Context) error {
	stored, err := s.storedSettings(ctx)
	if err != nil {
		return err
	}
	next := s.withStored(stored)
	if err := validateSettings(next); err != nil {
		return fmt.Errorf("the stored settings aren't valid, so the environment's are used: %w", err)
	}
	s.cfgMu.Lock()
	prev := s.cfg
	copySettings(&s.cfg, &next)
	s.cfgMu.Unlock()
	if prev.OIDCIssuer != next.OIDCIssuer {
		s.oidcMu.Lock()
		s.oidcProvider = nil
		s.oidcMu.Unlock()
	}
	if prev.NuGetUpstream != next.NuGetUpstream {
		s.nuget.mu.Lock()
		s.nuget.flat, s.nuget.reg = "", "" // the old registry's addresses
		s.nuget.mu.Unlock()
	}
	if prev.SAMLMetadata != next.SAMLMetadata || prev.SAMLEntityID != next.SAMLEntityID {
		s.samlSP.mu.Lock()
		s.samlSP.sp = nil
		s.samlSP.mu.Unlock()
	}
	s.cfgMu.Lock()
	s.settingsSig = settingsSignature(stored)
	s.cfgMu.Unlock()
	return nil
}

func settingsSignature(stored map[string]storedSetting) string {
	keys := make([]string, 0, len(stored))
	for k, v := range stored {
		keys = append(keys, fmt.Sprintf("%s@%d:%x", k, v.UpdatedAt.Unix(), sha256.Sum256([]byte(v.Value))))
	}
	slices.Sort(keys)
	return strings.Join(keys, ",")
}

// watchSettings picks up changes saved on another replica.
func (s *Server) watchSettings(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			stored, err := s.storedSettings(ctx)
			if err != nil {
				continue
			}
			s.cfgMu.RLock()
			changed := settingsSignature(stored) != s.settingsSig
			s.cfgMu.RUnlock()
			if changed {
				if err := s.applyStored(ctx); err != nil {
					slog.Warn("could not apply changed settings", "err", err)
				}
			}
		}
	}
}

// validateSettings checks what configFromEnv checks for these settings, in words for the UI.
func validateSettings(c Config) error {
	if strings.ContainsAny(c.OIDCIssuer, "?#") {
		return errors.New("the OIDC issuer must be an address without a query")
	}
	if c.OIDCIssuer != "" {
		if !feedURLAllowed(c.OIDCIssuer) {
			return errors.New("the OIDC issuer must be an https address")
		}
		if c.OIDCClientID == "" || c.OIDCClientSecret == "" {
			return errors.New("OIDC sign-in also needs a client ID and a client secret")
		}
		if len(c.Allowed) == 0 {
			return errors.New("with OIDC sign-in, list who may sign in, such as @example.com, or anyone with an account at the provider could")
		}
	}
	if c.LDAPURL != "" {
		u, err := url.Parse(c.LDAPURL)
		if err != nil || (u.Scheme != "ldap" && u.Scheme != "ldaps") || u.Host == "" {
			return errors.New("the directory URL must look like ldaps://ldap.example.com")
		}
		if c.LDAPUserBase == "" {
			return errors.New("LDAP sign-in also needs a user base, such as ou=people,dc=example,dc=com")
		}
		if !strings.Contains(c.LDAPUserFilter, "{login}") {
			return errors.New("the LDAP user filter must contain {login}")
		}
	}
	if c.LDAPCAFile != "" && strings.HasPrefix(strings.TrimSpace(c.LDAPCAFile), "-----BEGIN") && !validPEM(c.LDAPCAFile) {
		return errors.New("the CA certificate isn't a PEM certificate")
	}
	if c.SCIMToken != "" && len(c.SCIMToken) < 32 {
		return errors.New("the SCIM token must be at least 32 characters")
	}
	if c.SCIMRequired && c.SCIMToken == "" {
		return errors.New("requiring SCIM also needs a SCIM token, or nobody could ever sign in")
	}
	if c.MetricsToken != "" && len(c.MetricsToken) < 16 {
		return errors.New("the metrics token must be at least 16 characters")
	}
	if c.WebhookURL != "" && !feedURLAllowed(c.WebhookURL) {
		return errors.New("the webhook URL must be an https address")
	}
	for _, p := range c.Reserved {
		if _, err := path.Match(p, ""); err != nil {
			return fmt.Errorf("%q isn't a valid name pattern", p)
		}
	}
	if c.AdminToken == "" && c.OIDCIssuer == "" && c.SAMLMetadata == "" && c.LDAPURL == "" {
		return errors.New("that would leave no way to sign in. Keep one sign-in method, or set PRATIQUE_ADMIN_TOKEN")
	}
	return nil
}

func validPEM(text string) bool {
	return x509.NewCertPool().AppendCertsFromPEM([]byte(text))
}

// --- the settings page

type settingField struct {
	Name, Label, Help, Kind, Value, Source, Changed string
	Checked, Set, Locked                            bool
}

type settingPanel struct {
	settingSection
	Fields []settingField
	Extra  []string // addresses to give the identity provider
	On     bool     // its first field has a value
}

func kindName(k settingKind) string {
	return [...]string{"text", "secret", "bool", "list", "pem"}[k]
}

// settingPanels is what the settings page shows an admin. Secrets are never sent back, only whether one is set.
func (s *Server) settingPanels(ctx context.Context) ([]settingPanel, error) {
	stored, err := s.storedSettings(ctx)
	if err != nil {
		return nil, err
	}
	c := s.conf()
	extra := map[string][]string{
		"oidc": {"Callback (redirect) URL: " + c.PublicURL + "/auth/callback"},
		"saml": {"Service provider metadata: " + c.PublicURL + "/auth/saml/metadata", "Assertion consumer service: " + c.PublicURL + "/auth/saml/acs"},
		"scim": {"SCIM base URL: " + c.PublicURL + "/scim/v2"},
	}
	var out []settingPanel
	for _, sec := range settingSections {
		p := settingPanel{settingSection: sec, Extra: extra[sec.Name]}
		for _, d := range settingDefs {
			if d.Section != sec.Name {
				continue
			}
			f := settingField{Name: d.Name, Label: d.Label, Help: d.Help, Kind: kindName(d.Kind), Locked: s.locked[d.Name]}
			if f.Locked {
				f.Source = "Set by " + d.Env + " on the server"
			} else if st, ok := stored[d.Name]; ok {
				f.Changed = "Changed by " + st.Actor + " " + st.UpdatedAt.UTC().Format("2 Jan 2006 15:04") + " UTC"
			}
			switch d.Kind {
			case kindSecret:
				f.Set = *d.str(&c) != ""
			case kindBool:
				f.Checked = *d.flag(&c)
			default:
				f.Value = d.encode(&c)
			}
			if len(p.Fields) == 0 { // a section's first field is the address or token it can't work without
				p.On = f.Set || f.Value != ""
			}
			p.Fields = append(p.Fields, f)
		}
		out = append(out, p)
	}
	return out, nil
}

type settingChange struct {
	def    settingDef
	value  string // as stored; empty with remove
	remove bool
}

func (s *Server) uiSetConfig(w http.ResponseWriter, r *http.Request) {
	section := r.PostFormValue("section")
	if !slices.ContainsFunc(settingSections, func(sec settingSection) bool { return sec.Name == section }) {
		s.message(w, r, http.StatusBadRequest, "Nothing was saved", "That isn't a settings section.")
		return
	}
	ctx := r.Context()
	stored, err := s.storedSettings(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	next := s.withStored(stored)
	var changes []settingChange
	for _, d := range settingDefs {
		if d.Section != section || s.locked[d.Name] {
			continue
		}
		var v string
		switch d.Kind {
		case kindSecret:
			if r.PostFormValue("clear_"+d.Name) != "" {
				if _, ok := stored[d.Name]; ok {
					changes = append(changes, settingChange{def: d, remove: true})
					d.decode(&next, d.encode(&s.base))
				}
				continue
			}
			if v = strings.TrimSpace(r.PostFormValue(d.Name)); v == "" {
				continue // empty keeps the secret that's there
			}
		case kindBool:
			v = strconv.FormatBool(r.PostFormValue(d.Name) != "")
		case kindList:
			v = strings.Join(parseList(r.PostFormValue(d.Name), d.lower), "\n")
		case kindPEM:
			v = strings.TrimSpace(strings.ReplaceAll(r.PostFormValue(d.Name), "\r\n", "\n"))
		default:
			v = strings.TrimSpace(r.PostFormValue(d.Name))
			if d.url {
				v = cmp.Or(strings.TrimRight(v, "/"), d.encode(&s.base))
			}
		}
		if d.Kind != kindSecret && v == d.encode(&s.base) {
			// Back to what the server would use anyway, so keep no row.
			if _, ok := stored[d.Name]; ok {
				changes = append(changes, settingChange{def: d, remove: true})
			}
			d.decode(&next, v)
			continue
		}
		if d.Kind != kindSecret && v == d.encode(&next) {
			continue
		}
		changes = append(changes, settingChange{def: d, value: v})
		d.decode(&next, v)
	}
	if len(changes) == 0 {
		http.Redirect(w, r, "/settings?notice=config-unchanged#"+section, http.StatusSeeOther)
		return
	}
	refuse := func(err error) {
		s.message(w, r, http.StatusBadRequest, "That wasn't saved", strings.ToUpper(err.Error()[:1])+err.Error()[1:]+".")
	}
	for _, ch := range changes {
		if !ch.remove {
			if err := ch.def.check(ch.value); err != nil {
				refuse(err)
				return
			}
		}
	}
	if next.SAMLMetadata != "" && !strings.HasPrefix(next.SAMLMetadata, "https://") && !s.locked["saml_metadata"] {
		refuse(errors.New("the SAML metadata must be an https address"))
		return
	}
	if err := validateSettings(next); err != nil {
		refuse(err)
		return
	}
	// The check below signs in to the address with the secret, so a new address needs the secret
	// entered again. Otherwise a change of the address alone would send the kept secret to it.
	prev := s.conf()
	if next.LDAPURL != prev.LDAPURL && next.LDAPBindPassword != "" && (s.locked["ldap_bind_password"] || strings.TrimSpace(r.PostFormValue("ldap_bind_password")) == "") {
		refuse(errors.New("enter the bind password again to change the directory URL. If the password is set in the environment, set the URL there too"))
		return
	}
	if next.OIDCIssuer != prev.OIDCIssuer && next.OIDCClientSecret != "" && (s.locked["oidc_client_secret"] || strings.TrimSpace(r.PostFormValue("oidc_client_secret")) == "") {
		refuse(errors.New("enter the client secret again to change the issuer. If the secret is set in the environment, set the issuer there too"))
		return
	}
	// Requiring SCIM signs out everyone it hasn't provisioned, at once. An admin it doesn't know would
	// lock themselves out by saving it, and with no admin token there is no way back in.
	if email := principalOf(r).Email; next.SCIMRequired && !prev.SCIMRequired && email != "" {
		if ok, err := s.scimActive(ctx, email); err != nil {
			s.serverError(w, r, err)
			return
		} else if !ok {
			refuse(errors.New("SCIM hasn't provisioned " + email + ", so this would sign you out and keep you out. Provision yourself from the identity provider first, then turn it on"))
			return
		}
	}
	// A setting that can't reach the identity provider would lock people out, so try it first.
	if err := s.checkSignIn(ctx, section, next); err != nil {
		refuse(err)
		return
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	defer tx.Rollback()
	now, actor := s.now().Unix(), actorOf(r)
	var logged []event
	for _, ch := range changes {
		detail := ch.def.Label + " "
		switch {
		case ch.remove:
			_, err = tx.ExecContext(ctx, `DELETE FROM config WHERE name=?`, ch.def.Name)
			detail += "reset"
		default:
			value := ch.value
			if ch.def.Kind == kindSecret {
				if value, err = s.seal(value); err != nil {
					refuse(err)
					return
				}
				detail += "changed"
			} else if ch.def.Kind == kindPEM {
				detail += "changed"
			} else {
				detail += "set to " + strings.ReplaceAll(ch.value, "\n", ", ")
			}
			_, err = tx.ExecContext(ctx, `INSERT INTO config (name, value, actor, updated_at) VALUES (?,?,?,?)
				ON CONFLICT (name) DO UPDATE SET value=excluded.value, actor=excluded.actor, updated_at=excluded.updated_at`,
				ch.def.Name, value, actor, now)
		}
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		logged = append(logged, event{Actor: actor, IP: s.clientIP(r), Action: "setting", Rule: "config", Detail: detail})
	}
	if err := tx.Commit(); err != nil {
		s.serverError(w, r, err)
		return
	}
	for _, e := range logged {
		s.logEvent(ctx, e)
	}
	if err := s.applyStored(ctx); err != nil {
		s.serverError(w, r, err)
		return
	}
	http.Redirect(w, r, "/settings?notice=config-saved#"+section, http.StatusSeeOther)
}

// checkSignIn tries a sign-in method's settings before they're saved.
func (s *Server) checkSignIn(ctx context.Context, section string, c Config) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	switch {
	case section == "oidc" && c.OIDCIssuer != "":
		// The library's error quotes the response, so it goes to the log and not to the page. A
		// redirect to another address would make this a way to read from it.
		client := *s.plain
		client.CheckRedirect = func(next *http.Request, via []*http.Request) error {
			if len(via) >= 5 || next.URL.Host != via[0].URL.Host || next.URL.Scheme != via[0].URL.Scheme {
				return errors.New("the issuer redirects to another address")
			}
			return nil
		}
		if _, err := oidc.NewProvider(oidc.ClientContext(ctx, &client), c.OIDCIssuer); err != nil {
			slog.Warn("issuer check failed", "issuer", c.OIDCIssuer, "err", err)
			return fmt.Errorf("Pratique couldn't read the issuer's configuration at %s", c.OIDCIssuer)
		}
	case section == "saml" && c.SAMLMetadata != "":
		raw, err := s.fetchSAMLMetadata(ctx, c.SAMLMetadata)
		if err == nil {
			_, err = samlsp.ParseMetadata(raw)
		}
		if err != nil {
			return fmt.Errorf("Pratique couldn't read the identity provider's metadata: %v", err)
		}
	case section == "ldap" && c.LDAPURL != "":
		conn, err := s.ldapConnectWith(c)
		if err != nil {
			return fmt.Errorf("Pratique couldn't connect to the directory: %v", err)
		}
		defer conn.Close()
		if c.LDAPBindDN != "" {
			if err := conn.Bind(c.LDAPBindDN, c.LDAPBindPassword); err != nil {
				return fmt.Errorf("the directory refused the bind DN and password: %v", err)
			}
		}
	}
	return nil
}
