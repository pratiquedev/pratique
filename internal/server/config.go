package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pratiquedev/pratique/internal/policy"

	"github.com/pratiquedev/pratique/internal/database"
	"gopkg.in/yaml.v3"
)

// fileConfig is pratique.yaml. Everything an environment variable can set can be set here, plus the
// settings otherwise made in the UI. Unknown keys are errors, so a typo can't silently weaken policy.
type fileConfig struct {
	Server struct {
		Listen       string `yaml:"listen,omitempty"`
		PublicURL    string `yaml:"public_url,omitempty"`
		Mode         string `yaml:"mode,omitempty"`
		TLSCert      string `yaml:"tls_cert,omitempty"`
		TLSKey       string `yaml:"tls_key,omitempty"`
		DataDir      string `yaml:"data_dir,omitempty"`
		TrustProxy   *bool  `yaml:"trust_proxy,omitempty"`
		AdminToken   string `yaml:"admin_token,omitempty"`
		AuditKey     string `yaml:"audit_key,omitempty"`
		SecretsKey   string `yaml:"secrets_key,omitempty"`
		MetricsToken string `yaml:"metrics_token,omitempty"`
		WebhookURL   string `yaml:"webhook_url,omitempty"`
	} `yaml:"server,omitempty"`
	SSO struct {
		Issuer       string   `yaml:"issuer,omitempty"`
		ClientID     string   `yaml:"client_id,omitempty"`
		ClientSecret string   `yaml:"client_secret,omitempty"`
		Allowed      []string `yaml:"allowed,omitempty"`
		Admins       []string `yaml:"admins,omitempty"`
		TrustEmail   *bool    `yaml:"trust_email,omitempty"`
		AdminGroups  []string `yaml:"admin_groups,omitempty"`
		SAML         struct {
			Metadata string `yaml:"metadata,omitempty"`
			EntityID string `yaml:"entity_id,omitempty"`
		} `yaml:"saml,omitempty"`
		LDAP struct {
			URL          string `yaml:"url,omitempty"`
			BindDN       string `yaml:"bind_dn,omitempty"`
			BindPassword string `yaml:"bind_password,omitempty"`
			UserBase     string `yaml:"user_base,omitempty"`
			UserFilter   string `yaml:"user_filter,omitempty"`
			EmailAttr    string `yaml:"email_attr,omitempty"`
			CA           string `yaml:"ca,omitempty"`
		} `yaml:"ldap,omitempty"`
		SCIM struct {
			Token    string `yaml:"token,omitempty"`
			Required *bool  `yaml:"required,omitempty"`
		} `yaml:"scim,omitempty"`
	} `yaml:"sso,omitempty"`
	Storage struct {
		DatabaseURL string `yaml:"database_url,omitempty"`
		S3          struct {
			Bucket    string `yaml:"bucket,omitempty"`
			Endpoint  string `yaml:"endpoint,omitempty"`
			Region    string `yaml:"region,omitempty"`
			Prefix    string `yaml:"prefix,omitempty"`
			AccessKey string `yaml:"access_key,omitempty"`
			SecretKey string `yaml:"secret_key,omitempty"`
			Insecure  *bool  `yaml:"insecure,omitempty"`
		} `yaml:"s3,omitempty"`
	} `yaml:"storage,omitempty"`
	Upstreams struct {
		NPM                    string   `yaml:"npm,omitempty"`
		PyPI                   string   `yaml:"pypi,omitempty"`
		PyPIFiles              string   `yaml:"pypi_files,omitempty"`
		Packagist              string   `yaml:"packagist,omitempty"`
		PackagistAPI           string   `yaml:"packagist_api,omitempty"`
		Go                     string   `yaml:"go,omitempty"`
		GoSumDB                string   `yaml:"go_sumdb,omitempty"`
		Maven                  string   `yaml:"maven,omitempty"`
		GradlePlugins          string   `yaml:"gradle_plugins,omitempty"`
		NuGet                  string   `yaml:"nuget,omitempty"`
		Terraform              string   `yaml:"terraform,omitempty"`
		OpenTofu               string   `yaml:"opentofu,omitempty"`
		ComposerDistHosts      []string `yaml:"composer_dist_hosts,omitempty"`
		TerraformDownloadHosts []string `yaml:"terraform_download_hosts,omitempty"`
		HelmRepos              []string `yaml:"helm_repos,omitempty"`
		HelmRegistries         []string `yaml:"helm_registries,omitempty"`
		HelmDownloadHosts      []string `yaml:"helm_download_hosts,omitempty"`
		GitHubToken            string   `yaml:"github_token,omitempty"`
	} `yaml:"upstreams,omitempty"`
	Access struct {
		RequireTokens  *bool             `yaml:"require_tokens,omitempty"`
		ClaimNeedsTeam *bool             `yaml:"claim_needs_team,omitempty"`
		Reserved       []string          `yaml:"reserved,omitempty"`
		ClientTokens   map[string]string `yaml:"client_tokens,omitempty"`
	} `yaml:"access,omitempty"`
	Quarantine struct {
		Default   string `yaml:"default,omitempty"`
		NPM       string `yaml:"npm,omitempty"`
		Python    string `yaml:"python,omitempty"`
		Composer  string `yaml:"composer,omitempty"`
		Go        string `yaml:"go,omitempty"`
		Maven     string `yaml:"maven,omitempty"`
		NuGet     string `yaml:"nuget,omitempty"`
		Terraform string `yaml:"terraform,omitempty"`
		OpenTofu  string `yaml:"opentofu,omitempty"`
		Helm      string `yaml:"helm,omitempty"`
		// A module version is as old as its commit's merge on GitHub. On unless this says false.
		ModuleCommitAge *bool             `yaml:"module_commit_age,omitempty"`
		Packages        []quarantineEntry `yaml:"packages,omitempty"`
	} `yaml:"quarantine,omitempty"`
	MetadataCache  string               `yaml:"metadata_cache,omitempty"`
	StorageCleanup *cleanupYAML         `yaml:"storage_cleanup,omitempty"`
	Rules          map[string]ruleEntry `yaml:"rules,omitempty"`
	Exceptions     []exceptionEntry     `yaml:"exceptions,omitempty"`
	Teams          []teamEntry          `yaml:"teams,omitempty"`
	ThreatFeeds    struct {
		OSV struct {
			Enabled *bool  `yaml:"enabled,omitempty"`
			URL     string `yaml:"url,omitempty"`
			FeedURL string `yaml:"feed_url,omitempty"`
		} `yaml:"osv,omitempty"`
		Custom []customFeed `yaml:"custom,omitempty"`
	} `yaml:"threat_feeds,omitempty"`
}

type quarantineEntry struct {
	Registry string `yaml:"registry"`
	Name     string `yaml:"name"`
	Hold     string `yaml:"hold"`
}

type ruleEntry struct {
	Action   string   `yaml:"action"`
	Severity string   `yaml:"severity,omitempty"` // cve
	Deny     []string `yaml:"deny,omitempty"`     // license
	Value    int      `yaml:"value,omitempty"`    // rules that count months or years
}

type teamEntry struct {
	Name       string               `yaml:"name"`
	Quarantine string               `yaml:"quarantine,omitempty"`
	Rules      map[string]ruleEntry `yaml:"rules,omitempty"`
	Tokens     []string             `yaml:"tokens,omitempty"` // names under access.client_tokens
	Groups     []string             `yaml:"groups,omitempty"` // identity provider groups whose people join
}

type exceptionEntry struct {
	Registry string `yaml:"registry"`
	Name     string `yaml:"name"`
	Version  string `yaml:"version"`
	Action   string `yaml:"action"`
	Reason   string `yaml:"reason"`
	Expires  string `yaml:"expires,omitempty"` // YYYY-MM-DD
}

// customFeed is an extra threat source, for your own list or a vendor's.
type customFeed struct {
	Name   string `yaml:"name"`
	URL    string `yaml:"url"`
	Format string `yaml:"format"` // blocklist or osv
}

// managedSettings is policy from the config file. It wins over the UI, which shows it read-only.
type managedSettings struct {
	File          string
	Hash          string
	Quarantine    map[string]time.Duration // "eco\x00name"; an empty name is the whole registry
	Rules         map[string]policy.Rule
	Exceptions    []policy.Override
	Feeds         []customFeed
	OSVDisabled   bool
	Teams         []team
	TokenTeams    map[string]string // a client token from this file, to its team
	Cleanup       *cleanupPolicy
	MetadataCache time.Duration
}

func registryToEco(r string) (string, bool) {
	switch strings.ToLower(r) {
	case "npm":
		return "npm", true
	case "python", "pypi":
		return "pypi", true
	case "composer", "packagist":
		return "composer", true
	case "go", "golang":
		return "go", true
	case "maven", "gradle":
		return "maven", true
	case "nuget", "dotnet":
		return "nuget", true
	case "terraform":
		return "terraform", true
	case "opentofu", "tofu":
		return "opentofu", true
	case "helm":
		return "helm", true
	}
	return "", false
}

var dayDuration = regexp.MustCompile(`^([0-9]+)d$`)

// parseHold reads 7d, 36h, or 0.
func parseHold(v string) (time.Duration, error) {
	var d time.Duration
	var err error
	if m := dayDuration.FindStringSubmatch(v); m != nil {
		days, convErr := strconv.Atoi(m[1])
		d, err = time.Duration(days)*24*time.Hour, convErr
	} else if v == "0" {
		d = 0
	} else {
		d, err = time.ParseDuration(v)
	}
	if err != nil || d < 0 || d > maxQuarantine {
		return 0, fmt.Errorf("%q must be a duration such as 7d or 36h, up to 365d", v)
	}
	return d, nil
}

var configVar = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// expandVars fills in ${VAR} and leaves any other $ alone, because passwords can contain one. A
// variable that isn't set is an error: a typo mustn't quietly turn a token or a setting off.
func expandVars(value string) (string, error) {
	var missing string
	out := configVar.ReplaceAllStringFunc(value, func(m string) string {
		name := configVar.FindStringSubmatch(m)[1]
		v, ok := os.LookupEnv(name)
		if !ok && missing == "" {
			missing = name
		}
		return v
	})
	if missing != "" {
		return "", fmt.Errorf("the environment variable %s isn't set. Set it, or remove the setting that uses it", missing)
	}
	return out, nil
}

// parseConfigFile reads and validates a file, expanding ${VAR} in values, so secrets can stay out of
// it. Expansion runs on values, after parsing, so a variable's contents can't change the structure.
func parseConfigFile(path string) (*fileConfig, *managedSettings, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	var f fileConfig
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil && !errors.Is(err, io.EOF) {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	sum := sha256.Sum256(raw)
	m := &managedSettings{File: path, Hash: hex.EncodeToString(sum[:]), Quarantine: map[string]time.Duration{}, Rules: map[string]policy.Rule{}}

	if c := f.StorageCleanup; c != nil {
		p := cleanupPolicy{Enabled: c.Enabled, UnusedDays: c.UnusedDays, KeepNewest: c.KeepNewest, UndeliveredDays: c.UndeliveredDays, MaxGB: c.MaxGB, BuildDays: c.BuildDays}
		if problem := p.validate(); problem != "" {
			return nil, nil, fmt.Errorf("storage_cleanup: %s", problem)
		}
		m.Cleanup = &p
	}
	if f.MetadataCache != "" {
		d, err := time.ParseDuration(f.MetadataCache)
		if err != nil || d < minMetadataCache || d > maxMetadataCache {
			return nil, nil, fmt.Errorf("metadata_cache: %q must be a duration such as 30m or 6h, from 1m up to 24h", f.MetadataCache)
		}
		m.MetadataCache = d
	}
	for eco, v := range map[string]string{"npm": f.Quarantine.NPM, "pypi": f.Quarantine.Python, "composer": f.Quarantine.Composer, "go": f.Quarantine.Go, "maven": f.Quarantine.Maven, "nuget": f.Quarantine.NuGet, "terraform": f.Quarantine.Terraform, "opentofu": f.Quarantine.OpenTofu, "helm": f.Quarantine.Helm} {
		if v == "" {
			continue
		}
		d, err := parseHold(v)
		if err != nil {
			return nil, nil, fmt.Errorf("quarantine.%s: %w", ecoLabel(eco), err)
		}
		m.Quarantine[eco+"\x00"] = d
	}
	for i, q := range f.Quarantine.Packages {
		eco, ok := registryToEco(q.Registry)
		if !ok {
			return nil, nil, fmt.Errorf("quarantine.packages[%d]: unknown registry %q", i, q.Registry)
		}
		name := policy.NormalizeName(eco, q.Name)
		if !validName(eco, name) {
			return nil, nil, fmt.Errorf("quarantine.packages[%d]: invalid package name %q", i, q.Name)
		}
		d, err := parseHold(q.Hold)
		if err != nil {
			return nil, nil, fmt.Errorf("quarantine.packages[%d]: %w", i, err)
		}
		m.Quarantine[eco+"\x00"+name] = d
	}
	for code, r := range f.Rules {
		def, ok := ruleDefByCode(code)
		if !ok {
			if code == "suspicious-code" {
				return nil, nil, errors.New("rules: suspicious-code has been removed, because Pratique no longer reads inside releases. Delete this rule")
			}
			return nil, nil, fmt.Errorf("rules: unknown rule %q. Known rules: %s", code, strings.Join(ruleCodes(), ", "))
		}
		if !def.ValidMode(r.Action) {
			return nil, nil, fmt.Errorf("rules.%s: action must be one of %s", code, strings.Join(def.ModeList(), ", "))
		}
		param := def.DefaultParam
		switch {
		case def.ParamKind == "severity":
			if r.Severity != "" {
				param = strings.ToLower(r.Severity)
			}
			if _, ok := policy.SeverityRank[param]; !ok || param == "medium" {
				return nil, nil, fmt.Errorf("rules.%s: severity must be low, moderate, high or critical", code)
			}
		case def.ParamKind == "number":
			if r.Value != 0 {
				param = strconv.Itoa(r.Value)
			}
			if problem := def.ValidParam(param); problem != "" {
				return nil, nil, fmt.Errorf("rules.%s: value must be a whole number from 1 to 120", code)
			}
		case code == "license":
			param = strings.Join(r.Deny, ",")
		case r.Severity != "" || len(r.Deny) > 0 || r.Value != 0:
			return nil, nil, fmt.Errorf("rules.%s: this rule only takes an action", code)
		}
		m.Rules[code] = policy.Rule{RuleDef: def, Mode: r.Action, Param: param, Actor: "config file", Managed: true}
	}
	m.TokenTeams = map[string]string{}
	seenTeams := map[string]bool{}
	for i, e := range f.Teams {
		if !teamNameRe.MatchString(e.Name) || seenTeams[e.Name] {
			return nil, nil, fmt.Errorf("teams[%d]: %q needs a unique name of letters, numbers, spaces, dots, dashes and underscores", i, e.Name)
		}
		seenTeams[e.Name] = true
		t := team{Name: e.Name, Managed: true, Actor: "config file", Rules: map[string]teamRule{}}
		if e.Quarantine != "" {
			d, err := parseHold(e.Quarantine)
			if err != nil {
				return nil, nil, fmt.Errorf("teams[%d].quarantine: %w", i, err)
			}
			t.Quarantine = &d
		}
		t.Groups = e.Groups
		for code, r := range e.Rules {
			var def policy.RuleDef
			known := false
			for _, d := range policy.RuleDefs {
				if d.Code == code {
					def, known = d, true
				}
			}
			if !known {
				return nil, nil, fmt.Errorf("teams[%d].rules: unknown rule %q", i, code)
			}
			if !def.ValidMode(r.Action) {
				return nil, nil, fmt.Errorf("teams[%d].rules.%s: action must be one of %s", i, code, strings.Join(def.ModeList(), ", "))
			}
			param := ""
			switch {
			case r.Severity != "":
				param = strings.ToLower(r.Severity)
			case r.Value != 0:
				param = strconv.Itoa(r.Value)
			case len(r.Deny) > 0:
				param = strings.Join(r.Deny, ",")
			}
			if param != "" {
				if problem := def.ValidParam(param); problem != "" || def.ParamLabel == "" {
					return nil, nil, fmt.Errorf("teams[%d].rules.%s: that setting doesn't fit this rule", i, code)
				}
			}
			t.Rules[code] = teamRule{r.Action, param}
		}
		for _, tok := range e.Tokens {
			if _, ok := f.Access.ClientTokens[tok]; !ok {
				return nil, nil, fmt.Errorf("teams[%d].tokens: %q isn't listed under access.client_tokens", i, tok)
			}
			m.TokenTeams[tok] = e.Name
		}
		m.Teams = append(m.Teams, t)
	}
	for i, e := range f.Exceptions {
		eco, ok := registryToEco(e.Registry)
		if !ok {
			return nil, nil, fmt.Errorf("exceptions[%d]: unknown registry %q", i, e.Registry)
		}
		name := policy.NormalizeName(eco, e.Name)
		if !validName(eco, name) || !versionRe.MatchString(e.Version) {
			return nil, nil, fmt.Errorf("exceptions[%d]: invalid package or version: %s %s", i, e.Name, e.Version)
		}
		if e.Action != "allow" && e.Action != "block" {
			return nil, nil, fmt.Errorf("exceptions[%d]: action must be allow or block", i)
		}
		if strings.TrimSpace(e.Reason) == "" {
			return nil, nil, fmt.Errorf("exceptions[%d]: %s needs a reason, so the audit log explains it", i, e.Name)
		}
		o := policy.Override{Eco: eco, Name: name, Version: e.Version, Action: e.Action, Reason: e.Reason, Actor: "config file", Managed: true}
		if e.Expires != "" {
			t, err := time.Parse("2006-01-02", e.Expires)
			if err != nil {
				return nil, nil, fmt.Errorf("exceptions[%d]: expires must look like 2027-01-31", i)
			}
			if e.Action == "block" {
				return nil, nil, fmt.Errorf("exceptions[%d]: a block lasts until it's removed, so it can't have an expiry", i)
			}
			o.ExpiresAt = t.AddDate(0, 0, 1) // through the end of that day
		}
		m.Exceptions = append(m.Exceptions, o)
	}
	seenFeeds := map[string]bool{}
	for i, c := range f.ThreatFeeds.Custom {
		if c.URL, err = expandVars(c.URL); err != nil {
			return nil, nil, fmt.Errorf("threat_feeds.custom[%d]: %w", i, err)
		}
		if !feedNameRe.MatchString(c.Name) || seenFeeds[c.Name] {
			return nil, nil, fmt.Errorf("threat_feeds.custom[%d]: name must be unique, with letters, numbers and dashes", i)
		}
		seenFeeds[c.Name] = true
		if c.Format != "blocklist" && c.Format != "osv" {
			return nil, nil, fmt.Errorf("threat_feeds.custom[%d]: format must be blocklist or osv", i)
		}
		if !feedURLAllowed(c.URL) {
			return nil, nil, fmt.Errorf("threat_feeds.custom[%d]: url must be https (http only for localhost)", i)
		}
		m.Feeds = append(m.Feeds, c)
	}
	if f.ThreatFeeds.OSV.Enabled != nil && !*f.ThreatFeeds.OSV.Enabled {
		m.OSVDisabled = true
	}
	return &f, m, nil
}

// applyConfigToEnv feeds server settings through the same code and validation as environment
// variables. A variable that's already set wins, so one deployment can override a shared file.
func applyConfigToEnv(f *fileConfig) error {
	var failed error
	// Lists are expanded one item at a time, so a comma in a variable can't add an item to the list.
	list := func(key string, items []string) string {
		if os.Getenv(key) != "" {
			return ""
		}
		out := make([]string, 0, len(items))
		for _, item := range items {
			v, err := expandVars(item)
			if err == nil && strings.Contains(v, ",") {
				err = errors.New("a value in a list can't contain a comma")
			}
			if err != nil && failed == nil {
				failed = fmt.Errorf("%s: %w", key, err)
			}
			out = append(out, v)
		}
		return strings.Join(out, ",")
	}
	boolText := func(b *bool) string {
		if b == nil {
			return ""
		}
		return strconv.FormatBool(*b)
	}
	tokens := make([]string, 0, len(f.Access.ClientTokens))
	for name, tok := range f.Access.ClientTokens {
		tokens = append(tokens, name+":"+tok)
	}
	sort.Strings(tokens)
	for key, value := range map[string]string{
		"PRATIQUE_LISTEN":             f.Server.Listen,
		"PRATIQUE_PUBLIC_URL":         f.Server.PublicURL,
		"PRATIQUE_DATA":               f.Server.DataDir,
		"PRATIQUE_MODE":               f.Server.Mode,
		"PRATIQUE_TLS_CERT":           f.Server.TLSCert,
		"PRATIQUE_TLS_KEY":            f.Server.TLSKey,
		"PRATIQUE_TRUST_PROXY":        boolText(f.Server.TrustProxy),
		"PRATIQUE_ADMIN_TOKEN":        f.Server.AdminToken,
		"PRATIQUE_AUDIT_KEY":          f.Server.AuditKey,
		"PRATIQUE_SECRETS_KEY":        f.Server.SecretsKey,
		"PRATIQUE_METRICS_TOKEN":      f.Server.MetricsToken,
		"PRATIQUE_WEBHOOK_URL":        f.Server.WebhookURL,
		"PRATIQUE_OIDC_ISSUER":        f.SSO.Issuer,
		"PRATIQUE_OIDC_CLIENT_ID":     f.SSO.ClientID,
		"PRATIQUE_OIDC_CLIENT_SECRET": f.SSO.ClientSecret,
		"PRATIQUE_OIDC_TRUST_EMAIL":   boolText(f.SSO.TrustEmail),
		"PRATIQUE_SAML_METADATA":      f.SSO.SAML.Metadata,
		"PRATIQUE_SAML_ENTITY_ID":     f.SSO.SAML.EntityID,
		"PRATIQUE_LDAP_URL":           f.SSO.LDAP.URL,
		"PRATIQUE_LDAP_BIND_DN":       f.SSO.LDAP.BindDN,
		"PRATIQUE_LDAP_BIND_PASSWORD": f.SSO.LDAP.BindPassword,
		"PRATIQUE_LDAP_USER_BASE":     f.SSO.LDAP.UserBase,
		"PRATIQUE_LDAP_USER_FILTER":   f.SSO.LDAP.UserFilter,
		"PRATIQUE_LDAP_EMAIL_ATTR":    f.SSO.LDAP.EmailAttr,
		"PRATIQUE_LDAP_CA":            f.SSO.LDAP.CA,
		"PRATIQUE_SCIM_TOKEN":         f.SSO.SCIM.Token,
		"PRATIQUE_SCIM_REQUIRED":      boolText(f.SSO.SCIM.Required),
		"PRATIQUE_DATABASE_URL":       f.Storage.DatabaseURL,
		"PRATIQUE_S3_BUCKET":          f.Storage.S3.Bucket,
		"PRATIQUE_S3_ENDPOINT":        f.Storage.S3.Endpoint,
		"PRATIQUE_S3_REGION":          f.Storage.S3.Region,
		"PRATIQUE_S3_PREFIX":          f.Storage.S3.Prefix,
		"PRATIQUE_S3_ACCESS_KEY":      f.Storage.S3.AccessKey,
		"PRATIQUE_S3_SECRET_KEY":      f.Storage.S3.SecretKey,
		"PRATIQUE_S3_INSECURE":        boolText(f.Storage.S3.Insecure),
		"PRATIQUE_NPM_UPSTREAM":       f.Upstreams.NPM,
		"PRATIQUE_PYPI_UPSTREAM":      f.Upstreams.PyPI,
		"PRATIQUE_PYPI_FILES":         f.Upstreams.PyPIFiles,
		"PRATIQUE_PACKAGIST_URL":      f.Upstreams.Packagist,
		"PRATIQUE_GO_UPSTREAM":        f.Upstreams.Go,
		"PRATIQUE_GO_SUMDB":           f.Upstreams.GoSumDB,
		"PRATIQUE_PACKAGIST_API":      f.Upstreams.PackagistAPI,
		"PRATIQUE_REQUIRE_TOKENS":     boolText(f.Access.RequireTokens),
		"PRATIQUE_CLAIM_NEEDS_TEAM":   boolText(f.Access.ClaimNeedsTeam),
		"PRATIQUE_QUARANTINE":         holdAsGoDuration(f.Quarantine.Default),
		"PRATIQUE_OSV_URL":            f.ThreatFeeds.OSV.URL,
		"PRATIQUE_OSV_FEED_URL":       f.ThreatFeeds.OSV.FeedURL,

		"PRATIQUE_MAVEN_UPSTREAM":          f.Upstreams.Maven,
		"PRATIQUE_GRADLE_PLUGINS_UPSTREAM": f.Upstreams.GradlePlugins,
		"PRATIQUE_NUGET_UPSTREAM":          f.Upstreams.NuGet,
		"PRATIQUE_TERRAFORM_UPSTREAM":      f.Upstreams.Terraform,
		"PRATIQUE_OPENTOFU_UPSTREAM":       f.Upstreams.OpenTofu,
		"PRATIQUE_GITHUB_TOKEN":            f.Upstreams.GitHubToken,
		"PRATIQUE_MODULE_COMMIT_AGE":       boolSetting(f.Quarantine.ModuleCommitAge),
	} {
		if os.Getenv(key) != "" {
			continue
		}
		value, err := expandVars(value)
		if err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		if value != "" {
			os.Setenv(key, value)
		}
	}
	for key, value := range map[string]string{
		"PRATIQUE_OIDC_ALLOWED":             list("PRATIQUE_OIDC_ALLOWED", f.SSO.Allowed),
		"PRATIQUE_ADMINS":                   list("PRATIQUE_ADMINS", f.SSO.Admins),
		"PRATIQUE_ADMIN_GROUPS":             list("PRATIQUE_ADMIN_GROUPS", f.SSO.AdminGroups),
		"PRATIQUE_COMPOSER_DIST_HOSTS":      list("PRATIQUE_COMPOSER_DIST_HOSTS", f.Upstreams.ComposerDistHosts),
		"PRATIQUE_TERRAFORM_DOWNLOAD_HOSTS": list("PRATIQUE_TERRAFORM_DOWNLOAD_HOSTS", f.Upstreams.TerraformDownloadHosts),
		"PRATIQUE_HELM_REPOS":               list("PRATIQUE_HELM_REPOS", f.Upstreams.HelmRepos),
		"PRATIQUE_HELM_REGISTRIES":          list("PRATIQUE_HELM_REGISTRIES", f.Upstreams.HelmRegistries),
		"PRATIQUE_HELM_DOWNLOAD_HOSTS":      list("PRATIQUE_HELM_DOWNLOAD_HOSTS", f.Upstreams.HelmDownloadHosts),
		"PRATIQUE_RESERVED":                 list("PRATIQUE_RESERVED", f.Access.Reserved),
		"PRATIQUE_CLIENT_TOKENS":            list("PRATIQUE_CLIENT_TOKENS", tokens),
	} {
		if value != "" {
			os.Setenv(key, value)
		}
	}
	return failed
}

func holdAsGoDuration(v string) string {
	if v == "" {
		return ""
	}
	d, err := parseHold(v)
	if err != nil {
		return v // configFromEnv reports it
	}
	return d.String()
}

// loadConfigFile finds the file named by --config or PRATIQUE_CONFIG. No file is fine.
func loadConfigFile(path string) (*managedSettings, error) {
	if path == "" {
		path = os.Getenv("PRATIQUE_CONFIG")
	}
	if path == "" {
		return nil, nil
	}
	f, m, err := parseConfigFile(path)
	if err != nil {
		return nil, err
	}
	if err := applyConfigToEnv(f); err != nil {
		return nil, err
	}
	return m, nil
}

func ruleDefByCode(code string) (policy.RuleDef, bool) {
	for _, d := range policy.RuleDefs {
		if d.Code == code {
			return d, true
		}
	}
	return policy.RuleDef{}, false
}

func ruleCodes() []string {
	out := make([]string, 0, len(policy.RuleDefs))
	for _, d := range policy.RuleDefs {
		out = append(out, d.Code)
	}
	return out
}

// recordConfigLoad writes to the audit log when the file's contents change, so policy-as-code
// changes are as traceable as clicks in the UI.
func (s *Server) recordConfigLoad(ctx context.Context) {
	m := s.cfg.Managed
	if m == nil {
		return
	}
	var last string
	if err := s.db.QueryRowContext(ctx, `SELECT detail FROM events WHERE action='setting' AND rule='config-file' ORDER BY id DESC LIMIT 1`).Scan(&last); err == nil && strings.Contains(last, m.Hash) {
		return
	}
	s.logEvent(ctx, event{Actor: "config file", Action: "setting", Rule: "config-file", Detail: "loaded " + filepath.Base(m.File) + ", sha256:" + m.Hash})
}

// runConfig implements `pratique config check FILE` and `pratique config export`.
func runConfig(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: pratique config check FILE | pratique config export")
	}
	switch args[0] {
	case "check":
		if len(args) != 2 {
			return errors.New("usage: pratique config check FILE")
		}
		f, m, err := parseConfigFile(args[1])
		if err != nil {
			return err
		}
		if err := applyConfigToEnv(f); err != nil {
			return err
		}
		if _, err := configFromEnv(); err != nil {
			return err
		}
		fmt.Printf("%s is valid: %d quarantine settings, %d rules, %d exceptions, %d custom feeds\n", args[1], len(m.Quarantine), len(m.Rules), len(m.Exceptions), len(m.Feeds))
		return nil
	case "export":
		return runConfigExport()
	}
	return errors.New("usage: pratique config check FILE | pratique config export")
}

// exportTeams adds teams to an export. Their tokens stay out of the file, because tokens made in the UI
// are secrets stored as hashes, so they keep their team through the database.
func exportTeams(ctx context.Context, db *database.DB, f *fileConfig) error {
	rows, err := db.QueryContext(ctx, `SELECT name, coalesce(quarantine_seconds, -1) FROM teams ORDER BY name`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var e teamEntry
		var seconds int64
		if err := rows.Scan(&e.Name, &seconds); err != nil {
			rows.Close()
			return err
		}
		if seconds >= 0 {
			e.Quarantine = (time.Duration(seconds) * time.Second).String()
		}
		f.Teams = append(f.Teams, e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for i := range f.Teams {
		rows, err := db.QueryContext(ctx, `SELECT code, mode, param FROM team_rules WHERE team=? ORDER BY code`, f.Teams[i].Name)
		if err != nil {
			return err
		}
		for rows.Next() {
			var code, mode, param string
			if err := rows.Scan(&code, &mode, &param); err != nil {
				rows.Close()
				return err
			}
			e := ruleEntry{Action: mode}
			if code == "license" {
				e.Deny = csvList(param)
			} else if n, err := strconv.Atoi(param); err == nil {
				e.Value = n
			} else {
				e.Severity = param
			}
			if f.Teams[i].Rules == nil {
				f.Teams[i].Rules = map[string]ruleEntry{}
			}
			f.Teams[i].Rules[code] = e
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
	}
	return nil
}

// runConfigExport prints what's been set in the UI as YAML, as a starting point for managing it in
// a file. Secrets aren't included, and exceptions keep their expiry.
type cleanupYAML struct {
	Enabled         bool `yaml:"enabled"`
	UnusedDays      int  `yaml:"unused_days"`
	KeepNewest      int  `yaml:"keep_newest"`
	UndeliveredDays int  `yaml:"undelivered_days"`
	MaxGB           int  `yaml:"max_gb"`
	BuildDays       int  `yaml:"build_days"`
}

func runConfigExport() error {
	cfg, err := configFromEnv()
	if err != nil {
		return err
	}
	db, err := database.Open(cfg.DatabaseURL, filepath.Join(cfg.DataDir, "pratique.db"))
	if err != nil {
		return err
	}
	defer db.Close()
	ctx := context.Background()
	var f fileConfig
	f.Quarantine.Default = cfg.Quarantine.String()
	f.Access.Reserved = cfg.Reserved
	var cacheSeconds int64
	if err := db.QueryRowContext(ctx, `SELECT seconds FROM settings WHERE name='metadata_cache'`).Scan(&cacheSeconds); err == nil {
		f.MetadataCache = (time.Duration(cacheSeconds) * time.Second).String()
	} else if !errors.Is(err, sql.ErrNoRows) {
		return err
	}

	rows, err := db.QueryContext(ctx, `SELECT eco, name, seconds FROM quarantine ORDER BY eco, name`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var eco, name string
		var secs int64
		if err := rows.Scan(&eco, &name, &secs); err != nil {
			rows.Close()
			return err
		}
		hold := (time.Duration(secs) * time.Second).String()
		switch {
		case name != "":
			f.Quarantine.Packages = append(f.Quarantine.Packages, quarantineEntry{ecoYAML(eco), name, hold})
		case eco == "npm":
			f.Quarantine.NPM = hold
		case eco == "pypi":
			f.Quarantine.Python = hold
		case eco == "composer":
			f.Quarantine.Composer = hold
		case eco == "go":
			f.Quarantine.Go = hold
		case eco == "maven":
			f.Quarantine.Maven = hold
		case eco == "nuget":
			f.Quarantine.NuGet = hold
		case eco == "terraform":
			f.Quarantine.Terraform = hold
		case eco == "opentofu":
			f.Quarantine.OpenTofu = hold
		case eco == "helm":
			f.Quarantine.Helm = hold
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	var c cleanupYAML
	err = db.QueryRowContext(ctx, `SELECT enabled, unused_days, keep_newest, undelivered_days, max_gb, build_days FROM cleanup_policy WHERE id=1`).
		Scan(&c.Enabled, &c.UnusedDays, &c.KeepNewest, &c.UndeliveredDays, &c.MaxGB, &c.BuildDays)
	if err == nil {
		f.StorageCleanup = &c
	} else if !errors.Is(err, sql.ErrNoRows) {
		return err
	}

	if err := exportTeams(ctx, db, &f); err != nil {
		return err
	}

	rows, err = db.QueryContext(ctx, `SELECT code, mode, param FROM rules ORDER BY code`)
	if err != nil {
		return err
	}
	f.Rules = map[string]ruleEntry{}
	for rows.Next() {
		var code, mode, param string
		if err := rows.Scan(&code, &mode, &param); err != nil {
			rows.Close()
			return err
		}
		e := ruleEntry{Action: mode}
		if code == "license" {
			e.Deny = csvList(param)
		} else if n, err := strconv.Atoi(param); err == nil {
			e.Value = n
		} else if param != "" {
			e.Severity = param
		}
		f.Rules[code] = e
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	now := time.Now().Unix()
	rows, err = db.QueryContext(ctx, `SELECT eco, name, version, action, reason, coalesce(expires_at, 0) FROM overrides
		WHERE expires_at IS NULL OR expires_at>? ORDER BY eco, name, version`, now)
	if err != nil {
		return err
	}
	for rows.Next() {
		var eco, name, version, action, reason string
		var expires int64
		if err := rows.Scan(&eco, &name, &version, &action, &reason, &expires); err != nil {
			rows.Close()
			return err
		}
		e := exceptionEntry{Registry: ecoYAML(eco), Name: name, Version: version, Action: action, Reason: reason}
		if expires > 0 {
			e.Expires = time.Unix(expires, 0).UTC().Format("2006-01-02")
		}
		f.Exceptions = append(f.Exceptions, e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	fmt.Println("# Exported from Pratique. Secrets aren't included: use ${VAR} for those.")
	enc := yaml.NewEncoder(os.Stdout)
	enc.SetIndent(2)
	defer enc.Close()
	return enc.Encode(f)
}

func ecoYAML(eco string) string {
	if eco == "pypi" {
		return "python"
	}
	return eco
}

// boolSetting turns an optional yaml switch into its variable's value. Unset stays unset.
func boolSetting(b *bool) string {
	if b == nil {
		return ""
	}
	return strconv.FormatBool(*b)
}
