// Package lockfile finds where the packages in a lockfile come from, so a CI check can refuse any source
// that bypasses the registry.
package lockfile

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
)

var Sources = map[string][]*regexp.Regexp{
	"package-lock.json":   {regexp.MustCompile(`"resolved":\s*"([^"]+)"`)},
	"npm-shrinkwrap.json": {regexp.MustCompile(`"resolved":\s*"([^"]+)"`)},
	// Yarn Berry writes `resolution: "name@url"`. Registry packages there say npm:, which isn't a source.
	"yarn.lock":      {regexp.MustCompile(`^\s*resolved:?\s+"?([^"\s]+)"?`), regexp.MustCompile(`^\s*resolution:\s+"[^"]*?@((?:[a-z+]+://|git@)[^"]+)"`)},
	"pnpm-lock.yaml": {regexp.MustCompile(`tarball:\s*([^\s,}]+)`), regexp.MustCompile(`repo:\s*([^\s,}]+)`)},
	"uv.lock":        {regexp.MustCompile(`\b(?:registry|url|git)\s*=\s*"([^"]+)"`)},
	"poetry.lock":    {regexp.MustCompile(`^\s*url\s*=\s*"([^"]+)"`)},
	"composer.lock":  nil, // parsed as JSON, because funding and homepage links also use "url"
}

var (
	reqFlag   = regexp.MustCompile(`^(?:--index-url|--extra-index-url|--find-links|-i|-f)[=\s]+(\S+)`)
	reqSource = regexp.MustCompile(`(?:^|[\s@])((?:git\+|hg\+|svn\+|bzr\+)?(?:https?|ssh|git)://\S+)`)
)

var SkipDirs = []string{"node_modules", ".git", ".venv", "venv", "vendor", "__pycache__", ".tox", "dist", "build"}

type Finding struct {
	File   string
	Line   int
	Source string
}

// sourceAllowed accepts only http(s) URLs on the registry host. Local paths aren't network sources.
func sourceAllowed(source, host string) bool {
	if strings.HasPrefix(source, ".") || strings.HasPrefix(source, "/") || strings.HasPrefix(source, "file:") {
		return true
	}
	u, err := url.Parse(source)
	if err != nil {
		return false
	}
	return (u.Scheme == "http" || u.Scheme == "https") && strings.EqualFold(u.Host, host)
}

// redactSource removes credentials, so CI logs don't capture them.
func redactSource(source string) string {
	if u, err := url.Parse(source); err == nil && u.User != nil {
		u.User = url.User("REDACTED")
		return u.String()
	}
	// A Terraform source such as git::https://user:secret@host/repo isn't a URL as a whole.
	return credentialsRe.ReplaceAllString(source, "://REDACTED@")
}

var credentialsRe = regexp.MustCompile(`://[^/@\s]+@`)

func IsRequirements(base string) bool {
	return strings.HasSuffix(base, ".txt") && strings.Contains(base, "requirements")
}

// scanComposerLock reads only the fields Composer downloads from.
func scanComposerLock(r io.Reader, file, host string) ([]Finding, error) {
	raw, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	type source struct {
		URL string `json:"url"`
	}
	type pkg struct {
		Source source `json:"source"`
		Dist   source `json:"dist"`
	}
	var doc struct {
		Packages    []pkg `json:"packages"`
		PackagesDev []pkg `json:"packages-dev"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("composer.lock isn't valid JSON: %w", err)
	}
	var out []Finding
	for _, p := range append(doc.Packages, doc.PackagesDev...) {
		for _, u := range []string{p.Source.URL, p.Dist.URL} {
			if u != "" && !sourceAllowed(u, host) {
				escaped, _ := json.Marshal(u)
				line := 1 + bytes.Count(raw[:max(bytes.Index(raw, escaped), 0)], []byte("\n"))
				out = append(out, Finding{File: file, Line: line, Source: redactSource(u)})
			}
		}
	}
	return out, nil
}

// TerraformModules is where "terraform init" writes the modules it installed, under a project's
// .terraform folder. Terraform has no lock file for modules, so this is the only list of them.
var TerraformModules = filepath.Join("modules", "modules.json")

// TerraformRegistries are the registries whose modules and providers Pratique serves, by the name
// Pratique gives each.
var TerraformRegistries = map[string]string{"registry.terraform.io": "terraform", "registry.opentofu.org": "opentofu"}

// TerraformSource splits an address such as registry.terraform.io/hashicorp/aws into Pratique's name
// for the registry and the rest. ok is false for any other registry or kind of source.
func TerraformSource(source string) (eco, name string, ok bool) {
	host, name, _ := strings.Cut(source, "/")
	eco, ok = TerraformRegistries[host]
	return eco, name, ok
}

// scanTerraformModules reports the modules that Terraform downloaded from anywhere but the public
// registry: a git repository, an archive, or another registry. Those never pass through Pratique.
func scanTerraformModules(r io.Reader, file string) ([]Finding, error) {
	raw, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Modules []struct{ Source string }
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("modules.json isn't valid JSON: %w", err)
	}
	var out []Finding
	for _, m := range doc.Modules {
		if m.Source == "" || strings.HasPrefix(m.Source, ".") || strings.HasPrefix(m.Source, "/") {
			continue
		}
		if _, _, ok := TerraformSource(m.Source); ok {
			continue
		}
		escaped, _ := json.Marshal(m.Source)
		line := 1 + bytes.Count(raw[:max(bytes.Index(raw, escaped), 0)], []byte("\n"))
		out = append(out, Finding{File: file, Line: line, Source: redactSource(m.Source)})
	}
	return out, nil
}

func Scan(r io.Reader, file, host string) ([]Finding, error) {
	base := filepath.Base(file)
	if base == "composer.lock" {
		return scanComposerLock(r, file, host)
	}
	if base == "modules.json" {
		return scanTerraformModules(r, file)
	}
	patterns := Sources[base]
	var out []Finding
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 16<<20)
	report := func(line int, source string) {
		if !sourceAllowed(source, host) {
			out = append(out, Finding{File: file, Line: line, Source: redactSource(source)})
		}
	}
	for n := 1; sc.Scan(); n++ {
		text := sc.Text()
		if IsRequirements(base) {
			text = strings.TrimSpace(text)
			if strings.HasPrefix(text, "#") {
				continue
			}
			if m := reqFlag.FindStringSubmatch(text); m != nil {
				report(n, m[1])
				continue
			}
			if m := reqSource.FindStringSubmatch(text); m != nil {
				report(n, m[1])
			}
			continue
		}
		for _, re := range patterns {
			for _, m := range re.FindAllStringSubmatch(text, -1) {
				report(n, m[1])
			}
		}
	}
	return out, sc.Err()
}
