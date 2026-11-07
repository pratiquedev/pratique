package server

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

var lockSources = map[string][]*regexp.Regexp{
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

var lockSkipDirs = []string{"node_modules", ".git", ".venv", "venv", "vendor", "__pycache__", ".tox", "dist", "build"}

type lockFinding struct {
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
	return source
}

func isRequirements(base string) bool {
	return strings.HasSuffix(base, ".txt") && strings.Contains(base, "requirements")
}

// scanComposerLock reads only the fields Composer downloads from.
func scanComposerLock(r io.Reader, file, host string) ([]lockFinding, error) {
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
	var out []lockFinding
	for _, p := range append(doc.Packages, doc.PackagesDev...) {
		for _, u := range []string{p.Source.URL, p.Dist.URL} {
			if u != "" && !sourceAllowed(u, host) {
				escaped, _ := json.Marshal(u)
				line := 1 + bytes.Count(raw[:max(bytes.Index(raw, escaped), 0)], []byte("\n"))
				out = append(out, lockFinding{File: file, Line: line, Source: redactSource(u)})
			}
		}
	}
	return out, nil
}

func scanLockfile(r io.Reader, file, host string) ([]lockFinding, error) {
	base := filepath.Base(file)
	if base == "composer.lock" {
		return scanComposerLock(r, file, host)
	}
	patterns := lockSources[base]
	var out []lockFinding
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 16<<20)
	report := func(line int, source string) {
		if !sourceAllowed(source, host) {
			out = append(out, lockFinding{File: file, Line: line, Source: redactSource(source)})
		}
	}
	for n := 1; sc.Scan(); n++ {
		text := sc.Text()
		if isRequirements(base) {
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

// runLockcheck fails CI when a lockfile would fetch from anywhere but Pratique.
func runLockcheck(args []string) error {
	fl := flag.NewFlagSet("lockcheck", flag.ContinueOnError)
	registry := fl.String("registry", os.Getenv("PRATIQUE_PUBLIC_URL"), "Pratique's public URL")
	if err := fl.Parse(args); err != nil {
		return err
	}
	u, err := url.Parse(*registry)
	if err != nil || u.Host == "" {
		return errors.New("--registry must be Pratique's URL, such as https://pratique.example.com")
	}
	roots := fl.Args()
	if len(roots) == 0 {
		roots = []string{"."}
	}
	var findings []lockFinding
	scanned := 0
	scan := func(p string) error {
		base := filepath.Base(p)
		if _, known := lockSources[base]; !known && !isRequirements(base) {
			return nil
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		got, err := scanLockfile(f, p, u.Host)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		scanned++
		findings = append(findings, got...)
		return nil
	}
	for _, root := range roots {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if p != root && slices.Contains(lockSkipDirs, d.Name()) {
					return filepath.SkipDir
				}
				return nil
			}
			return scan(p)
		})
		if err != nil {
			return err
		}
	}
	for _, f := range findings {
		fmt.Printf("%s:%d: %s\n", f.File, f.Line, f.Source)
	}
	switch {
	case len(findings) > 0:
		return fmt.Errorf("%d source(s) bypass %s, across %d lockfile(s). Regenerate them with Pratique as the registry", len(findings), u.Host, scanned)
	case scanned == 0:
		return errors.New("no lockfiles found, so nothing was checked")
	}
	fmt.Printf("%d lockfile(s) checked. All sources use %s\n", scanned, u.Host)
	return nil
}
