package policy

import (
	"regexp"
	"strings"
)

// NormalizePyPI implements the PEP 503 name normalization.
func NormalizePyPI(name string) string {
	return strings.ToLower(pypiSep.ReplaceAllString(name, "-"))
}

func NormalizeName(eco, name string) string {
	switch eco {
	case "pypi":
		return NormalizePyPI(name)
	case "composer", "nuget", "terraform", "opentofu":
		return strings.ToLower(name)
	}
	return name
}

var pypiSep = regexp.MustCompile(`[-_.]+`)

// CanonicalVersion returns the form that a client treats as the same release, so two spellings of one
// version can't both be published, and a malware report matches the file whatever spelling it uses.
func CanonicalVersion(eco, v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	switch eco {
	case "npm", "nuget":
		v, _, _ = strings.Cut(v, "+") // build metadata doesn't make a different release in semver
	case "pypi":
		if c, ok := pep440Canonical(v); ok {
			return c
		}
	}
	return trimV(v)
}

var pep440 = regexp.MustCompile(`^v?(?:(\d+)!)?(\d+(?:\.\d+)*)` +
	`(?:[-_.]?(a|b|c|rc|alpha|beta|pre|preview)[-_.]?(\d+)?)?` +
	`(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d+)?)?` +
	`(?:[-_.]?(dev)[-_.]?(\d+)?)?` +
	`(?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?$`)

// pep440Canonical follows the PEP 440 normal form, and drops trailing zero release parts as pip's
// packaging library does, so 1.0, 1.0.0 and 1.0.0.0 are one version. It reports false for a string
// that isn't a PEP 440 version. Input must already be lower case.
func pep440Canonical(v string) (string, bool) {
	m := pep440.FindStringSubmatch(v)
	if m == nil {
		return "", false
	}
	num := func(s string) string {
		if s = strings.TrimLeft(s, "0"); s == "" {
			return "0"
		}
		return s
	}
	var b strings.Builder
	if m[1] != "" && num(m[1]) != "0" {
		b.WriteString(num(m[1]) + "!")
	}
	parts := strings.Split(m[2], ".")
	for i := range parts {
		parts[i] = num(parts[i])
	}
	for len(parts) > 1 && parts[len(parts)-1] == "0" {
		parts = parts[:len(parts)-1]
	}
	b.WriteString(strings.Join(parts, "."))
	if m[3] != "" {
		b.WriteString(map[string]string{"a": "a", "alpha": "a", "b": "b", "beta": "b", "c": "rc", "rc": "rc", "pre": "rc", "preview": "rc"}[m[3]] + num(m[4]))
	}
	if m[5] != "" || m[6] != "" {
		b.WriteString(".post" + num(m[5]+m[7]))
	}
	if m[8] != "" {
		b.WriteString(".dev" + num(m[9]))
	}
	if m[10] != "" {
		b.WriteString("+" + strings.NewReplacer("-", ".", "_", ".").Replace(m[10]))
	}
	return b.String(), true
}
