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
	case "composer":
		return strings.ToLower(name)
	}
	return name
}

var pypiSep = regexp.MustCompile(`[-_.]+`)
