package policy

import (
	"regexp"
	"slices"
	"strings"
)

// Intel is what OSV reports for one package.
type Intel struct {
	Malware []Advisory
	Vulns   []Advisory
}

type osvAffected struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Versions []string `json:"versions"`
	Ranges   []struct {
		Type   string              `json:"type"`
		Events []map[string]string `json:"events"`
	} `json:"ranges"`
}

type OSVRecord struct {
	ID               string        `json:"id"`
	Aliases          []string      `json:"aliases"`
	Summary          string        `json:"summary"`
	Published        string        `json:"published"`
	Withdrawn        string        `json:"withdrawn"`
	Affected         []osvAffected `json:"affected"`
	DatabaseSpecific struct {
		CWEs     []string `json:"cwe_ids"`
		Severity string   `json:"severity"`
	} `json:"database_specific"`
}

var EcoFromOSV = map[string]string{"npm": "npm", "PyPI": "pypi", "Packagist": "composer", "Go": "go", "Maven": "maven", "NuGet": "nuget",
	// OSV has no Terraform ecosystem. A custom feed can use this name for providers and modules.
	"Terraform": "terraform", "OpenTofu": "opentofu"}

func OSVEcosystem(eco string) string {
	switch eco {
	case "pypi":
		return "PyPI"
	case "composer":
		return "Packagist"
	case "go":
		return "Go"
	case "maven":
		return "Maven"
	case "nuget":
		return "NuGet"
	case "terraform":
		return "Terraform"
	case "opentofu":
		return "OpenTofu"
	}
	return "npm"
}

// Older reports predate the MAL- namespace: crossenv and ua-parser-js are only marked by CWE-506,
// and some records only by their summary. Details are deliberately not scanned: in a sample of real
// records, every match there was an ordinary CVE, such as images that "contain malicious content"
// in Next.js. "malicious" alone isn't a signal either, because CVEs talk about "malicious input".
var malwareSummary = regexp.MustCompile(`(?i)\bmalware\b|embedded malicious code|\bcontain(s|ed|ing)? malicious\b`)

func IsMalwareRecord(v OSVRecord) bool {
	if strings.HasPrefix(v.ID, "MAL-") || slices.Contains(v.DatabaseSpecific.CWEs, "CWE-506") {
		return true
	}
	for _, a := range v.Aliases {
		if strings.HasPrefix(a, "MAL-") {
			return true
		}
	}
	return malwareSummary.MatchString(v.Summary)
}

// AdvisoryFromOSV converts an OSV malware record. A record may split a package across several affected
// blocks, some with only ranges, so it covers the whole package only when no block names any
// version or range.
func AdvisoryFromOSV(v OSVRecord, name, ecosystem string) (Advisory, bool) {
	if !IsMalwareRecord(v) || v.Withdrawn != "" {
		return Advisory{}, false
	}
	e, found := AffectedEntry(v, name, ecosystem)
	e.All = found && len(e.Versions) == 0 && len(e.Ranges) == 0
	return e, found
}

var cveIDRe = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

func AffectedEntry(v OSVRecord, name, ecosystem string) (Advisory, bool) {
	e := Advisory{ID: v.ID, Summary: v.Summary, Reported: v.Published}
	for _, a := range v.Aliases {
		if a != v.ID && cveIDRe.MatchString(a) {
			e.CVEs = append(e.CVEs, a)
		}
	}
	found := false
	eco := EcoFromOSV[ecosystem]
	want := NormalizeName(eco, name)
	for _, a := range v.Affected {
		// A record may spell a Python name as it was published, such as Evil_Pkg for evil-pkg.
		if a.Package.Ecosystem != ecosystem || !strings.EqualFold(NormalizeName(eco, a.Package.Name), want) {
			continue
		}
		found = true
		e.Versions = append(e.Versions, a.Versions...)
		for _, r := range a.Ranges {
			if r.Type != "GIT" { // git events are commit hashes, not versions
				e.Ranges = append(e.Ranges, eventsToRanges(r.Events)...)
			}
		}
	}
	return e, found
}

func eventsToRanges(events []map[string]string) []malRange {
	var out []malRange
	for _, ev := range events {
		if in, ok := ev["introduced"]; ok {
			out = append(out, malRange{Introduced: in})
		} else if len(out) > 0 {
			last := &out[len(out)-1]
			if f, ok := ev["fixed"]; ok {
				last.Fixed = f
			}
			if l, ok := ev["last_affected"]; ok {
				last.LastAffected = l
			}
		}
	}
	return out
}
