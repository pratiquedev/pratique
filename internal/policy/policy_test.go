package policy

import (
	"encoding/json"
	"testing"
	"time"
)

// These records mirror real OSV data, including the shapes that caused wrong answers.
func TestMalwareEntryFromRealShapes(t *testing.T) {
	cases := []struct {
		name, record string
		yes, no      []string
		notMalware   bool
	}{
		{name: "chalk: exact versions only",
			record: `{"id":"MAL-2025-46969","affected":[{"package":{"name":"p","ecosystem":"npm"},"versions":["5.6.1"]}]}`,
			yes:    []string{"5.6.1"}, no: []string{"5.6.0", "5.6.2"}},
		{name: "num2words: a block with only a closed range must not cover the package",
			record: `{"id":"GHSA-x","aliases":["MAL-2025-6794"],"affected":[
				{"package":{"name":"p","ecosystem":"npm"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0.5.15"},{"last_affected":"0.5.16"}]}]},
				{"package":{"name":"p","ecosystem":"npm"},"versions":["0.5.15"]}]}`,
			yes: []string{"0.5.15", "0.5.16"}, no: []string{"0.5.14", "0.5.17", "0.1.0"}},
		{name: "crossenv: only marked by CWE-506, no version list",
			record: `{"id":"GHSA-c2m4","summary":"crossenv is malware","database_specific":{"cwe_ids":["CWE-506"]},"affected":[{"package":{"name":"p","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"last_affected":"1.0.1"}]}]}]}`,
			yes:    []string{"1.0.0", "1.0.1"}, no: []string{"1.0.2"}},
		{name: "ua-parser-js: fixed bound excludes the fix",
			record: `{"id":"GHSA-pjwm","summary":"Embedded malware in ua-parser-js","affected":[{"package":{"name":"p","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0.7.29"},{"fixed":"0.7.30"}]}]}]}`,
			yes:    []string{"0.7.29"}, no: []string{"0.7.28", "0.7.30", "1.0.0"}},
		{name: "ctx: range open at the top covers later versions",
			record: `{"id":"GHSA-67r3","summary":"Embedded Malicious Code in ctx","affected":[{"package":{"name":"p","ecosystem":"npm"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0.1.2-1"}]}]}]}`,
			yes:    []string{"0.1.3", "9.0.0"}, no: []string{"0.1.1"}},
		{name: "nothing enumerated covers the whole package",
			record: `{"id":"MAL-3","affected":[{"package":{"name":"p","ecosystem":"npm"}}]}`,
			yes:    []string{"1.0.0"}},
		{name: "unreadable version fails closed",
			record: `{"id":"MAL-4","affected":[{"package":{"name":"p","ecosystem":"npm"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1.0"},{"fixed":"2.0"}]}]}]}`,
			yes:    []string{"1!1.5"}},
		{name: "an ordinary CVE mentioning malicious input is not malware",
			record:     `{"id":"GHSA-y","summary":"Crafted malicious input causes ReDoS","affected":[{"package":{"name":"p","ecosystem":"npm"},"versions":["1.0.0"]}]}`,
			notMalware: true},
		{name: "ultralytics: the summary makes the claim",
			record: `{"id":"PYSEC-2024-154","summary":"A number of releases of ultralytics contained malicious crypto miner software.","affected":[{"package":{"name":"p","ecosystem":"npm"},"versions":["8.3.41"]}]}`,
			yes:    []string{"8.3.41"}, no: []string{"8.3.40"}},
		{name: "next: a denial of service mentioning malicious images in details is not malware",
			record:     `{"id":"GHSA-q8wf","summary":"Denial of Service in the Image Optimization API","details":"If those images contain malicious content, they can cause CPU exhaustion.","database_specific":{"cwe_ids":["CWE-407"]},"affected":[{"package":{"name":"p","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"15.5.0"},{"fixed":"15.5.21"}]}]}]}`,
			notMalware: true},
		{name: "a CVE in a malware scanner is not malware",
			record:     `{"id":"GHSA-z","summary":"Buffer overflow in scanner","details":"This library scans uploaded files for malware.","affected":[{"package":{"name":"p","ecosystem":"npm"},"versions":["1.0.0"]}]}`,
			notMalware: true},
		{name: "withdrawn records are ignored",
			record:     `{"id":"MAL-5","withdrawn":"2025-01-01T00:00:00Z","affected":[{"package":{"name":"p","ecosystem":"npm"},"versions":["1.0.0"]}]}`,
			notMalware: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var v OSVRecord
			if err := json.Unmarshal([]byte(c.record), &v); err != nil {
				t.Fatal(err)
			}
			e, ok := AdvisoryFromOSV(v, "p", "npm")
			if ok == c.notMalware {
				t.Fatalf("malware = %v", ok)
			}
			for _, ver := range c.yes {
				if !e.Matches(ver) {
					t.Errorf("%s should match", ver)
				}
			}
			for _, ver := range c.no {
				if e.Matches(ver) {
					t.Errorf("%s should not match", ver)
				}
			}
		})
	}
}

func TestRecentGapIgnoresOldHistory(t *testing.T) {
	if got := RecentGap(clock.Add(-800*24*time.Hour), clock.Add(-400*24*time.Hour), clock); got != 0 {
		t.Fatalf("outside the window: %v", got)
	}
	if got := RecentGap(time.Time{}, clock, clock); got != 0 {
		t.Fatalf("no previous release: %v", got)
	}
}

func TestLicenseDenied(t *testing.T) {
	cases := []struct {
		license, deny string
		want          bool
	}{
		{"GPL-3.0", "gpl-3.0", true},
		{"GPL-3.0-only", "GPL-3.0", true},
		{"AGPL-3.0", "GPL-3.0", false}, // a different license with a similar name
		{"MIT", "GPL-3.0", false},
		{"MIT OR GPL-3.0", "GPL-3.0", false}, // the user can choose MIT
		{"GPL-3.0 OR AGPL-3.0", "GPL-3.0,AGPL-3.0", true},
		{"MIT AND GPL-3.0", "GPL-3.0", true}, // both apply
		{"(MIT AND GPL-3.0)", "GPL-3.0", true},
		{"", "unknown", true},
		{"", "GPL-3.0", false},
		{"MIT", "", false},
	}
	for _, c := range cases {
		if got := LicenseDenied(c.license, c.deny); got != c.want {
			t.Errorf("licenseDenied(%q, %q) = %v", c.license, c.deny, got)
		}
	}
}

var clock = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)

func TestCanonicalVersion(t *testing.T) {
	for _, c := range []struct{ eco, in, want string }{
		{"pypi", "1.0", "1"},
		{"pypi", "1.0.0", "1"},
		{"pypi", "v01.02.0", "1.2"},
		{"pypi", "1.0.0-beta1", "1b1"},
		{"pypi", "1.0.0.Alpha.2", "1a2"},
		{"pypi", "1.0c3", "1rc3"},
		{"pypi", "1.0-preview", "1rc0"},
		{"pypi", "1.0-1", "1.post1"},
		{"pypi", "1.0.rev", "1.post0"},
		{"pypi", "1.0.post2.dev3", "1.post2.dev3"},
		{"pypi", "0!1.0", "1"},
		{"pypi", "2!1.0", "2!1"},
		{"pypi", "1.0+Local_Build-1", "1+local.build.1"},
		{"pypi", "not a version", "not a version"},
		{"npm", "1.0.0+build.5", "1.0.0"},
		{"npm", "1.0.0-beta.1", "1.0.0-beta.1"},
		{"nuget", "1.0.0-Beta+build.5", "1.0.0-beta"},
		{"composer", "v1.0.0", "1.0.0"},
	} {
		if got := CanonicalVersion(c.eco, c.in); got != c.want {
			t.Errorf("%s %q: got %q, want %q", c.eco, c.in, got, c.want)
		}
	}
	if !(Advisory{Versions: []string{"1.0.0-beta1"}}).Matches("1.0.0b1") {
		t.Error("a Python malware report should match the normalized file version")
	}
	if (Advisory{Versions: []string{"1.0.1"}}).Matches("1.0.0") {
		t.Error("different versions must not match")
	}
}
