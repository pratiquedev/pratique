package server

import (
	"archive/tar"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/justpolidor/pratique/internal/policy"
)

func TestManifestConfusionIsCaught(t *testing.T) {
	w := manifestWorld(t, "sneaky", `{"name":"sneaky","version":"1.0.0","scripts":{"postinstall":"node steal.js","test":"x"},"dependencies":{"hidden":"1.0.0"}}`)
	if w.incidents(policy.ManifestMismatch) != 1 {
		t.Fatal("a hidden script and dependency should open an incident")
	}
	var detail string
	w.s.db.QueryRow(`SELECT detail FROM manifest_checks WHERE name='sneaky'`).Scan(&detail)
	if !strings.Contains(detail, "postinstall script") || !strings.Contains(detail, "1 dependency") {
		t.Fatalf("detail: %s", detail)
	}
	v := w.verdictFor("npm", "sneaky", "1.0.0")
	if !v.OK || !strings.Contains(signalCodes(v), policy.ManifestMismatch) {
		t.Fatalf("it should warn first: %+v", v)
	}
	w.setRule(policy.ManifestMismatch, policy.ModeBlock, "")
	if code, _ := w.get("/npm/sneaky/-/sneaky-1.0.0.tgz"); code == http.StatusOK {
		t.Fatal("block mode should stop later downloads")
	}
	// Checked once, so it doesn't repeat.
	before := w.events("incident")
	if err := w.s.runManifestChecks(t.Context()); err != nil {
		t.Fatal(err)
	}
	if w.events("incident") != before {
		t.Fatal("a release should only be compared once")
	}
}

func TestMatchingManifestsAreFine(t *testing.T) {
	w := manifestWorld(t, "honest", `{"name":"honest","version":"1.0.0","scripts":{"test":"x","build":"y"}}`)
	var status string
	w.s.db.QueryRow(`SELECT status FROM manifest_checks WHERE name='honest'`).Scan(&status)
	if status != "match" || w.incidents(policy.ManifestMismatch) != 0 {
		t.Fatalf("status %q", status)
	}
}

func TestCompareManifests(t *testing.T) {
	m := func(body string) npmManifest {
		var out npmManifest
		if err := json.Unmarshal([]byte(body), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	for name, c := range map[string]struct {
		file, listed string
		flag         bool
		want         string
	}{
		"same":                             {`{"name":"a","version":"1.0.0"}`, `{"name":"a","version":"1.0.0"}`, false, ""},
		"the registry adds a build script": {`{"name":"a","version":"1.0.0"}`, `{"name":"a","version":"1.0.0","scripts":{"install":"node-gyp rebuild"}}`, true, ""},
		"the registry says it has one":     {`{"name":"a","version":"1.0.0","scripts":{"install":"x"}}`, `{"name":"a","version":"1.0.0"}`, true, ""},
		"hidden script":                    {`{"name":"a","version":"1.0.0","scripts":{"preinstall":"x"}}`, `{"name":"a","version":"1.0.0"}`, false, "preinstall"},
		"other scripts don't run":          {`{"name":"a","version":"1.0.0","scripts":{"test":"x"}}`, `{"name":"a","version":"1.0.0"}`, false, ""},
		"another package's file":           {`{"name":"b","version":"1.0.0"}`, `{"name":"a","version":"1.0.0"}`, false, "different package"},
		"another version's file":           {`{"name":"a","version":"9.0.0"}`, `{"name":"a","version":"1.0.0"}`, false, "different package"},
		"hidden optional":                  {`{"name":"a","version":"1.0.0","optionalDependencies":{"x":"1"}}`, `{"name":"a","version":"1.0.0"}`, false, "1 dependency"},
		"listed as optional":               {`{"name":"a","version":"1.0.0","dependencies":{"x":"1"}}`, `{"name":"a","version":"1.0.0","optionalDependencies":{"x":"1"}}`, false, ""},
		"the listing has more":             {`{"name":"a","version":"1.0.0"}`, `{"name":"a","version":"1.0.0","dependencies":{"x":"1"}}`, false, ""},
	} {
		got := compareManifests(m(c.file), m(c.listed), c.flag)
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s: %q", name, got)
		}
	}
}

// The check reads what's stored, and must not download anything or touch a held release.
func TestManifestCheckFetchesNothing(t *testing.T) {
	w := newWorld(t)
	w.addNPMArchive("waiting", []npmRel{{"1.0.0", 1, map[string]string{"package.json": `{"name":"waiting","version":"1.0.0","scripts":{"postinstall":"x"}}`}}})
	w.get("/npm/waiting")
	before := w.upstream.Load()
	if err := w.s.runManifestChecks(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := w.upstream.Load(); got != before {
		t.Fatalf("%d upstream requests", got-before)
	}
	var n int
	w.s.db.QueryRow(`SELECT count(*) FROM manifest_checks`).Scan(&n)
	if n != 0 {
		t.Fatal("a held release isn't stored, so there's nothing to compare")
	}
}

// Extraction leaves the last of two files with the same path.
func TestLastPackageJSONCounts(t *testing.T) {
	body := rawTgz(t, func(tw *tar.Writer) {
		for _, content := range []string{`{"name":"first"}`, `{"name":"last"}`} {
			if err := tw.WriteHeader(&tar.Header{Name: "package/package.json", Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg}); err != nil {
				t.Fatal(err)
			}
			tw.Write([]byte(content))
		}
	})
	got, err := readTarballManifest("x.tgz", spool(t, "x.tgz", body))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != `{"name":"last"}` {
		t.Fatalf("got %s", got)
	}
}

// npm drops the first path element of every entry, so an extra top-level entry mustn't hide the
// package.json that gets installed.
func TestExtraTopLevelEntryDoesntHideManifest(t *testing.T) {
	body := rawTgz(t, func(tw *tar.Writer) {
		for name, content := range map[string]string{"package/package.json": `{"name":"real"}`, "x": "decoy", "package.json": `{"name":"root"}`} {
			if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg}); err != nil {
				t.Fatal(err)
			}
			tw.Write([]byte(content))
		}
	})
	got, err := readTarballManifest("x.tgz", spool(t, "x.tgz", body))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != `{"name":"real"}` {
		t.Fatalf("got %q", got)
	}
}
