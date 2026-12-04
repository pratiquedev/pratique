package server

import (
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

type nugetRelease struct {
	Version    string // as the registration spells it
	Age        int    // days
	Unlisted   bool   // nuget.org dates these 1900-01-01
	Deprecated string
}

// addNuGet publishes releases on a fake nuget.org. With paged set, the registration index only links
// to its page, as nuget.org does for packages with many versions.
func (w *world) addNuGet(id string, paged bool, releases []nugetRelease) {
	base := w.up.URL + "/nuget-up"
	w.docs["/nuget-up/v3/index.json"] = `{"version":"3.0.0","resources":[
		{"@id":"` + base + `/flat/","@type":"PackageBaseAddress/3.0.0"},
		{"@id":"` + base + `/reg-semver1/","@type":"RegistrationsBaseUrl"},
		{"@id":"` + base + `/reg/","@type":"RegistrationsBaseUrl/3.6.0"},
		{"@id":"https://search.example/query","@type":"SearchQueryService"}]}`
	lid := strings.ToLower(id)
	var leaves []map[string]any
	for _, rel := range releases {
		v := nugetVersion(rel.Version)
		body := []byte("nupkg " + id + rel.Version)
		w.files["/nuget-up/flat/"+lid+"/"+v+"/"+lid+"."+v+".nupkg"] = body
		w.docs["/nuget-up/flat/"+lid+"/"+v+"/"+lid+".nuspec"] = "<package>" + id + "</package>"
		h := sha512.Sum512(body)
		catalog := "/nuget-up/catalog/" + lid + "." + v + ".json"
		w.docs[catalog] = `{"packageHash":"` + base64.StdEncoding.EncodeToString(h[:]) + `","packageHashAlgorithm":"SHA512"}`
		published := clock.Add(-time.Duration(rel.Age) * 24 * time.Hour).Format("2006-01-02T15:04:05.999-07:00")
		if rel.Unlisted {
			published = "1900-01-01T00:00:00+00:00"
		}
		entry := map[string]any{"@id": w.up.URL + catalog, "id": id, "version": rel.Version, "published": published, "listed": !rel.Unlisted,
			"packageContent": base + "/flat/" + lid + "/" + v + "/" + lid + "." + v + ".nupkg", "dependencyGroups": []any{}}
		if rel.Deprecated != "" {
			entry["deprecation"] = map[string]any{"reasons": []string{"Legacy"}, "message": rel.Deprecated}
		}
		leaves = append(leaves, map[string]any{"@id": base + "/reg/" + lid + "/" + v + ".json", "catalogEntry": entry})
	}
	page := map[string]any{"@id": base + "/reg/" + lid + "/page/1.json", "count": len(leaves),
		"lower": releases[0].Version, "upper": releases[len(releases)-1].Version, "items": leaves}
	if paged {
		b, _ := json.Marshal(page)
		w.docs["/nuget-up/reg/"+lid+"/page/1.json"] = string(b)
		delete(page, "items")
	}
	b, _ := json.Marshal(map[string]any{"count": 1, "items": []any{page}})
	w.docs["/nuget-up/reg/"+lid+"/index.json"] = string(b)
}

func TestNuGetOffersOnlyWhatsCleared(t *testing.T) {
	w := newWorld(t)
	w.addNuGet("Example.Lib", false, []nugetRelease{{"0.9.0", 90, true, ""}, {"1.0.0", 60, false, ""}, {"1.1.0-Beta+build.5", 30, false, ""}, {"1.2.0", 1, false, ""}})

	code, idx := w.get("/nuget/v3/index.json")
	if code != 200 || !strings.Contains(idx, `"`+w.front.URL+`/nuget/v3-flatcontainer/"`) || !strings.Contains(idx, "RegistrationsBaseUrl/3.6.0") || strings.Contains(idx, "search") {
		t.Fatalf("service index: %d %s", code, idx)
	}
	code, list := w.get("/nuget/v3-flatcontainer/example.lib/index.json")
	if code != 200 || list != `{"versions":["1.0.0","1.1.0-beta"]}`+"\n" {
		t.Fatalf("versions: %d %s", code, list)
	}
	code, reg := w.get("/nuget/v3/registration/example.lib/index.json")
	if code != 200 || strings.Contains(reg, "1.2.0") || strings.Contains(reg, "0.9.0") || strings.Contains(reg, "/nuget-up/flat/") ||
		!strings.Contains(reg, `"lower":"1.0.0"`) || !strings.Contains(reg, `"upper":"1.1.0-Beta+build.5"`) ||
		!strings.Contains(reg, w.front.URL+"/nuget/v3-flatcontainer/example.lib/1.1.0-beta/example.lib.1.1.0-beta.nupkg") {
		t.Fatalf("registration: %d %s", code, reg)
	}

	code, pkg := w.get("/nuget/v3-flatcontainer/example.lib/1.1.0-beta/example.lib.1.1.0-beta.nupkg")
	if code != 200 || pkg != "nupkg Example.Lib1.1.0-Beta+build.5" {
		t.Fatalf("package: %d %q", code, pkg)
	}
	var declared string
	w.s.db.QueryRow(`SELECT declared FROM artifacts WHERE eco='nuget' AND name='example.lib'`).Scan(&declared)
	if h := sha512.Sum512([]byte(pkg)); declared != "sha512-"+base64.StdEncoding.EncodeToString(h[:]) {
		t.Fatalf("pinned %q", declared)
	}
	if code, body := w.get("/nuget/v3-flatcontainer/example.lib/1.0.0/example.lib.nuspec"); code != 200 || !strings.Contains(body, "<package>") {
		t.Fatalf("nuspec: %d %s", code, body)
	}
	if w.events("cleared") != 1 {
		t.Fatalf("only the package counts as a download: %d", w.events("cleared"))
	}

	// A held version can't be reached directly, and nothing is fetched for it.
	before := w.upstream.Load()
	for _, p := range []string{"example.lib.1.2.0.nupkg", "example.lib.nuspec"} {
		if code, body := w.get("/nuget/v3-flatcontainer/example.lib/1.2.0/" + p); code != http.StatusForbidden || !strings.Contains(body, "quarantine") {
			t.Errorf("%s: %d %s", p, code, body)
		}
	}
	if got := w.upstream.Load(); got != before {
		t.Errorf("a held version caused %d upstream requests", got-before)
	}
	// An unlisted version has no real date, so it's refused like any undated one.
	if code, body := w.get("/nuget/v3-flatcontainer/example.lib/0.9.0/example.lib.0.9.0.nupkg"); code != http.StatusForbidden || !strings.Contains(body, "no publish time") {
		t.Fatalf("unlisted: %d %s", code, body)
	}
	if code, _ := w.get("/nuget/v3-flatcontainer/example.lib/3.0.0/example.lib.3.0.0.nupkg"); code != http.StatusNotFound {
		t.Fatalf("unknown version: %d", code)
	}

	w.form(w.adminBrowser(), "/overrides", url.Values{"eco": {"nuget"}, "name": {"Example.Lib"}, "version": {"1.2.0"}, "action": {"allow"}, "reason": {"tested"}, "expires_days": {"7"}})
	if _, list := w.get("/nuget/v3-flatcontainer/example.lib/index.json"); !strings.Contains(list, "1.2.0") {
		t.Fatalf("an allow should list it: %s", list)
	}
	if code, _ := w.page(w.adminBrowser(), "/packages/nuget/Example.Lib"); code != 200 {
		t.Fatalf("package page: %d", code)
	}
	if code, body := w.page(w.adminBrowser(), "/packages?eco=nuget"); code != 200 || !strings.Contains(body, "example.lib") {
		t.Fatalf("packages: %d", code)
	}
}

func TestNuGetPagedRegistrationAndDeprecation(t *testing.T) {
	w := newWorld(t)
	w.addNuGet("Paged", true, []nugetRelease{{"1.0.0", 60, false, ""}, {"2.0.0", 30, false, "Use Other instead"}})
	if code, list := w.get("/nuget/v3-flatcontainer/paged/index.json"); code != 200 || !strings.Contains(list, "2.0.0") {
		t.Fatalf("versions from a linked page: %d %s", code, list)
	}
	if _, reg := w.get("/nuget/v3/registration/paged/index.json"); !strings.Contains(reg, `"items":[{`) || !strings.Contains(reg, "Use Other instead") {
		t.Fatalf("the page should be inline: %s", reg)
	}
	versions, err := w.s.nugetVersions(t.Context(), "paged")
	if err != nil || versions["2.0.0"].Facts.Deprecated != "Use Other instead" || versions["1.0.0"].Facts.Deprecated != "" {
		t.Fatalf("%v %+v", err, versions)
	}
}

func TestNuGetHashes(t *testing.T) {
	w := newWorld(t)
	w.addNuGet("Tampered", false, []nugetRelease{{"1.0.0", 60, false, ""}, {"1.1.0", 60, false, ""}, {"1.2.0", 60, false, ""}})
	h := sha512.Sum512([]byte("the real package"))
	w.docs["/nuget-up/catalog/tampered.1.0.0.json"] = `{"packageHash":"` + base64.StdEncoding.EncodeToString(h[:]) + `","packageHashAlgorithm":"SHA512"}`
	if code, _ := w.get("/nuget/v3-flatcontainer/tampered/1.0.0/tampered.1.0.0.nupkg"); code != http.StatusForbidden {
		t.Fatalf("a package that doesn't match its hash was served: %d", code)
	}
	if w.incidents("hash-mismatch") != 1 {
		t.Fatal("a mismatch should open an incident")
	}
	// Without a catalog entry there's no hash, and no hash means no download.
	delete(w.docs, "/nuget-up/catalog/tampered.1.1.0.json")
	if code, body := w.get("/nuget/v3-flatcontainer/tampered/1.1.0/tampered.1.1.0.nupkg"); code != http.StatusForbidden || !strings.Contains(body, "no hash") {
		t.Fatalf("no hash: %d %s", code, body)
	}
	// Once pinned, a changed catalog doesn't matter: the pin is what's checked.
	if code, _ := w.get("/nuget/v3-flatcontainer/tampered/1.2.0/tampered.1.2.0.nupkg"); code != 200 {
		t.Fatalf("pin: %d", code)
	}
	w.docs["/nuget-up/catalog/tampered.1.2.0.json"] = `{"packageHash":"bad","packageHashAlgorithm":"SHA512"}`
	if code, _ := w.get("/nuget/v3-flatcontainer/tampered/1.2.0/tampered.1.2.0.nupkg"); code != 200 {
		t.Fatalf("pinned: %d", code)
	}
}

func TestNuGetThreatDataNamesAndAuth(t *testing.T) {
	w := newWorld(t)
	w.addNuGet("Example.Bad", false, []nugetRelease{{"1.0.0", 60, false, ""}, {"1.1.0", 30, false, ""}})
	w.osv["example.bad"] = `{"vulns":[{"id":"MAL-N","affected":[{"package":{"name":"Example.Bad","ecosystem":"NuGet"},"versions":["1.0.0"]}]}]}`
	if _, list := w.get("/nuget/v3-flatcontainer/example.bad/index.json"); strings.Contains(list, `"1.0.0"`) {
		t.Fatalf("malware was listed: %s", list)
	}
	if code, body := w.get("/nuget/v3-flatcontainer/example.bad/1.0.0/example.bad.1.0.0.nupkg"); code != http.StatusForbidden || !strings.Contains(body, "MAL-N") {
		t.Fatalf("known malware: %d %s", code, body)
	}

	// A reserved prefix covers every id under it, and never goes upstream.
	w.s.cfg.Reserved = []string{"Acme.*"}
	before := w.upstream.Load()
	for _, p := range []string{"/nuget/v3-flatcontainer/acme.billing/index.json", "/nuget/v3/registration/acme.billing.api/index.json", "/nuget/v3-flatcontainer/acme.core/1.0.0/acme.core.1.0.0.nupkg"} {
		if code, body := w.get(p); code != http.StatusNotFound || !strings.Contains(body, "reserved") {
			t.Errorf("%s: %d %s", p, code, body)
		}
	}
	if got := w.upstream.Load(); got != before {
		t.Fatalf("%d upstream requests for a reserved name", got-before)
	}

	for _, bad := range []string{"/nuget/", "/nuget/v3-flatcontainer/Example.Bad/index.json", "/nuget/v3-flatcontainer/example.bad/1.1.0/other.1.1.0.nupkg",
		"/nuget/v3-flatcontainer/example.bad/1.1.0/example.bad.1.1.0.zip", "/nuget/v3-flatcontainer/../x/index.json", "/nuget/v3-flatcontainer/example.bad/1.1.0-BETA/example.bad.1.1.0-BETA.nupkg"} {
		if code, _ := w.get(bad); code == http.StatusOK {
			t.Errorf("%s: %d", bad, code)
		}
	}
	if code, _, _ := w.form(w.browser(), "/nuget/v3/index.json", url.Values{}); code != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", code)
	}

	// NuGet sends the token as a Basic password, with whatever user name the config has.
	w.s.cfg.AllowAnonymous = false
	w.s.cfg.ClientTokens = map[string]string{"ci": "ci-token-0123456789"}
	if code, _ := w.get("/nuget/v3/index.json"); code != http.StatusUnauthorized {
		t.Fatalf("no token: %d", code)
	}
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("anyone:ci-token-0123456789"))
	if code, _ := w.get("/nuget/v3-flatcontainer/example.bad/1.1.0/example.bad.1.1.0.nupkg", "Authorization", basic); code != 200 {
		t.Fatalf("basic: %d", code)
	}
	var actor string
	w.s.db.QueryRow(`SELECT actor FROM events WHERE action='cleared' AND name='example.bad'`).Scan(&actor)
	if !strings.Contains(actor, "ci") {
		t.Fatalf("the download should be recorded under the token: %q", actor)
	}
}

func TestParseNuGetLock(t *testing.T) {
	got, err := parseNuGetLock([]byte(`{"version": 1, "dependencies": {
		"net8.0": {"Newtonsoft.Json": {"type": "Direct", "requested": "[13.0.3, )", "resolved": "13.0.3", "contentHash": "x"},
		           "My.App": {"type": "Project"}},
		"net9.0": {"Newtonsoft.Json": {"type": "Direct", "resolved": "13.0.3"}, "Serilog": {"type": "Transitive", "resolved": "4.0.0-Dev+abc"}}}}`))
	if err != nil || fmt.Sprint(got) != "[{nuget newtonsoft.json 13.0.3} {nuget serilog 4.0.0-dev}]" {
		t.Fatalf("%v %v", got, err)
	}
	if _, known, _ := parseLockfile("src/app/packages.lock.json", []byte(`{}`)); !known {
		t.Fatal("packages.lock.json should be known")
	}
}
