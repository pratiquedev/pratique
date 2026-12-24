package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const terraformCommit = "0123456789abcdef0123456789abcdef01234567"

// addTerraform publishes versions, as "version" to age in days, on a fake Terraform registry: a
// provider for a name with two parts, a module for one with three.
func (w *world) addTerraform(name string, ages map[string]int) {
	kind := "provider"
	if terraformIsModule(name) {
		kind = "module"
	}
	var included, listed []any
	for v, age := range ages {
		included = append(included, map[string]any{"type": kind + "-versions", "attributes": map[string]any{
			"version": v, "published-at": clock.Add(-time.Duration(age) * 24 * time.Hour).Format(time.RFC3339)}})
		listed = append(listed, map[string]any{"version": v, "protocols": []string{"5.0"}, "platforms": []any{map[string]string{"os": "linux", "arch": "amd64"}}})
		if kind == "module" {
			at := "/tf/v1/modules/" + name + "/" + v + "/download"
			w.docs[at] = ""
			w.headers[at] = [2]string{"X-Terraform-Get", "git::https://github.com/acme/terraform-thing?ref=" + terraformCommit}
			continue
		}
		file := "terraform-provider-" + name[strings.Index(name, "/")+1:] + "_" + v + "_linux_amd64.zip"
		body := []byte("zip " + name + v)
		sum := sha256.Sum256(body)
		w.files["/tf/files/"+file] = body
		w.docs["/tf/files/"+v+"_SHA256SUMS"] = hex.EncodeToString(sum[:]) + "  " + file + "\n"
		w.docs["/tf/files/"+v+"_SHA256SUMS.sig"] = "signature " + v
		b, _ := json.Marshal(map[string]any{"protocols": []string{"5.0"}, "os": "linux", "arch": "amd64", "filename": file,
			"download_url": w.up.URL + "/tf/files/" + file, "shasums_url": w.up.URL + "/tf/files/" + v + "_SHA256SUMS",
			"shasums_signature_url": w.up.URL + "/tf/files/" + v + "_SHA256SUMS.sig", "shasum": hex.EncodeToString(sum[:]),
			"signing_keys": map[string]any{"gpg_public_keys": []any{map[string]string{"key_id": "ABC"}}}})
		w.docs["/tf/v1/providers/"+name+"/"+v+"/download/linux/amd64"] = string(b)
	}
	b, _ := json.Marshal(map[string]any{"data": map[string]any{}, "included": included})
	w.docs["/tf/v2/"+kind+"s/"+name] = string(b)
	b, _ = json.Marshal(map[string]any{"versions": listed})
	w.docs["/tf/v1/providers/"+name+"/versions"] = string(b)
}

func terraformWorld(t *testing.T) *world {
	w := newWorld(t)
	w.headers = map[string][2]string{}
	w.addTerraform("hashicorp/null", map[string]int{"3.2.2": 60, "3.2.3": 30, "3.2.4": 1})
	w.addTerraform("acme/thing/aws", map[string]int{"1.0.0": 60, "1.1.0": 1})
	w.files["/codeload/acme/terraform-thing/tar.gz/"+terraformCommit] = []byte("module archive")
	return w
}

// pathOf is a link's path and query, on the test server.
func pathOf(t *testing.T, link string) string {
	t.Helper()
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	return u.RequestURI()
}

func TestTerraformProvider(t *testing.T) {
	w := terraformWorld(t)
	code, body := w.get("/terraform/v1/providers/hashicorp/null/versions")
	if code != 200 || !strings.Contains(body, `"3.2.3"`) || !strings.Contains(body, `"platforms"`) || strings.Contains(body, `"3.2.4"`) {
		t.Fatalf("the list should have the old versions with their platforms, and not the new one: %d %s", code, body)
	}
	if !strings.Contains(body, `"warnings":["Pratique: `) || !strings.Contains(body, "quarantine") {
		t.Fatalf("the list should say why the newest version is missing: %s", body)
	}
	code, body = w.get("/terraform/v1/providers/HashiCorp/null/3.2.3/download/linux/amd64")
	var doc map[string]any
	if code != 200 || json.Unmarshal([]byte(body), &doc) != nil || doc["signing_keys"] == nil {
		t.Fatalf("package document: %d %s", code, body)
	}
	for _, k := range []string{"download_url", "shasums_url", "shasums_signature_url"} {
		if link, _ := doc[k].(string); !strings.HasPrefix(link, w.front.URL+"/terraform/files/providers/hashicorp/null/3.2.3/linux_amd64/") {
			t.Fatalf("%s should point at Pratique: %v", k, doc[k])
		}
	}
	if code, body = w.get(pathOf(t, doc["download_url"].(string))); code != 200 || body != "zip hashicorp/null3.2.3" {
		t.Fatalf("archive: %d %s", code, body)
	}
	if code, body = w.get(pathOf(t, doc["shasums_url"].(string))); code != 200 || !strings.Contains(body, "terraform-provider-null_3.2.3_linux_amd64.zip") {
		t.Fatalf("checksum file: %d %s", code, body)
	}
	if code, body = w.get(pathOf(t, doc["shasums_signature_url"].(string))); code != 200 || body != "signature 3.2.3" {
		t.Fatalf("signature: %d %s", code, body)
	}
	if _, ok := w.stored("hashicorp/null", "3.2.3"); !ok || w.events("cleared") != 1 {
		t.Fatalf("the archive should be stored and logged once, got %d events", w.events("cleared"))
	}

	// A version in quarantine is refused at the file, whatever the client was told before.
	for _, file := range []string{"terraform-provider-null_3.2.4_linux_amd64.zip", "SHA256SUMS"} {
		if code, body = w.get("/terraform/files/providers/hashicorp/null/3.2.4/linux_amd64/" + file); code != 403 {
			t.Fatalf("%s of a held version: %d %s", file, code, body)
		}
	}
	if code, _ = w.get("/terraform/v1/providers/hashicorp/missing/versions"); code != 404 {
		t.Fatalf("an unknown provider: %d", code)
	}

	// The registry's hash is the one that counts.
	at := "/tf/v1/providers/hashicorp/null/3.2.2/download/linux/amd64"
	w.docs[at] = strings.Replace(w.docs[at], `"shasum":"`, `"shasum":"`+strings.Repeat("0", 64)+`","was":"`, 1)
	if code, body = w.get("/terraform/files/providers/hashicorp/null/3.2.2/linux_amd64/terraform-provider-null_3.2.2_linux_amd64.zip"); code != 403 || w.incidents("hash-mismatch") != 1 {
		t.Fatalf("an archive that doesn't match the registry's hash: %d %s", code, body)
	}
}

func TestTerraformModule(t *testing.T) {
	w := terraformWorld(t)
	code, body := w.get("/terraform/v1/modules/Acme/thing/aws/versions")
	if code != 200 || !strings.Contains(body, `"1.0.0"`) || strings.Contains(body, `"1.1.0"`) {
		t.Fatalf("module versions: %d %s", code, body)
	}
	req, _ := http.NewRequest("GET", w.front.URL+"/terraform/v1/modules/acme/thing/aws/1.0.0/download", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	get := resp.Header.Get("X-Terraform-Get")
	file := w.front.URL + "/terraform/files/modules/acme/thing/aws/1.0.0/module.tar.gz"
	// The folder inside GitHub's archive is the subdirectory, and go-getter needs to be told the format.
	if resp.StatusCode != 204 || !strings.HasPrefix(get, file+"//terraform-thing-"+terraformCommit+"?archive=tar.gz&grant=") {
		t.Fatalf("module location: %d %q", resp.StatusCode, get)
	}
	// go-getter asks for the file without the subdirectory and without the archive parameter.
	link := strings.Replace(strings.Replace(get, "//terraform-thing-"+terraformCommit, "", 1), "archive=tar.gz&", "", 1)
	if code, body = w.get(pathOf(t, link)); code != 200 || body != "module archive" {
		t.Fatalf("module archive: %d %s", code, body)
	}
	// The registry dates every version again when it reads the repository again. A version that is
	// still the commit Pratique first saw keeps the date of that first sight. A new one waits.
	w.s.now = func() time.Time { return clock.Add(30 * 24 * time.Hour) }
	w.addTerraform("acme/thing/aws", map[string]int{"1.0.0": -29, "1.1.0": -29, "0.9.0": -29}) // a day before the new now
	w.s.db.Exec(`DELETE FROM meta`)
	if code, body = w.get("/terraform/v1/modules/acme/thing/aws/versions"); code != 200 || !strings.Contains(body, `"1.0.0"`) || !strings.Contains(body, `"1.1.0"`) || strings.Contains(body, `"0.9.0"`) {
		t.Fatalf("after the registry dated the versions again: %d %s", code, body)
	}
	if code, _ = w.get(pathOf(t, link)); code != 200 {
		t.Fatalf("a pinned archive after the registry dated it again: %d", code)
	}
	// No registry states a module's hash, so the first download is the pin.
	w.s.store.Delete(t.Context(), hexsum([]byte("module archive")))
	w.s.db.Exec(`UPDATE artifacts SET evicted_at=1 WHERE eco='terraform'`)
	w.files["/codeload/acme/terraform-thing/tar.gz/"+terraformCommit] = []byte("another archive")
	if code, _ = w.get(pathOf(t, link)); code != 403 || w.incidents("hash-changed") != 1 {
		t.Fatalf("a module archive that changed: %d, %d incidents", code, w.incidents("hash-changed"))
	}
	w.s.db.Exec(`UPDATE artifacts SET evicted_at=0 WHERE eco='terraform'`)
	if code, _ = w.get("/terraform/files/modules/acme/thing/aws/0.9.0/module.tar.gz"); code != 403 {
		t.Fatalf("a held module version: %d", code)
	}
	// The same version at another commit is a tag that moved. It waits again, although the registry's
	// date didn't change, and an exception for the old commit doesn't cover the new one.
	w.s.db.Exec(`INSERT INTO overrides (eco, name, version, action, reason, actor, created_at) VALUES ('terraform','acme/thing/aws','1.0.0','allow','x','a',1)`)
	at := "/tf/v1/modules/acme/thing/aws/1.0.0/download"
	w.headers[at] = [2]string{"X-Terraform-Get", "git::https://github.com/acme/terraform-thing?ref=" + strings.Repeat("f", 40)}
	if code, _ = w.get(pathOf(t, link)); code != 403 || w.incidents("hash-changed") != 1 {
		t.Fatalf("a version that moved to another commit: %d", code)
	}
	if code, body = w.get("/terraform/v1/modules/acme/thing/aws/versions"); code != 200 || strings.Contains(body, `"1.0.0"`) {
		t.Fatalf("a moved version must leave the list: %d %s", code, body)
	}
	// A module that isn't a commit on GitHub has no archive Pratique knows how to fetch.
	w.headers["/tf/v1/modules/acme/thing/aws/1.0.0/download"] = [2]string{"X-Terraform-Get", "git::https://evil.example/x?ref=main"}
	if code, _ = w.get("/terraform/v1/modules/acme/thing/aws/1.0.0/download"); code != 502 {
		t.Fatalf("a module from another host: %d", code)
	}
}

// Terraform and OpenTofu send no token when they follow a download link, so the link is signed for
// whoever asked, and it's good for that one file only.
func TestTerraformLinkIsSignedForOneClientAndFile(t *testing.T) {
	w := terraformWorld(t)
	w.s.cfg.AllowAnonymous = false
	w.s.cfg.ClientTokens["ci"] = "ci-token-0123456789"
	if code, _ := w.get("/terraform/v1/providers/hashicorp/null/versions"); code != 401 {
		t.Fatalf("the registry needs a token: %d", code)
	}
	code, body := w.get("/terraform/v1/providers/hashicorp/null/3.2.3/download/linux/amd64", "Authorization", "Bearer ci-token-0123456789")
	var links struct {
		Download string `json:"download_url"`
		Sums     string `json:"shasums_url"`
	}
	if code != 200 || json.Unmarshal([]byte(body), &links) != nil {
		t.Fatalf("package document: %d %s", code, body)
	}
	zip := pathOf(t, links.Download)
	if code, _ = w.get(zip); code != 200 {
		t.Fatalf("a signed link needs no token: %d", code)
	}
	var actor string
	w.s.db.QueryRow(`SELECT actor FROM events WHERE action='cleared' AND eco='terraform'`).Scan(&actor)
	if actor != "bot:ci" {
		t.Fatalf("the download should be logged as the client that asked, got %q", actor)
	}
	path, grant, _ := strings.Cut(zip, "?")
	sums, _, _ := strings.Cut(pathOf(t, links.Sums), "?")
	for name, bad := range map[string]string{
		"no signature": path, "another file's signature": sums + "?" + grant, "a changed signature": zip[:len(zip)-1] + map[bool]string{true: "1", false: "0"}[zip[len(zip)-1] == '0'],
	} {
		if code, _ = w.get(bad); code != 401 {
			t.Errorf("%s: %d", name, code)
		}
	}
	w.s.now = func() time.Time { return clock.Add(terraformLinkTTL + time.Minute) }
	if code, _ = w.get(zip); code != 401 {
		t.Fatalf("a link past its time: %d", code)
	}
	if code, _ = w.get(path, "Authorization", "Bearer ci-token-0123456789"); code != 200 {
		t.Fatalf("a token works without a signature: %d", code)
	}
}

func TestTerraformLockfile(t *testing.T) {
	list, known, err := parseLockfile(".terraform.lock.hcl", []byte(`# This file is maintained automatically by "terraform init".
provider "registry.terraform.io/hashicorp/null" {
  version     = "3.2.3"
  constraints = "3.2.3"
  hashes = [
    "h1:obXguGZUWtNAO09f1f9Cb7hsPCOGXuGdN8bn/ohKRBQ=",
  ]
}

provider "registry.terraform.io/Hetznercloud/hcloud" {
  version = "1.50.0"
}

provider "app.terraform.io/acme/internal" {
  version = "0.1.0"
}
`))
	want := []projectPackage{{"terraform", "hashicorp/null", "3.2.3"}, {"terraform", "hetznercloud/hcloud", "1.50.0"}}
	if err != nil || !known || fmt.Sprint(list) != fmt.Sprint(want) {
		t.Fatalf("got %v %v %v", list, known, err)
	}
}

// The registry dated every version of this module yesterday. GitHub says when each commit was merged
// into the default branch, which the repository's owner can't choose.
func TestTerraformModuleAgeFromGitHub(t *testing.T) {
	w := terraformWorld(t)
	w.status = map[string]int{}
	ages := map[string]int{"1.0.0": 1, "1.1.0": 1, "1.2.0": 1, "1.3.0": 1}
	w.addTerraform("acme/old/aws", ages)
	pulls := func(version, commit, mergeCommit, base string, age int) string {
		w.headers["/tf/v1/modules/acme/old/aws/"+version+"/download"] = [2]string{"X-Terraform-Get", "git::https://github.com/acme/terraform-thing?ref=" + commit}
		at := "/github/repos/acme/terraform-thing/commits/" + commit + "/pulls"
		w.docs[at] = fmt.Sprintf(`[{"merged_at":%q,"merge_commit_sha":%q,"base":{"ref":%q,"repo":{"default_branch":"main"}}}]`,
			clock.Add(-time.Duration(age)*24*time.Hour).Format(time.RFC3339), mergeCommit, base)
		return at
	}
	a, b, c, d := strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("c", 40), strings.Repeat("d", 40)
	pulls("1.0.0", a, a, "main", 400)                       // merged long ago: old
	pulls("1.1.0", b, strings.Repeat("9", 40), "main", 400) // only part of a pull request: no proof
	pulls("1.2.0", c, c, "release", 400)                    // merged, but not into the default branch
	pulls("1.3.0", d, d, "main", 2)                         // merged two days ago: still new
	code, body := w.get("/terraform/v1/modules/acme/old/aws/versions")
	if code != 200 || body != `{"modules":[{"versions":[{"version":"1.0.0"}]}]}`+"\n" {
		t.Fatalf("only the version with a proven old merge should be offered: %d %s", code, body)
	}
	// GitHub's rate limit pauses the questions, and the version keeps the registry's date meanwhile.
	ages["1.4.0"] = 1
	w.addTerraform("acme/old/aws", ages)
	w.s.db.Exec(`DELETE FROM meta`)
	pulls("1.0.0", a, a, "main", 400)
	pulls("1.1.0", b, strings.Repeat("9", 40), "main", 400)
	pulls("1.2.0", c, c, "release", 400)
	pulls("1.3.0", d, d, "main", 2)
	limited := pulls("1.4.0", strings.Repeat("e", 40), strings.Repeat("e", 40), "main", 400)
	w.status[limited] = http.StatusForbidden
	if _, body = w.get("/terraform/v1/modules/acme/old/aws/versions"); strings.Contains(body, `"1.4.0"`) || w.s.githubLimited.Load() <= clock.Unix() {
		t.Fatalf("a refusal from GitHub should pause the questions: %s", body)
	}
	// Once GitHub answers again, the version it refused is asked about again.
	delete(w.status, limited)
	w.s.githubLimited.Store(0)
	if _, body = w.get("/terraform/v1/modules/acme/old/aws/versions"); !strings.Contains(body, `"1.4.0"`) || strings.Contains(body, `"1.1.0"`) {
		t.Fatalf("after GitHub's limit: %s", body)
	}
	// Each answer is kept, so GitHub is asked once for each commit.
	before := w.upstream.Load()
	w.get("/terraform/v1/modules/acme/old/aws/versions")
	if n := w.upstream.Load() - before; n != 0 {
		t.Fatalf("a second list asked upstream %d more times", n)
	}

	// The switch turns the proof off.
	off := terraformWorld(t)
	off.s.cfg.ModuleCommitAge = false
	off.addTerraform("acme/old/aws", map[string]int{"1.0.0": 1})
	off.docs["/github/repos/acme/terraform-thing/commits/"+terraformCommit+"/pulls"] = w.docs["/github/repos/acme/terraform-thing/commits/"+a+"/pulls"]
	if code, _ := off.get("/terraform/v1/modules/acme/old/aws/versions"); code != 403 {
		t.Fatalf("with the proof off, the registry's date decides: %d", code)
	}
}

// With no proof from GitHub, an admin can allow the versions the registry dated together, in one step.
func TestTerraformAcceptRedatedVersions(t *testing.T) {
	w := terraformWorld(t)
	w.addTerraform("acme/bot/aws", map[string]int{"1.0.0": 1, "1.1.0": 1, "1.2.0": 1})
	if code, _ := w.get("/terraform/v1/modules/acme/bot/aws/versions"); code != 403 {
		t.Fatalf("no version has a proven age: %d", code)
	}
	admin := w.adminBrowser()
	if _, page := w.page(admin, "/packages/terraform/acme/bot/aws"); !strings.Contains(page, "gave 3 versions of this module a new date") {
		t.Fatal("the page should say why they are held")
	}
	if code, body, _ := w.form(admin, "/overrides/accept-redated", url.Values{"eco": {"terraform"}, "name": {"acme/bot/aws"}, "reason": {"checked against the repository"}}); code != http.StatusSeeOther {
		t.Fatalf("accept: %d %s", code, body)
	}
	if code, body := w.get("/terraform/v1/modules/acme/bot/aws/versions"); code != 200 || !strings.Contains(body, `"1.2.0"`) {
		t.Fatalf("after the admin allowed them: %d %s", code, body)
	}
	// The allow ends with the quarantine, and a later version still waits.
	var n int
	w.s.db.QueryRow(`SELECT count(*) FROM overrides WHERE name='acme/bot/aws' AND action='allow' AND expires_at=?`, clock.Add(6*24*time.Hour).Unix()).Scan(&n)
	if n != 3 {
		t.Fatalf("allows that end with the quarantine: %d", n)
	}
	w.addTerraform("acme/bot/aws", map[string]int{"1.0.0": 1, "1.1.0": 1, "1.2.0": 1, "2.0.0": 0})
	w.s.db.Exec(`DELETE FROM meta`)
	if _, body := w.get("/terraform/v1/modules/acme/bot/aws/versions"); strings.Contains(body, `"2.0.0"`) {
		t.Fatalf("a version published later must wait: %s", body)
	}
}

func TestTerraformModulesInInventory(t *testing.T) {
	list, known, err := parseLockfile(".terraform/modules/modules.json", []byte(`{"Modules":[{"Key":"","Source":"","Dir":"."},
{"Key":"label","Source":"registry.terraform.io/CloudPosse/label/null","Version":"0.25.0","Dir":".terraform/modules/label"},
{"Key":"user","Source":"registry.terraform.io/terraform-aws-modules/iam/aws//modules/iam-user","Version":"5.0.0","Dir":"x"},
{"Key":"git","Source":"git::https://github.com/acme/mod.git?ref=v1","Dir":"y"},
{"Key":"other","Source":"app.terraform.io/acme/vpc/aws","Version":"1.0.0","Dir":"z"}]}`))
	want := []projectPackage{{"terraform", "cloudposse/label/null", "0.25.0"}, {"terraform", "terraform-aws-modules/iam/aws", "5.0.0"}}
	if err != nil || !known || fmt.Sprint(list) != fmt.Sprint(want) {
		t.Fatalf("modules: %v %v %v", list, known, err)
	}
}

// OSV has no Terraform data, so a custom feed is how a known-bad provider or module gets refused.
func TestTerraformCustomFeeds(t *testing.T) {
	w := terraformWorld(t)
	list := "terraform acme/thing/aws 1.0.0 Reported by the platform team\n"
	osv := `[{"id":"VEND-9","summary":"Backdoored build","affected":[{"package":{"name":"HashiCorp/null","ecosystem":"Terraform"},"versions":["3.2.3"]}]}]`
	status := 200
	listSrv, osvSrv := feedServer(t, &list, &status), feedServer(t, &osv, &status)
	w.s.cfg.Managed = &managedSettings{File: "pratique.yaml", Feeds: []customFeed{
		{Name: "team", URL: listSrv.URL, Format: "blocklist"}, {Name: "vendor", URL: osvSrv.URL, Format: "osv"},
	}}
	if err := w.s.syncCustomFeeds(t.Context()); err != nil {
		t.Fatal(err)
	}
	if code, body := w.get("/terraform/v1/modules/acme/thing/aws/versions"); code != 403 {
		t.Fatalf("the only old version of the module is listed: %d %s", code, body)
	}
	code, body := w.get("/terraform/v1/providers/hashicorp/null/versions")
	if code != 200 || strings.Contains(body, `"3.2.3"`) || !strings.Contains(body, `"3.2.2"`) {
		t.Fatalf("the provider version in the OSV feed should be left out: %d %s", code, body)
	}
	if code, body = w.get("/terraform/files/providers/hashicorp/null/3.2.3/linux_amd64/terraform-provider-null_3.2.3_linux_amd64.zip"); code != 403 || !strings.Contains(body, "vendor:VEND-9") {
		t.Fatalf("its file: %d %s", code, body)
	}
}

func TestTerraformLockcheckReadsInstalledModules(t *testing.T) {
	dir := t.TempDir()
	write := func(p, content string) {
		full := filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// A module's own files under .terraform aren't this project's lockfiles.
	write(".terraform/modules/label/test/package-lock.json", `"resolved":"https://evil.example/x.tgz"`)
	write(".terraform/modules/modules.json", `{"Modules":[{"Key":"label","Source":"registry.terraform.io/cloudposse/label/null","Version":"0.25.0","Dir":"x"}]}`)
	if err := runLockcheck([]string{"--registry=https://pratique.example.com", dir}); err != nil {
		t.Fatalf("registry modules only: %v", err)
	}
	write(".terraform/modules/modules.json", `{"Modules":[{"Key":"git","Source":"git::https://github.com/acme/mod.git?ref=v1","Dir":"y"}]}`)
	if err := runLockcheck([]string{"--registry=https://pratique.example.com", dir}); err == nil {
		t.Fatal("a module from git passed")
	}
}

// addTofu publishes versions, as "version" to age in days, on a fake OpenTofu registry. Its version
// lists say when each version was discovered, and a module's commit comes in a small document.
func (w *world) addTofu(name string, ages map[string]int) {
	var listed []any
	for v, age := range ages {
		listed = append(listed, map[string]any{"version": v, "discovered": clock.Add(-time.Duration(age) * 24 * time.Hour).Format(time.RFC3339Nano),
			"protocols": []string{"5.0"}, "platforms": []any{map[string]string{"os": "linux", "arch": "amd64"}}})
		if terraformIsModule(name) {
			w.docs["/tofu/v1/modules/"+name+"/"+v+"/download"] = `{"location":"git::https://github.com/acme/terraform-thing?ref=` + terraformCommit + `"}`
			continue
		}
		file := "terraform-provider-" + name[strings.Index(name, "/")+1:] + "_" + v + "_linux_amd64.zip"
		body := []byte("tofu build of " + name + v)
		w.files["/tofu/files/"+file] = body
		b, _ := json.Marshal(map[string]any{"filename": file, "download_url": w.up.URL + "/tofu/files/" + file, "shasum": hexsum(body),
			"shasums_url": w.up.URL + "/tofu/files/" + v + "_SHA256SUMS", "shasums_signature_url": w.up.URL + "/tofu/files/" + v + "_SHA256SUMS.sig"})
		w.docs["/tofu/v1/providers/"+name+"/"+v+"/download/linux/amd64"] = string(b)
	}
	if terraformIsModule(name) {
		b, _ := json.Marshal(map[string]any{"modules": []any{map[string]any{"versions": listed}}})
		w.docs["/tofu/v1/modules/"+name+"/versions"] = string(b)
		return
	}
	b, _ := json.Marshal(map[string]any{"versions": listed})
	w.docs["/tofu/v1/providers/"+name+"/versions"] = string(b)
}

// OpenTofu's registry is its own registry: the same provider name there is OpenTofu's own build.
func TestOpenTofu(t *testing.T) {
	w := terraformWorld(t)
	w.addTofu("hashicorp/null", map[string]int{"3.2.3": 30, "3.2.4": 1})
	w.addTofu("acme/thing/aws", map[string]int{"1.0.0": 60, "1.1.0": 1})
	code, body := w.get("/opentofu/v1/providers/HashiCorp/null/versions")
	if code != 200 || !strings.Contains(body, `"3.2.3"`) || !strings.Contains(body, `"platforms"`) || strings.Contains(body, `"3.2.4"`) {
		t.Fatalf("the list should have the old version with its platforms, and not the new one: %d %s", code, body)
	}
	code, body = w.get("/opentofu/v1/providers/hashicorp/null/3.2.3/download/linux/amd64")
	var doc struct {
		Download string `json:"download_url"`
	}
	if code != 200 || json.Unmarshal([]byte(body), &doc) != nil || !strings.HasPrefix(doc.Download, w.front.URL+"/opentofu/files/providers/hashicorp/null/3.2.3/linux_amd64/") {
		t.Fatalf("package document: %d %s", code, body)
	}
	if code, body = w.get(pathOf(t, doc.Download)); code != 200 || body != "tofu build of hashicorp/null3.2.3" {
		t.Fatalf("archive: %d %s", code, body)
	}
	// Terraform's build of the same name and version is another file, with its own pin.
	if code, body = w.get("/terraform/files/providers/hashicorp/null/3.2.3/linux_amd64/terraform-provider-null_3.2.3_linux_amd64.zip"); code != 200 || body != "zip hashicorp/null3.2.3" {
		t.Fatalf("Terraform's build: %d %s", code, body)
	}
	if n := w.incidents("hash-changed") + w.incidents("hash-mismatch"); n != 0 {
		t.Fatalf("two registries, two pins: %d incidents", n)
	}
	if code, _ = w.get("/opentofu/files/providers/hashicorp/null/3.2.4/linux_amd64/terraform-provider-null_3.2.4_linux_amd64.zip"); code != 403 {
		t.Fatalf("a held version: %d", code)
	}
	// A link signed for one registry's file isn't good for the other's.
	_, grant, _ := strings.Cut(pathOf(t, doc.Download), "?")
	w.s.cfg.AllowAnonymous = false
	if code, _ = w.get("/terraform/files/providers/hashicorp/null/3.2.3/linux_amd64/terraform-provider-null_3.2.3_linux_amd64.zip?" + grant); code != 401 {
		t.Fatalf("a link for the other registry: %d", code)
	}
	w.s.cfg.AllowAnonymous = true

	if code, body = w.get("/opentofu/v1/modules/acme/thing/aws/versions"); code != 200 || !strings.Contains(body, `"1.0.0"`) || strings.Contains(body, `"1.1.0"`) {
		t.Fatalf("module versions: %d %s", code, body)
	}
	req, _ := http.NewRequest("GET", w.front.URL+"/opentofu/v1/modules/acme/thing/aws/1.0.0/download", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	get := resp.Header.Get("X-Terraform-Get")
	if resp.StatusCode != 204 || !strings.HasPrefix(get, w.front.URL+"/opentofu/files/modules/acme/thing/aws/1.0.0/module.tar.gz//terraform-thing-"+terraformCommit+"?archive=tar.gz&grant=") {
		t.Fatalf("module location: %d %q", resp.StatusCode, get)
	}
	link := strings.Replace(strings.Replace(get, "//terraform-thing-"+terraformCommit, "", 1), "archive=tar.gz&", "", 1)
	if code, body = w.get(pathOf(t, link)); code != 200 || body != "module archive" {
		t.Fatalf("module archive: %d %s", code, body)
	}
	if code, _ := w.page(w.adminBrowser(), "/packages/opentofu/hashicorp/null"); code != 200 {
		t.Fatalf("package page: %d", code)
	}

	// Lock files and the module list name the registry, and each goes to its own.
	list, _, _ := parseLockfile(".terraform.lock.hcl", []byte("provider \"registry.opentofu.org/HashiCorp/null\" {\n  version = \"3.2.3\"\n}\nprovider \"registry.terraform.io/hashicorp/null\" {\n  version = \"3.2.2\"\n}\n"))
	mods, _, _ := parseLockfile("modules.json", []byte(`{"Modules":[{"Key":"a","Source":"registry.opentofu.org/acme/thing/aws","Version":"1.0.0"}]}`))
	want := []projectPackage{{"opentofu", "hashicorp/null", "3.2.3"}, {"terraform", "hashicorp/null", "3.2.2"}, {"opentofu", "acme/thing/aws", "1.0.0"}}
	if got := append(list, mods...); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("inventory: %v", got)
	}
}

// An admin sets the registries, the download hosts, the merge-date proof and the GitHub token on the
// Settings page, and the next request uses them.
func TestTerraformSettingsInTheUI(t *testing.T) {
	cleanConfigEnv(t)
	w := terraformWorld(t)
	if w.s.secretsKey == nil {
		w.s.secretsKey = make([]byte, 32)
	}
	admin := w.adminBrowser()
	form := func(over url.Values) url.Values {
		f := url.Values{"section": {"terraform"}, "terraform_upstream": {w.up.URL + "/tf"}, "opentofu_upstream": {w.up.URL + "/tofu"},
			"terraform_download_hosts": {"releases.hashicorp.com"}, "module_commit_age": {"on"}}
		for k, v := range over {
			f[k] = v
		}
		return f
	}
	for _, bad := range []url.Values{{"terraform_upstream": {"http://registry.example.com"}}, {"opentofu_upstream": {"https://registry.example.com/?a=b"}},
		{"terraform_upstream": {"https://user:pw@registry.example.com"}}, {"terraform_download_hosts": {"https://github.com/acme"}}} {
		if code, _, _ := w.form(admin, "/settings/config", form(bad)); code != 400 {
			t.Fatalf("%v was saved: %d", bad, code)
		}
	}
	// The fake OpenTofu registry now answers for Terraform, the proof is off, and there is a token.
	w.addTofu("hashicorp/null", map[string]int{"3.2.3": 30})
	save := form(url.Values{"terraform_upstream": {w.up.URL + "/tofu/"}, "terraform_download_hosts": {"Files.Example.com\nreleases.hashicorp.com"}, "github_token": {"ghp_test-token"}})
	delete(save, "module_commit_age")
	if code, body, _ := w.form(admin, "/settings/config", save); code != 303 {
		t.Fatalf("settings: %d %s", code, body)
	}
	c := w.s.conf()
	if w.s.tfUpstream("terraform") != w.up.URL+"/tofu" || c.ModuleCommitAge || c.GitHubToken != "ghp_test-token" || !w.s.upstreamAllowed("https://files.example.com/a.zip") || w.s.upstreamAllowed("https://github.com/a.zip") {
		t.Fatalf("the settings didn't apply: %+v", c.TerraformDownloadHosts)
	}
	// An empty registry goes back to the server's own.
	if code, _, _ := w.form(admin, "/settings/config", form(url.Values{"terraform_upstream": {""}})); code != 303 || w.s.tfUpstream("terraform") != w.up.URL+"/tf" {
		t.Fatalf("an empty registry: %d %s", code, w.s.tfUpstream("terraform"))
	}
	if w.s.conf().GitHubToken != "ghp_test-token" {
		t.Fatal("an empty token field removed the token")
	}
	var raw string
	w.s.db.QueryRow(`SELECT value FROM config WHERE name='github_token'`).Scan(&raw)
	if !strings.HasPrefix(raw, sealedPrefix) {
		t.Fatalf("the token is stored as %q", raw)
	}
	if code, body := w.page(admin, "/settings"); code != 200 || strings.Contains(body, "ghp_test-token") || !strings.Contains(body, "Terraform and OpenTofu") {
		t.Fatalf("settings page: %d", code)
	}
}
