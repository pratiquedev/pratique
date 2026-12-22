package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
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
	if w.s.secretsKey == nil { // Postgres in CI: no key file, so give it the variable's worth
		w.s.secretsKey = make([]byte, 32)
	}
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
	// The registry dates every version again when it reads the repository again. A version that was
	// never served waits again, because its tag can have moved. One that was served keeps its pin.
	w.s.now = func() time.Time { return clock.Add(30 * 24 * time.Hour) }
	w.addTerraform("acme/thing/aws", map[string]int{"1.0.0": -29, "1.1.0": -29, "0.9.0": -29}) // a day before the new now
	w.s.db.Exec(`DELETE FROM meta`)
	if code, body = w.get("/terraform/v1/modules/acme/thing/aws/versions"); code != 200 || !strings.Contains(body, `"1.0.0"`) || strings.Contains(body, `"0.9.0"`) {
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
	if code, _ = w.get("/terraform/files/modules/acme/thing/aws/1.1.0/module.tar.gz"); code != 403 {
		t.Fatalf("a held module version: %d", code)
	}
	// The same version at another commit is a tag that moved.
	at := "/tf/v1/modules/acme/thing/aws/1.0.0/download"
	w.headers[at] = [2]string{"X-Terraform-Get", "git::https://github.com/acme/terraform-thing?ref=" + strings.Repeat("f", 40)}
	if code, _ = w.get(pathOf(t, link)); code != 403 || w.incidents("hash-changed") != 1 {
		t.Fatalf("a version that moved to another commit: %d", code)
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
