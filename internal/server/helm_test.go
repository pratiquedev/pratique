package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func makeChart(t *testing.T, name, version string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	body := fmt.Sprintf("apiVersion: v2\nname: %s\nversion: %s\ndescription: a test chart\n", name, version)
	tw.WriteHeader(&tar.Header{Name: name + "/Chart.yaml", Mode: 0o644, Size: int64(len(body))})
	io.WriteString(tw, body)
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

type helmRelease struct {
	version string
	age     int // days
}

// addHelmRepo publishes one chart's versions in a classic repository at /charts on the fake upstream.
func (w *world) addHelmRepo(chart string, releases ...helmRelease) {
	var versions []map[string]any
	for _, r := range releases {
		body := makeChart(w.t, chart, r.version)
		file := chart + "-" + r.version + ".tgz"
		w.files["/charts/files/"+file] = body
		versions = append(versions, map[string]any{"name": chart, "version": r.version, "digest": hexsum(body),
			"created": clock.Add(-time.Duration(r.age) * 24 * time.Hour).Format(time.RFC3339Nano), "urls": []string{"files/" + file}})
	}
	b, _ := yaml.Marshal(map[string]any{"apiVersion": "v1", "entries": map[string]any{chart: versions}})
	w.docs["/charts/index.yaml"] = string(b)
}

// addOCIChart pushes one version of a chart to the fake upstream, as a registry. The publisher claims
// it was created claimedAge days ago.
func (w *world) addOCIChart(repo, tag string, claimedAge int, configType string) (manifest, layer []byte) {
	chart := repo[strings.LastIndex(repo, "/")+1:]
	layer = makeChart(w.t, chart, tag)
	config := []byte(`{"name":"` + chart + `","version":"` + tag + `"}`)
	annotations := map[string]string{"org.opencontainers.image.created": clock.Add(-time.Duration(claimedAge) * 24 * time.Hour).Format(time.RFC3339)}
	if claimedAge < 0 {
		annotations = nil // as many real charts are
	}
	manifest, _ = json.Marshal(map[string]any{"schemaVersion": 2, "mediaType": ociManifestType,
		"config":      map[string]any{"mediaType": configType, "digest": "sha256:" + hexsum(config), "size": len(config)},
		"layers":      []any{map[string]any{"mediaType": helmLayerType, "digest": "sha256:" + hexsum(layer), "size": len(layer)}},
		"annotations": annotations})
	w.docs["/v2/"+repo+"/manifests/"+tag] = string(manifest)
	w.files["/v2/"+repo+"/blobs/sha256:"+hexsum(config)] = config
	w.files["/v2/"+repo+"/blobs/sha256:"+hexsum(layer)] = layer
	var doc struct {
		Tags []string `json:"tags"`
	}
	json.Unmarshal([]byte(w.docs["/v2/"+repo+"/tags/list"]), &doc)
	b, _ := json.Marshal(map[string]any{"tags": append(doc.Tags, tag)})
	w.docs["/v2/"+repo+"/tags/list"] = string(b)
	return manifest, layer
}

func helmWorld(t *testing.T) (*world, string) {
	w := newWorld(t)
	registry := strings.TrimPrefix(w.up.URL, "http://")
	w.s.cfg.HelmRepos = []string{"stable=" + w.up.URL + "/charts"}
	w.s.cfg.HelmRegistries = []string{registry}
	w.s.cfg.Reserved = append(w.s.cfg.Reserved, "acme/*")
	w.s.ociScheme = "http"
	return w, registry
}

func (w *world) send(method, path, token string, body []byte) (int, http.Header, []byte) {
	w.t.Helper()
	req, _ := http.NewRequest(method, w.front.URL+path, bytes.NewReader(body))
	if token != "" {
		req.SetBasicAuth("x", token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		w.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, b
}

func helmIndexVersions(t *testing.T, body, chart string) map[string]string {
	t.Helper()
	var doc struct {
		Entries map[string][]struct {
			Version string
			URLs    []string `yaml:"urls"`
		}
	}
	if err := yaml.Unmarshal([]byte(body), &doc); err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, v := range doc.Entries[chart] {
		out[v.Version] = v.URLs[0]
	}
	return out
}

func TestHelmRepositoryOffersOnlyClearedVersions(t *testing.T) {
	w, _ := helmWorld(t)
	w.addHelmRepo("web", helmRelease{"1.0.0", 60}, helmRelease{"1.1.0", 1})

	code, body := w.get("/helm/stable/index.yaml")
	got := helmIndexVersions(t, body, "web")
	if code != 200 || len(got) != 1 || got["1.0.0"] != "charts/web-1.0.0.tgz" {
		t.Fatalf("index: %d %v", code, got)
	}
	if code, file := w.get("/helm/stable/charts/web-1.0.0.tgz"); code != 200 || file != string(makeChart(t, "web", "1.0.0")) {
		t.Fatalf("old version: %d", code)
	}
	if code, msg := w.get("/helm/stable/charts/web-1.1.0.tgz"); code != 403 || !strings.Contains(msg, "quarantine") {
		t.Fatalf("new version by its address: %d %s", code, msg)
	}
	if code, _ := w.get("/helm/other/index.yaml"); code != 404 {
		t.Fatalf("a repository nobody listed: %d", code)
	}
	if w.events("cleared") != 1 {
		t.Fatalf("downloads recorded: %d", w.events("cleared"))
	}
	for path, want := range map[string]string{"/packages/helm/stable/web": "1.1.0", "/packages?eco=helm": "stable", "/": "Helm", "/connect": "helm repo add", "/settings": "Chart repositories"} {
		if code, page := w.page(w.adminBrowser(), path); code != 200 || !strings.Contains(page, want) {
			t.Fatalf("%s: %d, and %q isn't on it", path, code, want)
		}
	}
}

func TestHelmRepositoryFileMustMatchItsDigest(t *testing.T) {
	w, _ := helmWorld(t)
	w.addHelmRepo("web", helmRelease{"1.0.0", 60})
	w.files["/charts/files/web-1.0.0.tgz"] = []byte("another file")
	if code, _ := w.get("/helm/stable/charts/web-1.0.0.tgz"); code != 403 || w.incidents("hash-mismatch") != 1 {
		t.Fatalf("a file that isn't the indexed one: %d, incidents %d", code, w.incidents("hash-mismatch"))
	}
}

func TestHelmRepositoryWhoseFilesAreInARegistry(t *testing.T) {
	w, registry := helmWorld(t)
	chart := makeChart(t, "web", "1.0.0")
	w.files["/v2/org/web/blobs/sha256:"+hexsum(chart)] = chart
	b, _ := yaml.Marshal(map[string]any{"apiVersion": "v1", "entries": map[string]any{"web": []any{map[string]any{"name": "web", "version": "1.0.0",
		"digest": hexsum(chart), "created": days(60), "urls": []string{"oci://" + registry + "/org/web:1.0.0"}}}}})
	w.docs["/charts/index.yaml"] = string(b)
	if code, file := w.get("/helm/stable/charts/web-1.0.0.tgz"); code != 200 || file != string(chart) {
		t.Fatalf("a file the index keeps in a registry: %d %s", code, file)
	}
	w.s.cfg.HelmRegistries = nil
	w.s.db.Exec(`DELETE FROM artifacts`)
	if code, _ := w.get("/helm/stable/charts/web-1.0.0.tgz"); code != 403 {
		t.Fatalf("a registry that isn't listed: %d", code)
	}
}

func TestHelmVersionThatAppearsWithAnOldDateIsHeld(t *testing.T) {
	w, _ := helmWorld(t)
	w.addHelmRepo("web", helmRelease{"1.0.0", 60})
	w.get("/helm/stable/index.yaml")

	w.addHelmRepo("web", helmRelease{"1.0.0", 60}, helmRelease{"1.2.0", 100})
	w.advance(time.Hour)
	_, body := w.get("/helm/stable/index.yaml")
	if got := helmIndexVersions(t, body, "web"); len(got) != 1 || w.incidents("backdated") != 1 {
		t.Fatalf("index after a back-dated release: %v, incidents %d", got, w.incidents("backdated"))
	}
}

func TestHelmChartFromARegistry(t *testing.T) {
	w, registry := helmWorld(t)
	manifest, layer := w.addOCIChart("org/web", "1.0.0", 60, helmConfigType)
	base := "/v2/helm/" + registry + "/org/web"

	if code, _ := w.get("/v2/"); code != 200 {
		t.Fatalf("/v2/: %d", code)
	}
	code, hdr, body := w.send("GET", base+"/manifests/1.0.0", "", nil)
	if code != 200 || string(body) != string(manifest) || hdr.Get("Docker-Content-Digest") != "sha256:"+hexsum(manifest) {
		t.Fatalf("manifest: %d %s", code, body)
	}
	if code, _, _ := w.send("HEAD", base+"/manifests/sha256:"+hexsum(manifest), "", nil); code != 200 {
		t.Fatalf("manifest by digest: %d", code)
	}
	if code, _, body := w.send("GET", base+"/blobs/sha256:"+hexsum(layer), "", nil); code != 200 || string(body) != string(layer) {
		t.Fatalf("archive: %d", code)
	}
	if w.events("cleared") != 1 {
		t.Fatalf("downloads recorded: %d", w.events("cleared"))
	}

	if code, page := w.page(w.adminBrowser(), "/packages/helm/"+registry+"/org/web"); code != 200 || !strings.Contains(page, "1.0.0") {
		t.Fatalf("the chart's page: %d", code)
	}

	// The tag is moved upstream. Pratique keeps serving the manifest it first saw.
	w.addOCIChart("org/web", "1.0.0", 60, helmConfigType)
	w.docs["/v2/org/web/manifests/1.0.0"] = strings.Replace(string(manifest), `"schemaVersion":2`, `"schemaVersion": 2`, 1)
	w.advance(time.Hour)
	if _, hdr, _ := w.send("GET", base+"/manifests/1.0.0", "", nil); hdr.Get("Docker-Content-Digest") != "sha256:"+hexsum(manifest) {
		t.Fatal("a moved tag changed what is served")
	}

	if code, _, body := w.send("GET", "/v2/helm/evil.example.com/org/web/manifests/1.0.0", "", nil); code != 404 || !strings.Contains(string(body), "isn't a registry") {
		t.Fatalf("a registry nobody listed: %d %s", code, body)
	}
	if code, _, _ := w.send("GET", "/v2/library/nginx/manifests/latest", "", nil); code != 404 {
		t.Fatalf("outside /helm/: %d", code)
	}
}

func TestHelmTagThatAppearsLaterIsAsOldAsItsFirstSight(t *testing.T) {
	w, registry := helmWorld(t)
	w.addOCIChart("org/web", "1.0.0", 60, helmConfigType)
	base := "/v2/helm/" + registry + "/org/web"
	if code, _ := w.get(base + "/manifests/1.0.0"); code != 200 {
		t.Fatalf("first pull: %d", code)
	}

	// A new tag claims to be two months old.
	_, layer := w.addOCIChart("org/web", "1.1.0", 60, helmConfigType)
	w.advance(time.Hour)
	if code, msg := w.get(base + "/manifests/1.1.0"); code != 403 || !strings.Contains(msg, "quarantine") {
		t.Fatalf("new tag: %d %s", code, msg)
	}
	if code, _ := w.get(base + "/blobs/sha256:" + hexsum(layer)); code != 403 {
		t.Fatalf("new tag's archive by its digest: %d", code)
	}
	if _, tags := w.get(base + "/tags/list"); !strings.Contains(tags, `"1.0.0"`) || strings.Contains(tags, `"1.1.0"`) {
		t.Fatalf("tags: %s", tags)
	}
	w.advance(8 * 24 * time.Hour)
	if code, _ := w.get(base + "/manifests/1.1.0"); code != 200 {
		t.Fatalf("after the quarantine: %d", code)
	}
	if _, tags := w.get(base + "/tags/list"); !strings.Contains(tags, `"1.1.0"`) {
		t.Fatalf("tags after the quarantine: %s", tags)
	}
}

func TestHelmTagWithNoDate(t *testing.T) {
	w, registry := helmWorld(t)
	w.addOCIChart("org/web", "1.0.0", -1, helmConfigType)
	w.docs["/v2/org/web/tags/list"] = `{"tags":["1.0.0","sha256-abc.sig","latest"]}`
	base := "/v2/helm/" + registry + "/org/web"
	if code, msg := w.get(base + "/manifests/1.0.0"); code != 200 {
		t.Fatalf("a tag from the first listing with no date: %d %s", code, msg)
	}
	if _, tags := w.get(base + "/tags/list"); !strings.Contains(tags, `["1.0.0"]`) {
		t.Fatalf("tags that aren't versions were listed: %s", tags)
	}
	// One that appears later with no date waits, like any other new tag.
	w.addOCIChart("org/web", "1.1.0", -1, helmConfigType)
	w.docs["/v2/org/web/tags/list"] = `{"tags":["1.0.0","1.1.0"]}`
	w.advance(time.Hour)
	if code, _ := w.get(base + "/manifests/1.1.0"); code != 403 {
		t.Fatalf("a later tag with no date: %d", code)
	}
}

func TestOnlyHelmChartsPassFromARegistry(t *testing.T) {
	w, registry := helmWorld(t)
	w.addOCIChart("library/nginx", "1.27.0", 60, "application/vnd.oci.image.config.v1+json")
	if code, msg := w.get("/v2/helm/" + registry + "/library/nginx/manifests/1.27.0"); code != 403 || !strings.Contains(msg, "isn't a Helm chart") {
		t.Fatalf("a container image: %d %s", code, msg)
	}
}

func TestRegistryTokenIsFetchedAndOnlySentToTheRegistry(t *testing.T) {
	w, _ := helmWorld(t)
	manifest, _ := w.addOCIChart("org/web", "1.0.0", 60, helmConfigType)
	asked := 0
	var reg *httptest.Server
	reg = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			asked++
			if r.URL.Query().Get("scope") != "repository:org/web:pull" || r.URL.Query().Get("service") != "reg" {
				http.Error(rw, "bad scope", 400)
				return
			}
			io.WriteString(rw, `{"token":"t1","expires_in":300}`)
		case r.Header.Get("Authorization") != "Bearer t1":
			rw.Header().Set("WWW-Authenticate", `Bearer realm="`+reg.URL+`/token",service="reg",scope="repository:org/web:pull"`)
			http.Error(rw, "unauthorized", 401)
		case strings.HasSuffix(r.URL.Path, "/tags/list"):
			io.WriteString(rw, `{"tags":["1.0.0"]}`)
		default:
			rw.Write(manifest)
		}
	}))
	t.Cleanup(reg.Close)
	host := strings.TrimPrefix(reg.URL, "http://")
	w.s.cfg.HelmRegistries = []string{host}
	if code, _ := w.get("/v2/helm/" + host + "/org/web/manifests/1.0.0"); code != 200 || asked != 1 {
		t.Fatalf("pull through a registry that wants a token: %d, token asked %d times", code, asked)
	}
}

func TestPrivateChartUploadedIsServedBothWays(t *testing.T) {
	w, _ := helmWorld(t)
	publisher := w.mintToken(w.adminBrowser(), url.Values{"name": {"ci"}, "publish": {"on"}, "expires_days": {"30"}})
	reader := w.mintToken(w.adminBrowser(), url.Values{"name": {"dev"}, "expires_days": {"30"}})
	chart := makeChart(t, "web", "1.0.0")

	if code, _, _ := w.send("POST", "/helm/acme/api/charts", reader, chart); code != 403 {
		t.Fatalf("a read token published: %d", code)
	}
	if code, _, body := w.send("POST", "/helm/other/api/charts", publisher, chart); code != 403 || !strings.Contains(string(body), "PRATIQUE_RESERVED") {
		t.Fatalf("a name that isn't reserved: %d %s", code, body)
	}
	if code, _, _ := w.send("POST", "/helm/stable/api/charts", publisher, chart); code != 403 {
		t.Fatalf("under a public repository: %d", code)
	}
	if code, _, body := w.send("POST", "/helm/acme/api/charts", publisher, []byte("not a chart")); code != 400 {
		t.Fatalf("not a chart: %d %s", code, body)
	}
	if code, _, body := w.send("POST", "/helm/acme/api/charts", publisher, chart); code != 201 {
		t.Fatalf("publish: %d %s", code, body)
	}
	if code, _, _ := w.send("POST", "/helm/acme/api/charts", publisher, makeChart(t, "web", "1.0.0")); code != 409 {
		t.Fatalf("republish: %d", code)
	}

	_, index := w.get("/helm/acme/index.yaml")
	if got := helmIndexVersions(t, index, "web"); got["1.0.0"] != "charts/web-1.0.0.tgz" {
		t.Fatalf("index: %v", got)
	}
	if code, file := w.get("/helm/acme/charts/web-1.0.0.tgz"); code != 200 || file != string(chart) {
		t.Fatalf("file: %d", code)
	}
	code, _, body := w.send("GET", "/v2/helm/acme/web/manifests/1.0.0", reader, nil)
	m, err := helmManifest(body)
	if code != 200 || err != nil || m.Layers[0].Digest != "sha256:"+hexsum(chart) {
		t.Fatalf("manifest: %d %s", code, body)
	}
	if code, _, layer := w.send("GET", "/v2/helm/acme/web/blobs/"+m.Layers[0].Digest, reader, nil); code != 200 || string(layer) != string(chart) {
		t.Fatalf("archive from the registry: %d", code)
	}
	if code, _, config := w.send("GET", "/v2/helm/acme/web/blobs/"+m.Config.Digest, reader, nil); code != 200 || "sha256:"+hexsum(config) != m.Config.Digest {
		t.Fatalf("config from the registry: %d", code)
	}
	if w.upstream.Load() != 0 {
		t.Fatal("a private chart's name reached upstream")
	}

	// The Packages page can list only what was published here.
	w.addHelmRepo("public", helmRelease{"1.0.0", 60})
	w.get("/helm/stable/index.yaml", "Authorization", "Bearer "+reader)
	_, all := w.page(w.adminBrowser(), "/packages")
	_, private := w.page(w.adminBrowser(), "/packages?private=1")
	if !strings.Contains(all, "?private=1") || strings.Count(all, `class="cell-pkg"`) < 2 {
		t.Fatalf("the Packages page: %d rows", strings.Count(all, `class="cell-pkg"`))
	}
	if strings.Count(private, `class="cell-pkg"`) != 1 || !strings.Contains(private, `/packages/helm/acme/web"`) {
		t.Fatalf("the private list has %d rows", strings.Count(private, `class="cell-pkg"`))
	}
}

func TestPrivateChartPushedToTheRegistry(t *testing.T) {
	w, _ := helmWorld(t)
	publisher := w.mintToken(w.adminBrowser(), url.Values{"name": {"ci"}, "publish": {"on"}, "expires_days": {"30"}})
	reader := w.mintToken(w.adminBrowser(), url.Values{"name": {"dev"}, "expires_days": {"30"}})
	layer := makeChart(t, "web", "2.0.0+build.1")
	config := []byte(`{"name":"web","version":"2.0.0+build.1"}`)
	manifest, _ := json.Marshal(map[string]any{"schemaVersion": 2,
		"config": map[string]any{"mediaType": helmConfigType, "digest": "sha256:" + hexsum(config), "size": len(config)},
		"layers": []any{map[string]any{"mediaType": helmLayerType, "digest": "sha256:" + hexsum(layer), "size": len(layer)}}})
	base := "/v2/helm/acme/web"

	if code, _, _ := w.send("POST", base+"/blobs/uploads/", reader, nil); code != 403 {
		t.Fatalf("a read token opened an upload: %d", code)
	}
	for _, blob := range [][]byte{config, layer} {
		if code, _, _ := w.send("HEAD", base+"/blobs/sha256:"+hexsum(blob), publisher, nil); code != 404 {
			t.Fatalf("a blob nobody published exists: %d", code)
		}
		code, hdr, _ := w.send("POST", base+"/blobs/uploads/", publisher, nil)
		if code != 202 || hdr.Get("Location") == "" {
			t.Fatalf("open an upload: %d", code)
		}
		if code, _, body := w.send("PUT", hdr.Get("Location")+"?digest=sha256:"+hexsum(blob), publisher, blob); code != 201 {
			t.Fatalf("upload: %d %s", code, body)
		}
	}
	if code, _, body := w.send("PUT", base+"/manifests/9.9.9", publisher, manifest); code != 400 {
		t.Fatalf("a tag that isn't the chart's version: %d %s", code, body)
	}
	// Helm sends the manifest under its digest, then under the tag.
	for _, ref := range []string{"sha256:" + hexsum(manifest), "2.0.0_build.1"} {
		if code, _, body := w.send("PUT", base+"/manifests/"+ref, publisher, manifest); code != 201 {
			t.Fatalf("push as %s: %d %s", ref, code, body)
		}
	}
	changed := []byte(strings.Replace(string(manifest), `"schemaVersion":2`, `"schemaVersion": 2`, 1))
	if code, _, _ := w.send("PUT", base+"/manifests/2.0.0_build.1", publisher, changed); code != 409 {
		t.Fatalf("another manifest for a published version: %d", code)
	}
	if code, hdr, body := w.send("GET", base+"/manifests/2.0.0_build.1", reader, nil); code != 200 || string(body) != string(manifest) || hdr.Get("Docker-Content-Digest") != "sha256:"+hexsum(manifest) {
		t.Fatalf("pull: %d", code)
	}
	if _, tags := w.get(base+"/tags/list", "Authorization", "Bearer "+reader); !strings.Contains(tags, `"2.0.0_build.1"`) {
		t.Fatalf("tags: %s", tags)
	}
	_, index := w.get("/helm/acme/index.yaml")
	if got := helmIndexVersions(t, index, "web"); got["2.0.0+build.1"] == "" {
		t.Fatalf("the classic index of a pushed chart: %v", got)
	}
	if code, file := w.get("/helm/acme/charts/web-2.0.0+build.1.tgz"); code != 200 || file != string(layer) {
		t.Fatalf("the pushed chart as a file: %d", code)
	}
}
