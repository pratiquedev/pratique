package server

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

var (
	clock   = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	oldTime = clock.Add(-60 * 24 * time.Hour).Format(time.RFC3339)
	newTime = clock.Add(-24 * time.Hour).Format(time.RFC3339)
)

// world is a fake npm, PyPI and OSV behind a real Pratique server.
type world struct {
	t        *testing.T
	s        *Server
	front    *httptest.Server
	up       *httptest.Server
	files    map[string][]byte
	docs     map[string]string
	osv      map[string]string
	modified map[string]time.Time // a Last-Modified header to send with a path
	headers  map[string][2]string // one more header to send with a path
	status   map[string]int       // a path that answers with this status
	osvDown  atomic.Bool
	upstream atomic.Int64
}

func sri(b []byte) string {
	h := sha512.Sum512(b)
	return "sha512-" + base64.StdEncoding.EncodeToString(h[:])
}

func hexsum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func newWorld(t *testing.T) *world {
	w := &world{t: t, files: map[string][]byte{}, docs: map[string]string{}, osv: map[string]string{}, modified: map[string]time.Time{}}
	w.up = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/query" {
			if w.osvDown.Load() {
				http.Error(rw, "down", 500)
				return
			}
			var q struct {
				Package struct{ Name string } `json:"package"`
			}
			json.NewDecoder(r.Body).Decode(&q)
			b, ok := w.osv[q.Package.Name]
			if !ok {
				b = `{}`
			}
			io.WriteString(rw, b)
			return
		}
		w.upstream.Add(1)
		if at, ok := w.modified[r.URL.Path]; ok {
			rw.Header().Set("Last-Modified", at.UTC().Format(http.TimeFormat))
		}
		if code, ok := w.status[r.URL.Path]; ok {
			http.Error(rw, "refused", code)
			return
		}
		if h, ok := w.headers[r.URL.Path]; ok {
			rw.Header().Set(h[0], h[1])
		}
		if d, ok := w.docs[r.URL.EscapedPath()]; ok {
			io.WriteString(rw, d)
			return
		}
		if f, ok := w.files[r.URL.Path]; ok {
			rw.Write(f)
			return
		}
		http.NotFound(rw, r)
	}))
	t.Cleanup(w.up.Close)
	cfg := Config{
		DataDir: t.TempDir(), Quarantine: 7 * 24 * time.Hour, Reserved: []string{"@acme/*", "acme-*"},
		AdminToken: "admin-token-0123456789", ClientTokens: map[string]string{}, AllowAnonymous: true,
		GoProxy: w.up.URL, GoSumDB: w.up.URL, NPMUpstream: w.up.URL, PyPIUpstream: w.up.URL, PyPIFiles: w.up.URL, OSVURL: w.up.URL,
		OSVFeedURL: w.up.URL, PackagistURL: w.up.URL, PackagistAPI: w.up.URL,
		MavenUpstream: w.up.URL + "/maven2", GradlePluginsUpstream: w.up.URL + "/m2", NuGetUpstream: w.up.URL + "/nuget-up/v3/index.json",
		TerraformUpstream: w.up.URL + "/tf", OpenTofuUpstream: w.up.URL + "/tofu", ModuleCommitAge: true,
	}
	applyTestBackends(t, &cfg)
	s, err := newServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s.blockedMaxAge = 0 // tests change things and look straight away
	t.Cleanup(func() { s.db.Close() })
	s.now = func() time.Time { return clock }
	s.githubArchives, s.githubAPI = w.up.URL+"/codeload", w.up.URL+"/github"
	s.store = testClockStore{s.store}
	w.s = s
	w.front = httptest.NewServer(s.routes())
	s.cfg.PublicURL = w.front.URL
	t.Cleanup(w.front.Close)
	return w
}

// addNPM publishes versions as "version=rfc3339". Scoped names are stored the way clients ask.
func (w *world) addNPM(name string, latest string, versions map[string]string) {
	vs, times := map[string]any{}, map[string]string{"created": oldTime, "modified": newTime}
	base := name[strings.LastIndex(name, "/")+1:]
	for v, ts := range versions {
		file := fmt.Sprintf("/%s/-/%s-%s.tgz", name, base, v)
		body := []byte("tarball " + name + v)
		w.files[file] = body
		vs[v] = map[string]any{"name": name, "version": v, "readme": "drop me",
			"dependencies": map[string]string{"x": "1"},
			"dist":         map[string]string{"tarball": w.up.URL + file, "integrity": sri(body)}}
		times[v] = ts
	}
	b, _ := json.Marshal(map[string]any{"name": name, "dist-tags": map[string]string{"latest": latest}, "versions": vs, "time": times, "readme": "big"})
	w.docs["/"+strings.ReplaceAll(name, "/", "%2F")] = string(b)
}

func (w *world) get(path string, hdr ...string) (int, string) {
	w.t.Helper()
	req, _ := http.NewRequest("GET", w.front.URL+path, nil)
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		w.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func (w *world) packument(name string) map[string]any {
	w.t.Helper()
	code, body := w.get("/npm/"+url.PathEscape(name), "Accept", "application/vnd.npm.install-v1+json")
	if code != 200 {
		w.t.Fatalf("packument %s: %d %s", name, code, body)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		w.t.Fatal(err)
	}
	return out
}

func (w *world) events(action string) int {
	var n int
	w.s.db.QueryRow(`SELECT count(*) FROM events WHERE action=?`, action).Scan(&n)
	return n
}

func (w *world) incidents(kind string) int {
	var n int
	w.s.db.QueryRow(`SELECT count(*) FROM incidents WHERE kind=?`, kind).Scan(&n)
	return n
}
