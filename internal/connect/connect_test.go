package connect

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// fakeTools stands in for pip, uv, go and composer, keeping their settings in a map.
type fakeTools struct {
	settings map[string]string
	composer string
}

func (f *fakeTools) run(name string, args ...string) (string, error) {
	cmd := name + " " + strings.Join(args, " ")
	switch {
	case cmd == "pip3 --version", cmd == "uv --version":
		return "1.0", nil
	case strings.HasPrefix(cmd, "pip3 config --user set global.index-url "), strings.HasPrefix(cmd, "pip3 config get"):
		if args[1] == "get" {
			return f.settings["pip"], nil
		}
		f.settings["pip"] = args[4]
		return "", nil
	case cmd == "pip3 config --user get global.index-url":
		if v, ok := f.settings["pip"]; ok {
			return v, nil
		}
		return "ERROR: No such key - global.index-url", os.ErrNotExist
	case cmd == "pip3 config --user unset global.index-url":
		delete(f.settings, "pip")
		return "", nil
	case cmd == "go env GOPROXY":
		if v, ok := f.settings["goproxy"]; ok {
			return v, nil
		}
		return "https://proxy.golang.org,direct", nil
	case strings.HasPrefix(cmd, "go env -w GOPROXY=") && f.settings["fail go"] != "":
		return "go: cannot write go.env", os.ErrPermission
	case strings.HasPrefix(cmd, "go env -w GOPROXY="):
		f.settings["goproxy"] = strings.TrimPrefix(args[2], "GOPROXY=")
		return "", nil
	case cmd == "go env -u GOPROXY":
		delete(f.settings, "goproxy")
		return "", nil
	case cmd == "yarn --version" && f.settings["yarn"] != "":
		return f.settings["yarn"], nil
	case cmd == "yarn config get npmRegistryServer":
		return f.settings["yarn registry"], nil
	case cmd == "composer config --global repositories":
		if f.settings["composer repo.packagist"] == "false" {
			return `{"packagist.org":false}`, nil
		}
		return `{"packagist.org":{"type":"composer","url":"https://repo.packagist.org"}}`, nil
	case cmd == "composer config --global home":
		return f.composer, nil
	case strings.HasPrefix(cmd, "composer config --global --unset "):
		delete(f.settings, "composer "+args[3])
		return "", nil
	case strings.HasPrefix(cmd, "composer config --global "):
		f.settings["composer "+args[2]] = strings.Join(args[3:], " ")
		return "", nil
	}
	return "", ErrMissing
}

func testEnv(t *testing.T) (*Env, *fakeTools, *[]string) {
	home := t.TempDir()
	tools := &fakeTools{settings: map[string]string{}, composer: filepath.Join(home, ".composer")}
	var revoked []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/connect/device/revoke" {
			revoked = append(revoked, r.Header.Get("Authorization"))
		}
		io.WriteString(w, `{}`)
	}))
	t.Cleanup(srv.Close)
	env := map[string]string{}
	return &Env{Home: home, ConfigDir: filepath.Join(home, ".config"), Getenv: func(k string) string { return env[k] },
		Run: tools.run, Out: io.Discard, HTTP: toServer(srv)}, tools, &revoked
}

// toServer sends every request, whatever its host, to the test server.
func toServer(srv *httptest.Server) *http.Client {
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig.InsecureSkipVerify = true
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	return &http.Client{Transport: tr}
}

func put(t *testing.T, path, content string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(path), 0o700)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func get(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(b)
}

func TestConfigureAndDisconnectRestore(t *testing.T) {
	e, tools, revoked := testEnv(t)
	server, err := ServerURL("https://pratique.test:8443/")
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		e.netrcPath():    "machine github.com login me password gh\n",
		e.npmrcPath():    "@acme:registry=https://npm.acme.test/\nregistry=https://registry.npmjs.org/\nfund=false\n",
		e.uvConfigPath(): "[pip]\nindex-strategy = \"first-index\"\n",
		filepath.Join(tools.composer, "auth.json"): `{"github-oauth": {"github.com": "x"}}`,
	}
	for p, c := range files {
		put(t, p, c)
	}
	tools.settings["goproxy"] = "https://goproxy.acme.test"

	if err := e.Configure(server, "prq_one"); err != nil {
		t.Fatal(err)
	}
	netrc := get(t, e.netrcPath())
	if !strings.Contains(netrc, "machine github.com login me password gh") ||
		!strings.Contains(netrc, "machine pratique.test:8443 login token password prq_one") ||
		!strings.Contains(netrc, "machine pratique.test login token password prq_one") {
		t.Fatalf("netrc:\n%s", netrc)
	}
	npmrc := get(t, e.npmrcPath())
	if !strings.Contains(npmrc, "@acme:registry=https://npm.acme.test/") || !strings.Contains(npmrc, "registry=https://pratique.test:8443/npm/\n") ||
		!strings.Contains(npmrc, "//pratique.test:8443/npm/:_authToken=prq_one") || strings.Contains(npmrc, "registry.npmjs.org") {
		t.Fatalf("npmrc:\n%s", npmrc)
	}
	if tools.settings["pip"] != "https://pratique.test:8443/pypi/simple/" || tools.settings["goproxy"] != "https://pratique.test:8443/go" ||
		tools.settings["composer repo.packagist"] != "false" {
		t.Fatalf("tools: %v", tools.settings)
	}
	if uv := get(t, e.uvConfigPath()); !strings.Contains(uv, `index-strategy = "first-index"`) || !strings.Contains(uv, `url = "https://pratique.test:8443/pypi/simple/"`) {
		t.Fatalf("uv.toml:\n%s", uv)
	}
	if auth := get(t, filepath.Join(tools.composer, "auth.json")); !strings.Contains(auth, `"github.com": "x"`) || !strings.Contains(auth, `"password": "prq_one"`) {
		t.Fatalf("auth.json:\n%s", auth)
	}
	if fi, _ := os.Stat(e.netrcPath()); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("netrc mode %v", fi.Mode())
	}

	// Signing in again replaces the token everywhere, writes nothing twice, and revokes the old one.
	if err := e.Configure(server, "prq_two"); err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(get(t, e.npmrcPath()), "_authToken"); n != 1 || strings.Count(get(t, e.uvConfigPath()), "[[index]]") != 1 {
		t.Fatalf("second login duplicated settings:\n%s", get(t, e.npmrcPath()))
	}
	if strings.Contains(get(t, e.netrcPath()), "prq_one") || len(*revoked) != 1 || (*revoked)[0] != "Bearer prq_one" {
		t.Fatalf("old token: revoked %v\n%s", *revoked, get(t, e.netrcPath()))
	}

	if err := e.Disconnect(); err != nil {
		t.Fatal(err)
	}
	if (*revoked)[1] != "Bearer prq_two" {
		t.Fatalf("logout should revoke the token: %v", *revoked)
	}
	for p, want := range files {
		got := get(t, p)
		if strings.HasSuffix(p, "auth.json") {
			if strings.Contains(got, "prq_") || !strings.Contains(got, `"github.com": "x"`) {
				t.Fatalf("auth.json after logout:\n%s", got)
			}
			continue
		}
		if p == e.npmrcPath() {
			want = "@acme:registry=https://npm.acme.test/\nfund=false\nregistry=https://registry.npmjs.org/\n"
		}
		if got != want {
			t.Fatalf("%s after logout:\n%q\nwant\n%q", p, got, want)
		}
	}
	if tools.settings["goproxy"] != "https://goproxy.acme.test" || tools.settings["pip"] != "" || tools.settings["composer repo.packagist"] != "" {
		t.Fatalf("tools after logout: %v", tools.settings)
	}
	if _, err := os.Stat(e.statePath()); !os.IsNotExist(err) {
		t.Fatal("state file should be gone")
	}
}

func TestConfigureRefusesWhatItCantEditSafely(t *testing.T) {
	e, _, _ := testEnv(t)
	server, _ := ServerURL("https://pratique.test")
	put(t, e.netrcPath(), "machine pratique.test\n  login old\n  password secret\n")
	if err := e.Configure(server, "prq_x"); err == nil || !strings.Contains(err.Error(), "several lines") {
		t.Fatalf("multi-line netrc entry: %v", err)
	}
	if got := get(t, e.netrcPath()); !strings.Contains(got, "password secret") {
		t.Fatal("netrc must be left alone")
	}
	other, _ := ServerURL("https://other.test")
	put(t, e.netrcPath(), "")
	if err := e.Configure(server, "prq_x"); err != nil {
		t.Fatal(err)
	}
	if err := e.Configure(other, "prq_y"); err == nil || !strings.Contains(err.Error(), "logout first") {
		t.Fatalf("second server: %v", err)
	}
}

func TestServerURL(t *testing.T) {
	for raw, ok := range map[string]bool{
		"https://pratique.acme.com": true, "https://pratique.acme.com/": true, "http://127.0.0.1:8484": true, "http://localhost:8484": true,
		"http://pratique.acme.com": false, "pratique.acme.com": false, "https://pratique.acme.com/npm": false, "ftp://x": false,
	} {
		if _, err := ServerURL(raw); (err == nil) != ok {
			t.Errorf("%s: %v", raw, err)
		}
	}
}

// The answers use the server's field names, so a rename on either side shows up here.
func TestSignInFollowsTheDeviceFlow(t *testing.T) {
	polls := 0
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/connect/device/start":
			io.WriteString(w, `{"device_code":"dev","user_code":"BCDF-GHJK","verification_uri":"https://pratique.test/connect/device","expires_in":600,"interval":5}`)
		case "/connect/device/token":
			if polls++; polls < 3 || r.PostFormValue("device_code") != "dev" {
				io.WriteString(w, `{"error":"authorization_pending"}`)
				return
			}
			io.WriteString(w, `{"token":"prq_ok","owner":"dev@acme.test","expires_at":1}`)
		}
	}))
	defer srv.Close()
	var out strings.Builder
	e := &Env{HTTP: toServer(srv), Out: &out, Sleep: func(time.Duration) {}}
	server, _ := ServerURL("https://pratique.test")
	tok, err := e.SignIn(server, "laptop")
	if err != nil || tok != "prq_ok" || polls != 3 || !strings.Contains(out.String(), "BCDF-GHJK") {
		t.Fatalf("token %q, err %v, polls %d\n%s", tok, err, polls, out.String())
	}
}

// A login that fails part-way must not lose the settings logout restores, and must write nothing
// when it can tell in advance that it would fail.
func TestFailedLoginKeepsWhatLogoutRestores(t *testing.T) {
	e, tools, _ := testEnv(t)
	server, _ := ServerURL("https://pratique.test")
	put(t, e.npmrcPath(), "registry=https://npm.acme.test/\n")
	auth := filepath.Join(tools.composer, "auth.json")
	put(t, auth, "{not json")
	tools.settings["goproxy"] = "https://goproxy.acme.test"

	if err := e.Preflight(server); err == nil || !strings.Contains(err.Error(), "auth.json") {
		t.Fatalf("preflight: %v", err)
	}
	if err := e.Configure(server, "prq_one"); err == nil {
		t.Fatal("broken auth.json should stop login")
	}
	if get(t, e.npmrcPath()) != "registry=https://npm.acme.test/\n" || tools.settings["goproxy"] != "https://goproxy.acme.test" {
		t.Fatal("a login refused up front must change nothing")
	}

	put(t, auth, "{}")
	tools.settings["fail go"] = "1"
	if err := e.Configure(server, "prq_one"); err == nil {
		t.Fatal("go env failure should fail login")
	}
	delete(tools.settings, "fail go")
	if err := e.Configure(server, "prq_two"); err != nil {
		t.Fatal(err)
	}
	if err := e.Disconnect(); err != nil {
		t.Fatal(err)
	}
	if got := get(t, e.npmrcPath()); got != "registry=https://npm.acme.test/\n" || tools.settings["goproxy"] != "https://goproxy.acme.test" {
		t.Fatalf("after logout: npmrc %q, GOPROXY %q", got, tools.settings["goproxy"])
	}
}

func TestDoctorWarnsBeforeTheTokenExpiresAndWhenOutdated(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"actor":"dev@acme.test (connect: laptop)","expires_at":%d,"server_version":"1.1.0"}`, time.Now().Add(3*24*time.Hour).Unix())
	}))
	defer srv.Close()
	e, _, _ := testEnv(t)
	e.HTTP = toServer(srv)
	var out strings.Builder
	e.Out = &out
	server, _ := ServerURL("https://pratique.test")
	if err := e.Configure(server, "prq_x"); err != nil {
		t.Fatal(err)
	}
	if e.SavedServer() != "https://pratique.test" {
		t.Fatalf("saved server: %q", e.SavedServer())
	}
	defer func(v string) { Version = v }(Version)
	Version = "1.0.0"
	out.Reset()
	if e.Doctor() || !strings.Contains(out.String(), "run pratique-connect login to renew it") || !strings.Contains(out.String(), "pratique-connect 1.0.0, server 1.1.0; run pratique-connect update") {
		t.Fatalf("doctor:\n%s", out.String())
	}
}

func TestUpdateReplacesTheProgramOnlyWithAProgram(t *testing.T) {
	body := "\x7fELF new build"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/connect/download/pratique-connect-linux-arm64" {
			http.NotFound(w, r)
			return
		}
		io.WriteString(w, body)
	}))
	defer srv.Close()
	e := &Env{HTTP: toServer(srv)}
	server, _ := ServerURL("https://pratique.test")
	exe := filepath.Join(t.TempDir(), "pratique-connect")
	put(t, exe, "old build")
	if err := e.Update(server, "linux", "arm64", exe); err != nil || get(t, exe) != body {
		t.Fatalf("update: %v %q", err, get(t, exe))
	}
	body = "<html>error</html>"
	if err := e.Update(server, "linux", "arm64", exe); err == nil || get(t, exe) != "\x7fELF new build" {
		t.Fatalf("an error page must not replace the program: %v", err)
	}
	if err := e.Update(server, "linux", "riscv64", exe); err == nil {
		t.Fatal("a missing build must fail")
	}
}

// On a machine with no earlier settings, logout leaves nothing behind, and a Packagist that was
// already off stays off. Yarn 2 and later get their own file.
func TestLogoutRemovesWhatLoginCreated(t *testing.T) {
	e, tools, _ := testEnv(t)
	server, _ := ServerURL("http://127.0.0.1:8484")
	tools.settings["yarn"] = "4.5.0"
	tools.settings["composer repo.packagist"] = "false"
	if err := e.Configure(server, "prq_x"); err != nil {
		t.Fatal(err)
	}
	rc := get(t, e.yarnrcPath())
	if !strings.Contains(rc, `npmRegistryServer: "http://127.0.0.1:8484/npm/"`) || !strings.Contains(rc, `npmAuthToken: "prq_x"`) || !strings.Contains(rc, `- "127.0.0.1"`) {
		t.Fatalf(".yarnrc.yml:\n%s", rc)
	}
	if err := e.Disconnect(); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{e.netrcPath(), e.npmrcPath(), e.uvConfigPath(), e.yarnrcPath(), filepath.Join(tools.composer, "auth.json")} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s should be gone: %q", p, get(t, p))
		}
	}
	if tools.settings["composer repo.packagist"] != "false" {
		t.Fatal("Packagist was off before login and must stay off")
	}
}

func TestYarnSettingsOfYourOwnAreNotOverwritten(t *testing.T) {
	e, tools, _ := testEnv(t)
	server, _ := ServerURL("https://pratique.test")
	tools.settings["yarn"] = "3.6.0"
	put(t, e.yarnrcPath(), "npmRegistryServer: \"https://npm.acme.test\"\n")
	if err := e.Configure(server, "prq_x"); err == nil || !strings.Contains(err.Error(), "npmRegistryServer") {
		t.Fatalf("expected a refusal: %v", err)
	}
}
