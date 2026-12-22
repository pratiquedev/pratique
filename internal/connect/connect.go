package connect

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/pratiquedev/pratique/internal/version"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Env is everything the tool touches on the machine, so tests can point it at a temporary home.
type Env struct {
	Home, ConfigDir string
	Windows         bool
	Getenv          func(string) string
	// Run runs an installed tool and returns its trimmed output. ErrMissing means it isn't installed.
	Run  func(name string, args ...string) (string, error)
	Out  io.Writer
	HTTP *http.Client
	// Sleep waits between polls; tests make it instant.
	Sleep func(time.Duration)
}

var ErrMissing = errors.New("not installed")

// Version is this build of pratique-connect.
var Version = version.Version

// System returns the real machine.
func System() (*Env, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	cfg, err := os.UserConfigDir()
	if err != nil {
		return nil, err
	}
	return &Env{
		Home: home, ConfigDir: cfg, Windows: filepath.Separator == '\\', Getenv: os.Getenv, Out: os.Stdout,
		HTTP: &http.Client{Timeout: 30 * time.Second}, Sleep: time.Sleep,
		Run: func(name string, args ...string) (string, error) {
			if _, err := exec.LookPath(name); err != nil {
				return "", ErrMissing
			}
			// Only standard output is a value; a warning on standard error would otherwise end up in a setting.
			out, err := exec.Command(name, args...).Output()
			if ee, ok := err.(*exec.ExitError); ok {
				out = append(out, ee.Stderr...)
			}
			return strings.TrimSpace(string(out)), err
		},
	}, nil
}

// State records what login changed, so logout can put it back.
type State struct {
	Server           string `json:"server"`
	NPMRegistryWas   string `json:"npm_registry_was,omitempty"`
	PipIndexWas      string `json:"pip_index_was,omitempty"`
	PipCommand       string `json:"pip_command,omitempty"`
	GoProxyWas       string `json:"go_proxy_was,omitempty"`
	GoProxySet       bool   `json:"go_proxy_set,omitempty"`
	UV               bool   `json:"uv,omitempty"`
	Composer         bool   `json:"composer,omitempty"`
	ComposerAuthFile string `json:"composer_auth_file,omitempty"`
	// PackagistWasOff means Packagist was already turned off, so logout leaves it off.
	PackagistWasOff bool `json:"packagist_was_off,omitempty"`
	Yarn            bool `json:"yarn,omitempty"`
	Maven           bool `json:"maven,omitempty"`
	Gradle          bool `json:"gradle,omitempty"`
	NuGet           bool `json:"nuget,omitempty"`
	Terraform       bool `json:"terraform,omitempty"`
	// The CLI configuration files of Terraform and OpenTofu that were set up.
	TerraformFiles []string `json:"terraform_files,omitempty"`
	// Created lists files login created, which logout deletes again once they are empty.
	Created []string `json:"created,omitempty"`
}

func (e *Env) statePath() string { return filepath.Join(e.ConfigDir, "pratique", "connect.json") }

func (e *Env) loadState() (*State, error) {
	b, err := os.ReadFile(e.statePath())
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var st State
	return &st, json.Unmarshal(b, &st)
}

func (e *Env) saveState(st *State) error {
	b, _ := json.MarshalIndent(st, "", "  ")
	return writeFile(e.statePath(), append(b, '\n'), 0o600)
}

func (e *Env) netrcPath() string {
	if p := e.Getenv("NETRC"); p != "" {
		return p
	}
	if e.Windows {
		return filepath.Join(e.Home, "_netrc")
	}
	return filepath.Join(e.Home, ".netrc")
}

func (e *Env) npmrcPath() string {
	if p := e.Getenv("NPM_CONFIG_USERCONFIG"); p != "" {
		return p
	}
	return filepath.Join(e.Home, ".npmrc")
}

func (e *Env) uvConfigPath() string {
	if e.Windows {
		return filepath.Join(e.Getenv("APPDATA"), "uv", "uv.toml")
	}
	if x := e.Getenv("XDG_CONFIG_HOME"); x != "" {
		return filepath.Join(x, "uv", "uv.toml")
	}
	return filepath.Join(e.Home, ".config", "uv", "uv.toml")
}

func (e *Env) yarnrcPath() string { return filepath.Join(e.Home, ".yarnrc.yml") }

// yarnBerry reports whether Yarn 2 or later is installed. Yarn 1 reads .npmrc instead.
func (e *Env) yarnBerry() bool {
	v, err := e.Run("yarn", "--version")
	return err == nil && v != "" && !strings.HasPrefix(v, "1.") && v[0] >= '2' && v[0] <= '9'
}

// noteCreated remembers that path didn't exist before the first login.
func (st *State) noteCreated(path string) {
	if _, err := os.Stat(path); os.IsNotExist(err) && !contains(st.Created, path) {
		st.Created = append(st.Created, path)
	}
}

// putBack writes what logout leaves in a file, and deletes the file if login created it and nothing is left.
func (e *Env) putBack(st *State, path, content string, perm os.FileMode) error {
	if strings.TrimSpace(content) == "" && contains(st.Created, path) {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	return writeFile(path, []byte(content), perm)
}

func (e *Env) printf(format string, a ...any) { fmt.Fprintf(e.Out, format, a...) }

// ServerURL checks the address and drops a trailing slash. Tokens travel in every request, so plain
// HTTP is only accepted on the machine itself.
func ServerURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(raw), "/"))
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.Path != "" || u.RawQuery != "" {
		return nil, fmt.Errorf("%q isn't a Pratique address; use one like https://pratique.example.com", raw)
	}
	if u.Scheme == "http" {
		ip := net.ParseIP(u.Hostname())
		if u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return nil, fmt.Errorf("%s uses plain HTTP, which would send your token unencrypted; use its https:// address", raw)
		}
	}
	return u, nil
}

// netrcHosts are the names Go (host with port) and pip (host without) look up.
func netrcHosts(u *url.URL) []string {
	if u.Port() == "" {
		return []string{u.Hostname()}
	}
	return []string{u.Host, u.Hostname()}
}

// --- Sign-in

// SignIn runs the device flow: the person approves a code in the browser, and the tool collects a token.
func (e *Env) SignIn(server *url.URL, name string) (string, error) {
	var start struct {
		DeviceCode      string `json:"device_code"`
		UserCode        string `json:"user_code"`
		VerificationURI string `json:"verification_uri"`
		ExpiresIn       int    `json:"expires_in"`
		Interval        int    `json:"interval"`
		Error           string `json:"error"`
	}
	if err := e.post(server.String()+"/connect/device/start", "", url.Values{"name": {name}}, &start); err != nil {
		return "", err
	}
	if start.DeviceCode == "" {
		return "", fmt.Errorf("the server didn't start a sign-in (%s); is %s a Pratique server?", start.Error, server)
	}
	e.printf("Open %s and enter this code:\n\n    %s\n\nWaiting for you to approve it...\n", start.VerificationURI, start.UserCode)
	interval := time.Duration(max(start.Interval, 1)) * time.Second
	deadline := time.Now().Add(time.Duration(start.ExpiresIn) * time.Second)
	for time.Now().Before(deadline) {
		e.Sleep(interval)
		var out struct{ Token, Error string }
		if err := e.post(server.String()+"/connect/device/token", "", url.Values{"device_code": {start.DeviceCode}}, &out); err != nil {
			return "", err
		}
		switch {
		case out.Token != "":
			return out.Token, nil
		case out.Error == "authorization_pending":
		case out.Error == "slow_down":
			interval += 5 * time.Second
		default:
			return "", errors.New("the sign-in was refused or the code expired; run pratique-connect login again")
		}
	}
	return "", errors.New("the code expired before it was approved; run pratique-connect login again")
}

func (e *Env) post(u, token string, form url.Values, out any) error {
	req, _ := http.NewRequest("POST", u, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := e.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("can't reach the server: %w", err)
	}
	defer resp.Body.Close()
	if out == nil {
		return nil
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out); err != nil {
		return fmt.Errorf("unexpected answer from %s (HTTP %d); is it a Pratique server?", u, resp.StatusCode)
	}
	return nil
}

// Identity is what the server says about a token.
type Identity struct {
	Actor         string `json:"actor"`
	ExpiresAt     int64  `json:"expires_at"`
	ServerVersion string `json:"server_version"`
}

// Whoami reports who the token belongs to, or an error if the server refuses it.
func (e *Env) Whoami(server *url.URL, token string) (Identity, error) {
	var id Identity
	req, _ := http.NewRequest("GET", server.String()+"/connect/device/whoami", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := e.HTTP.Do(req)
	if err != nil {
		return id, fmt.Errorf("can't reach the server: %w", err)
	}
	defer resp.Body.Close()
	json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&id)
	if resp.StatusCode != 200 || id.Actor == "" {
		return id, fmt.Errorf("the server refused the token (HTTP %d); run pratique-connect login", resp.StatusCode)
	}
	return id, nil
}

// SavedServer is the server this machine is connected to, or "" if none.
func (e *Env) SavedServer() string {
	st, err := e.loadState()
	if err != nil || st == nil {
		return ""
	}
	return st.Server
}

// --- Configuring the tools

// prepare reads everything Configure will change and refuses what it can't edit safely, before anything
// is written. On the first login it records the earlier settings, so logout can put them back even if a
// later step fails.
func (e *Env) prepare(server *url.URL) (*State, error) {
	st, err := e.loadState()
	if err != nil {
		return nil, err
	}
	if st != nil && st.Server != server.String() {
		return nil, fmt.Errorf("this machine is connected to %s; run pratique-connect logout first", st.Server)
	}
	fresh := st == nil
	if fresh {
		st = &State{Server: server.String()}
	}
	if fresh {
		st.noteCreated(e.netrcPath())
		st.noteCreated(e.npmrcPath())
	}
	netrc, err := readFile(e.netrcPath())
	if err != nil {
		return nil, err
	}
	if _, err := removeNetrc(netrc, netrcHosts(server)); err != nil {
		return nil, err
	}
	npmrc, err := readFile(e.npmrcPath())
	if err != nil {
		return nil, err
	}
	if fresh {
		st.NPMRegistryWas = npmValue(npmrc, "registry")
	}
	if pip := e.pipCommand(); pip != nil {
		if fresh {
			if was, err := e.Run(pip[0], append(pip[1:], "config", "--user", "get", "global.index-url")...); err == nil {
				st.PipIndexWas = was
			}
		}
		st.PipCommand = strings.Join(pip, " ")
	}
	if _, err := e.Run("uv", "--version"); err == nil {
		st.UV = true
		if fresh {
			st.noteCreated(e.uvConfigPath())
		}
	}
	if e.yarnBerry() {
		rc, err := readFile(e.yarnrcPath())
		if err != nil {
			return nil, err
		}
		if outside := removeBlock(rc); strings.Contains(outside, "npmRegistryServer:") || strings.Contains(outside, "npmAuthToken:") {
			return nil, fmt.Errorf("%s already sets npmRegistryServer or npmAuthToken; remove them and run this again", e.yarnrcPath())
		}
		st.Yarn = true
		if fresh {
			st.noteCreated(e.yarnrcPath())
		}
	}
	if was, err := e.Run("go", "env", "GOPROXY"); err == nil {
		if fresh {
			st.GoProxyWas = was
		}
		st.GoProxySet = true
	}
	if home, err := e.Run("composer", "config", "--global", "home"); err == nil {
		st.ComposerAuthFile = filepath.Join(home, "auth.json")
		auth, err := readFile(st.ComposerAuthFile)
		if err != nil {
			return nil, err
		}
		if _, err := jsonObject(auth); err != nil {
			return nil, err
		}
		if fresh {
			st.noteCreated(st.ComposerAuthFile)
			repos, _ := e.Run("composer", "config", "--global", "repositories")
			st.PackagistWasOff = strings.Contains(strings.ReplaceAll(repos, " ", ""), `"packagist.org":false`)
		}
		st.Composer = true
	}
	if e.hasMaven() {
		settings, err := readFile(e.mavenSettingsPath())
		if err != nil {
			return nil, err
		}
		if _, err := setMavenSettings(settings, "", ""); err != nil {
			return nil, fmt.Errorf("%s %w", e.mavenSettingsPath(), err)
		}
		st.Maven = true
		if fresh {
			st.noteCreated(e.mavenSettingsPath())
		}
	}
	if e.hasGradle() {
		st.Gradle = true
		if fresh {
			st.noteCreated(e.gradlePropertiesPath())
		}
	}
	if e.hasNuGet() {
		config, err := readFile(e.nugetConfigPath())
		if err != nil {
			return nil, err
		}
		if _, err := setNuGetConfig(config, "", "", false); err != nil {
			return nil, fmt.Errorf("%s %w", e.nugetConfigPath(), err)
		}
		st.NuGet = true
		if fresh {
			st.noteCreated(e.nugetConfigPath())
		}
	}
	// Terraform and OpenTofu only talk to a registry over HTTPS.
	if server.Scheme == "https" {
		st.TerraformFiles = e.terraformConfigPaths()
		st.Terraform = len(st.TerraformFiles) > 0
	}
	for _, path := range st.TerraformFiles {
		config, err := readFile(path)
		if err != nil {
			return nil, err
		}
		if _, err := setTerraformConfig(config, "", ""); err != nil {
			return nil, fmt.Errorf("%s %w", path, err)
		}
		if fresh {
			st.noteCreated(path)
		}
	}
	return st, nil
}

// Preflight reports what would stop Configure, so login can refuse before it creates a token.
func (e *Env) Preflight(server *url.URL) error {
	_, err := e.prepare(server)
	return err
}

// Configure points every installed package manager at the server and stores the token where each
// one reads it. An earlier token for the same server is replaced and revoked.
func (e *Env) Configure(server *url.URL, token string) error {
	st, err := e.prepare(server)
	if err != nil {
		return err
	}
	if err := e.saveState(st); err != nil {
		return err
	}
	base := server.String()

	netrc, err := readFile(e.netrcPath())
	if err != nil {
		return err
	}
	old := netrcToken(netrc, netrcHosts(server)[0])
	if netrc, err = setNetrc(netrc, netrcHosts(server), token); err != nil {
		return err
	}
	if err := writeFile(e.netrcPath(), []byte(netrc), 0o600); err != nil {
		return err
	}
	e.printf("  token      saved in %s\n", e.netrcPath())

	npmrc, err := readFile(e.npmrcPath())
	if err != nil {
		return err
	}
	npmrc = setNPMRC(npmrc, [][2]string{{"registry", base + "/npm/"}, {"//" + server.Host + "/npm/:_authToken", token}})
	if err := writeFile(e.npmrcPath(), []byte(npmrc), 0o600); err != nil {
		return err
	}
	e.printf("  npm        %s (also used by pnpm, Yarn 1 and Bun)\n", e.npmrcPath())

	if st.PipCommand != "" {
		pip := strings.Fields(st.PipCommand)
		if out, err := e.Run(pip[0], append(pip[1:], "config", "--user", "set", "global.index-url", base+"/pypi/simple/")...); err != nil {
			return fmt.Errorf("pip config: %s", out)
		}
		e.printf("  pip        index set with pip config\n")
	}

	if st.UV {
		toml, err := readFile(e.uvConfigPath())
		if err != nil {
			return err
		}
		toml = setBlock(toml, fmt.Sprintf("[[index]]\nname = \"pratique\"\nurl = \"%s/pypi/simple/\"\ndefault = true\n", base))
		if err := writeFile(e.uvConfigPath(), []byte(toml), 0o644); err != nil {
			return err
		}
		e.printf("  uv         %s\n", e.uvConfigPath())
	}

	if st.Yarn {
		rc, err := readFile(e.yarnrcPath())
		if err != nil {
			return err
		}
		block := fmt.Sprintf("npmRegistryServer: %q\nnpmAuthToken: %q\n", base+"/npm/", token)
		if server.Scheme == "http" {
			block += fmt.Sprintf("unsafeHttpWhitelist:\n  - %q\n", server.Hostname())
		}
		if err := writeFile(e.yarnrcPath(), []byte(setBlock(rc, block)), 0o600); err != nil {
			return err
		}
		e.printf("  yarn       %s (Yarn 2 and later)\n", e.yarnrcPath())
	}

	if st.GoProxySet {
		if out, err := e.Run("go", "env", "-w", "GOPROXY="+base+"/go"); err != nil {
			return fmt.Errorf("go env: %s", out)
		}
		e.printf("  go         GOPROXY=%s/go\n", base)
	}

	if st.Composer {
		for _, args := range [][]string{{"repositories.pratique", "composer", base + "/composer"}, {"repo.packagist", "false"}} {
			if out, err := e.Run("composer", append([]string{"config", "--global"}, args...)...); err != nil {
				return fmt.Errorf("composer config: %s", out)
			}
		}
		auth, err := readFile(st.ComposerAuthFile)
		if err != nil {
			return err
		}
		if auth, err = setComposerAuth(auth, server.Host, token); err != nil {
			return err
		}
		if err := writeFile(st.ComposerAuthFile, []byte(auth), 0o600); err != nil {
			return err
		}
		e.printf("  composer   global config and %s\n", st.ComposerAuthFile)
	}

	if st.Maven {
		settings, err := readFile(e.mavenSettingsPath())
		if err != nil {
			return err
		}
		if settings, err = setMavenSettings(settings, base+"/maven/", token); err != nil {
			return fmt.Errorf("%s %w", e.mavenSettingsPath(), err)
		}
		if err := writeFile(e.mavenSettingsPath(), []byte(settings), 0o600); err != nil {
			return err
		}
		e.printf("  maven      %s\n", e.mavenSettingsPath())
	}

	if st.Gradle {
		props, err := readFile(e.gradlePropertiesPath())
		if err != nil {
			return err
		}
		if err := writeFile(e.gradlePropertiesPath(), []byte(setBlock(props, "pratiqueUsername=token\npratiquePassword="+token+"\n")), 0o600); err != nil {
			return err
		}
		if err := writeFile(e.gradleInitPath(), []byte(gradleInit(base, server.Scheme == "http")), 0o644); err != nil {
			return err
		}
		e.printf("  gradle     %s and %s\n", e.gradleInitPath(), e.gradlePropertiesPath())
	}

	if st.NuGet {
		config, err := readFile(e.nugetConfigPath())
		if err != nil {
			return err
		}
		if config, err = setNuGetConfig(config, base+"/nuget/v3/index.json", token, server.Scheme == "http"); err != nil {
			return fmt.Errorf("%s %w", e.nugetConfigPath(), err)
		}
		if err := writeFile(e.nugetConfigPath(), []byte(config), 0o600); err != nil {
			return err
		}
		e.printf("  nuget      %s\n", e.nugetConfigPath())
	}

	for _, path := range st.TerraformFiles {
		config, err := readFile(path)
		if err != nil {
			return err
		}
		if config, err = setTerraformConfig(config, base, token); err != nil {
			return fmt.Errorf("%s %w", path, err)
		}
		if err := writeFile(path, []byte(config), 0o600); err != nil {
			return err
		}
		e.printf("  terraform  %s\n", path)
	}

	if old != "" && old != token {
		e.Revoke(server, old) // best effort: the old token expires anyway
	}
	return nil
}

// Revoke deletes a token on the server.
func (e *Env) Revoke(server *url.URL, token string) error {
	return e.post(server.String()+"/connect/device/revoke", token, nil, nil)
}

func (e *Env) pipCommand() []string {
	for _, c := range [][]string{{"pip3"}, {"pip"}, {"python3", "-m", "pip"}, {"python", "-m", "pip"}} {
		if _, err := e.Run(c[0], append(c[1:], "--version")...); err == nil {
			return c
		}
	}
	return nil
}

// Disconnect revokes the token and puts back what Configure changed.
func (e *Env) Disconnect() error {
	st, err := e.loadState()
	if err != nil {
		return err
	}
	if st == nil {
		return errors.New("this machine isn't connected to a Pratique server")
	}
	server, err := ServerURL(st.Server)
	if err != nil {
		return err
	}
	netrc, err := readFile(e.netrcPath())
	if err != nil {
		return err
	}
	if tok := netrcToken(netrc, netrcHosts(server)[0]); tok != "" {
		if err := e.Revoke(server, tok); err != nil {
			e.printf("Couldn't revoke the token (%v); revoke it on the server's Tokens page.\n", err)
		}
	}
	if netrc, err = removeNetrc(netrc, netrcHosts(server)); err != nil {
		return err
	}
	if err := e.putBack(st, e.netrcPath(), netrc, 0o600); err != nil {
		return err
	}

	npmrc, err := readFile(e.npmrcPath())
	if err != nil {
		return err
	}
	l := dropKey(lines(npmrc), "//"+server.Host+"/npm/:_authToken")
	if npmValue(joinLines(l), "registry") == st.Server+"/npm/" {
		l = dropKey(l, "registry")
		if st.NPMRegistryWas != "" {
			l = append(l, "registry="+st.NPMRegistryWas)
		}
	}
	if err := e.putBack(st, e.npmrcPath(), joinLines(l), 0o600); err != nil {
		return err
	}

	if st.PipCommand != "" {
		pip := strings.Fields(st.PipCommand)
		args := append(pip[1:], "config", "--user", "unset", "global.index-url")
		if st.PipIndexWas != "" {
			args = append(pip[1:], "config", "--user", "set", "global.index-url", st.PipIndexWas)
		}
		e.Run(pip[0], args...)
	}
	if st.UV {
		toml, err := readFile(e.uvConfigPath())
		if err != nil {
			return err
		}
		if err := e.putBack(st, e.uvConfigPath(), removeBlock(toml), 0o644); err != nil {
			return err
		}
	}
	if st.Yarn {
		rc, err := readFile(e.yarnrcPath())
		if err != nil {
			return err
		}
		if err := e.putBack(st, e.yarnrcPath(), removeBlock(rc), 0o600); err != nil {
			return err
		}
	}
	if st.GoProxySet {
		if st.GoProxyWas == "" || st.GoProxyWas == "https://proxy.golang.org,direct" {
			e.Run("go", "env", "-u", "GOPROXY")
		} else {
			e.Run("go", "env", "-w", "GOPROXY="+st.GoProxyWas)
		}
	}
	if st.Composer {
		e.Run("composer", "config", "--global", "--unset", "repositories.pratique")
		if !st.PackagistWasOff {
			e.Run("composer", "config", "--global", "--unset", "repo.packagist")
		}
		auth, err := readFile(st.ComposerAuthFile)
		if err != nil {
			return err
		}
		if auth, err = setComposerAuth(auth, server.Host, ""); err != nil {
			return err
		}
		if onlyEmptyObjects(auth) {
			auth = ""
		}
		if err := e.putBack(st, st.ComposerAuthFile, auth, 0o600); err != nil {
			return err
		}
	}
	if st.Maven {
		settings, err := readFile(e.mavenSettingsPath())
		if err != nil {
			return err
		}
		if err := e.putBack(st, e.mavenSettingsPath(), removeMavenSettings(settings), 0o600); err != nil {
			return err
		}
	}
	if st.Gradle {
		props, err := readFile(e.gradlePropertiesPath())
		if err != nil {
			return err
		}
		if err := e.putBack(st, e.gradlePropertiesPath(), removeBlock(props), 0o600); err != nil {
			return err
		}
		if err := os.Remove(e.gradleInitPath()); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if st.NuGet {
		config, err := readFile(e.nugetConfigPath())
		if err != nil {
			return err
		}
		if err := e.putBack(st, e.nugetConfigPath(), removeNuGetConfig(config), 0o600); err != nil {
			return err
		}
	}
	for _, path := range st.TerraformFiles {
		config, err := readFile(path)
		if err != nil {
			return err
		}
		if err := e.putBack(st, path, removeBlock(config), 0o600); err != nil {
			return err
		}
	}
	return os.Remove(e.statePath())
}

// --- Checking

// Doctor reports, per installed tool, whether it really uses the server, including settings from
// environment variables that override the files. It returns false if anything needs fixing.
func (e *Env) Doctor() bool {
	ok := true
	check := func(good bool, tool, msg string) {
		mark := "ok  "
		if !good {
			mark, ok = "FIX ", false
		}
		e.printf("%s %-9s %s\n", mark, tool, msg)
	}
	st, err := e.loadState()
	if err != nil || st == nil {
		check(false, "pratique", "not connected; run pratique-connect login <server>")
		return false
	}
	server, _ := ServerURL(st.Server)
	netrc, _ := readFile(e.netrcPath())
	if id, err := e.Whoami(server, netrcToken(netrc, netrcHosts(server)[0])); err != nil {
		check(false, "token", err.Error())
	} else {
		msg := "signed in to " + st.Server + " as " + id.Actor
		soon := false
		if id.ExpiresAt > 0 {
			left := time.Until(time.Unix(id.ExpiresAt, 0))
			msg += fmt.Sprintf(", expires in %d days", int(left.Hours()/24))
			if soon = left < 7*24*time.Hour; soon {
				msg += "; run pratique-connect login to renew it"
			}
		}
		check(!soon, "token", msg)
		if Version != "dev" && id.ServerVersion != "" && id.ServerVersion != "dev" && id.ServerVersion != Version {
			check(false, "version", fmt.Sprintf("pratique-connect %s, server %s; run pratique-connect update", Version, id.ServerVersion))
		}
	}
	base := st.Server
	if reg, err := e.Run("npm", "config", "get", "registry"); err != ErrMissing {
		check(reg == base+"/npm/", "npm", "registry is "+reg)
	}
	if st.PipCommand != "" {
		if env := e.Getenv("PIP_INDEX_URL"); env != "" && env != base+"/pypi/simple/" {
			check(false, "pip", "PIP_INDEX_URL overrides the setting with "+env)
		} else {
			pip := strings.Fields(st.PipCommand)
			idx, _ := e.Run(pip[0], append(pip[1:], "config", "get", "global.index-url")...)
			check(idx == base+"/pypi/simple/", "pip", "index is "+idx)
		}
	}
	if st.UV {
		for _, v := range []string{"UV_INDEX_URL", "UV_DEFAULT_INDEX"} {
			if env := e.Getenv(v); env != "" {
				check(false, "uv", v+" overrides the setting with "+env)
			}
		}
	}
	if px, err := e.Run("go", "env", "GOPROXY"); err != ErrMissing {
		check(px == base+"/go", "go", "GOPROXY is "+px)
	}
	if st.Composer {
		// Composer lists repositories as JSON; newer versions can't look one up by name.
		repos, _ := e.Run("composer", "config", "--global", "repositories")
		check(strings.Contains(repos, `"url":"`+base+`/composer"`) && !strings.Contains(repos, "repo.packagist.org"),
			"composer", "global repositories are "+repos)
	}
	if st.Maven {
		settings, _ := readFile(e.mavenSettingsPath())
		check(strings.Contains(settings, "<url>"+base+"/maven/</url>"), "maven", "mirror in "+e.mavenSettingsPath())
	}
	if st.Gradle {
		script, _ := readFile(e.gradleInitPath())
		check(strings.Contains(script, "'"+base+"/maven/'"), "gradle", "init script "+e.gradleInitPath())
	}
	for _, path := range st.TerraformFiles {
		config, _ := readFile(path)
		check(strings.Contains(config, `"`+base+`/terraform/v1/providers/"`) && strings.Contains(config, `"`+base+`/opentofu/v1/providers/"`), "terraform", "registries in "+path)
	}
	if st.NuGet {
		config, _ := readFile(e.nugetConfigPath())
		check(strings.Contains(config, `value="`+base+`/nuget/v3/index.json"`), "nuget", "source in "+e.nugetConfigPath())
		// What dotnet really uses here, including a project's own nuget.config.
		if sources, err := e.Run("dotnet", "nuget", "list", "source", "--format", "short"); err == nil {
			check(strings.Contains(sources, base+"/nuget/v3/index.json") && !strings.Contains(sources, "E https://api.nuget.org"), "dotnet", "sources are "+strings.Join(strings.Fields(sources), " "))
		}
	}
	if e.yarnBerry() {
		reg, _ := e.Run("yarn", "config", "get", "npmRegistryServer")
		check(reg == base+"/npm/", "yarn", "npmRegistryServer is "+reg)
	}
	if _, err := e.Run("poetry", "--version"); err == nil {
		e.printf("note poetry    add Pratique per project: poetry source add --priority=primary pratique %s/pypi/simple/\n", base)
	}
	return ok
}

// Status prints which server this machine uses, who the token belongs to, and what was set up.
func (e *Env) Status() error {
	st, err := e.loadState()
	if err != nil {
		return err
	}
	if st == nil {
		return errors.New("this machine isn't connected to a Pratique server; run pratique-connect login <server>")
	}
	server, err := ServerURL(st.Server)
	if err != nil {
		return err
	}
	netrc, _ := readFile(e.netrcPath())
	e.printf("Server:   %s\n", st.Server)
	if id, err := e.Whoami(server, netrcToken(netrc, netrcHosts(server)[0])); err != nil {
		e.printf("Token:    %v\n", err)
	} else {
		e.printf("Signed in as: %s\n", id.Actor)
		if id.ExpiresAt > 0 {
			e.printf("Expires:  %s\n", time.Unix(id.ExpiresAt, 0).Format("2006-01-02"))
		}
		e.printf("Versions: pratique-connect %s, server %s\n", Version, id.ServerVersion)
	}
	tools := []string{"npm"}
	for _, t := range []struct {
		on   bool
		name string
	}{{st.PipCommand != "", "pip"}, {st.UV, "uv"}, {st.GoProxySet, "go"}, {st.Composer, "composer"}, {st.Maven, "maven"}, {st.Gradle, "gradle"}, {st.NuGet, "nuget"}, {st.Terraform, "terraform"}} {
		if t.on {
			tools = append(tools, t.name)
		}
	}
	e.printf("Set up:   %s\n", strings.Join(tools, ", "))
	return nil
}

// executableMagic is how each system's programs start, so an error page is never installed as the tool.
var executableMagic = map[string][]byte{"linux": []byte("\x7fELF"), "darwin": {0xcf, 0xfa, 0xed, 0xfe}, "windows": []byte("MZ")}

// Update replaces the program at exe with the server's build for this system.
func (e *Env) Update(server *url.URL, goos, goarch, exe string) error {
	name := "pratique-connect-" + goos + "-" + goarch
	if goos == "windows" {
		name += ".exe"
	}
	resp, err := e.HTTP.Get(server.String() + "/connect/download/" + name)
	if err != nil {
		return fmt.Errorf("can't reach the server: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("the server has no build for %s/%s (HTTP %d)", goos, goarch, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 200<<20))
	if err != nil {
		return err
	}
	if magic := executableMagic[goos]; magic == nil || !strings.HasPrefix(string(b), string(magic)) {
		return errors.New("the download isn't a program for this system; nothing was changed")
	}
	if err := writeFile(exe+".new", b, 0o755); err != nil {
		return err
	}
	if goos == "windows" {
		// Windows can't replace a running program, but it can rename it.
		os.Remove(exe + ".old")
		if err := os.Rename(exe, exe+".old"); err != nil {
			return err
		}
	}
	return os.Rename(exe+".new", exe)
}
