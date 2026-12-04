package connect

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The file dotnet writes the first time it runs.
const dotnetDefaultConfig = `<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <add key="nuget.org" value="https://api.nuget.org/v3/index.json" protocolVersion="3" />
  </packageSources>
</configuration>`

func TestNuGetIsSetUpAndRestoredExactly(t *testing.T) {
	for name, original := range map[string]string{
		"default": dotnetDefaultConfig,
		"crlf":    strings.ReplaceAll(dotnetDefaultConfig, "\n", "\r\n") + "\r\n",
		"inline":  `<configuration><packageSources><add key="corp" value="https://corp/v3/index.json" /></packageSources><packageSourceCredentials><corp><add key="Username" value="me" /></corp></packageSourceCredentials></configuration>`,
	} {
		t.Run(name, func(t *testing.T) {
			e, _, _ := testEnv(t)
			server, _ := ServerURL("https://pratique.test:8443")
			put(t, e.nugetConfigPath(), original)
			if err := e.Configure(server, "prq_one"); err != nil {
				t.Fatal(err)
			}
			got := get(t, e.nugetConfigPath())
			clear := strings.Index(got, "<clear />")
			for _, want := range []string{`<add key="pratique" value="https://pratique.test:8443/nuget/v3/index.json" protocolVersion="3" />`, `<add key="ClearTextPassword" value="prq_one" />`} {
				if !strings.Contains(got, want) {
					t.Errorf("NuGet.Config lacks %s:\n%s", want, got)
				}
			}
			// The clear comes after every other source, so none of them is used.
			if clear < 0 || clear < strings.LastIndex(got, `<add key="nuget.org"`) || clear < strings.LastIndex(got, `<add key="corp" value`) || strings.Contains(got, "allowInsecureConnections") {
				t.Errorf("sources:\n%s", got)
			}
			if strings.Count(got, "<packageSources>") != 1 || strings.Count(got, "<packageSourceCredentials>") != 1 {
				t.Errorf("one element each:\n%s", got)
			}
			if err := e.Configure(server, "prq_two"); err != nil {
				t.Fatal(err)
			}
			if got := get(t, e.nugetConfigPath()); strings.Contains(got, "prq_one") || strings.Count(got, "<clear />") != 1 {
				t.Errorf("relogin:\n%s", got)
			}
			if err := e.Disconnect(); err != nil {
				t.Fatal(err)
			}
			if got := get(t, e.nugetConfigPath()); got != original {
				t.Errorf("not restored byte for byte:\n%q\n%q", got, original)
			}
		})
	}
}

func TestNuGetFileLoginCreatedIsRemoved(t *testing.T) {
	e, _, _ := testEnv(t)
	server, _ := ServerURL("http://127.0.0.1:8484")
	os.MkdirAll(filepath.Dir(e.nugetConfigPath()), 0o700)
	if err := e.Configure(server, "prq_one"); err != nil {
		t.Fatal(err)
	}
	got := get(t, e.nugetConfigPath())
	if !strings.HasPrefix(got, xmlBlockStart) || !strings.Contains(got, `allowInsecureConnections="true"`) {
		t.Fatalf("a new file is one block, and plain HTTP needs allowInsecureConnections:\n%s", got)
	}
	if err := e.Disconnect(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(e.nugetConfigPath()); !os.IsNotExist(err) {
		t.Error("NuGet.Config should be gone")
	}
}

func TestNuGetConfigOfYourOwnIsNotOverwritten(t *testing.T) {
	e, _, _ := testEnv(t)
	server, _ := ServerURL("https://pratique.test")
	for content, want := range map[string]string{
		`<configuration><packageSources><add key="a" value="b" /></packageSources><packageSourceMapping><packageSource key="a"><package pattern="*" /></packageSource></packageSourceMapping></configuration>`: "packageSourceMapping",
		`<configuration><packageSources><add key="Pratique" value="https://old/nuget/v3/index.json" /></packageSources></configuration>`:                                                                       "pratique",
		`<configuration><packageSources /></configuration>`: "empty",
		`<settings/>`: "isn't a NuGet.Config",
	} {
		put(t, e.nugetConfigPath(), content)
		if err := e.Preflight(server); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", content, err)
		}
	}
}

func TestNuGetConfigPathOnWindows(t *testing.T) {
	e := &Env{Home: `C:\Users\me`, Windows: true, Getenv: func(k string) string {
		if k == "APPDATA" {
			return `C:\Users\me\AppData\Roaming`
		}
		return ""
	}}
	if got := e.nugetConfigPath(); !strings.HasSuffix(got, filepath.Join("Roaming", "NuGet", "NuGet.Config")) {
		t.Fatal(got)
	}
}
