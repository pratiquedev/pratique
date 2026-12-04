package connect

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMavenAndGradleAreSetUpAndRestored(t *testing.T) {
	e, _, _ := testEnv(t)
	server, _ := ServerURL("https://pratique.test:8443")
	settings := "<?xml version=\"1.0\"?>\n<settings>\n  <servers>\n    <server><id>corp</id></server>\n  </servers>\n  <profiles/>\n</settings>\n"
	props := "org.gradle.jvmargs=-Xmx2g\n"
	put(t, e.mavenSettingsPath(), settings)
	put(t, e.gradlePropertiesPath(), props)

	if err := e.Configure(server, "prq_one"); err != nil {
		t.Fatal(err)
	}
	got := get(t, e.mavenSettingsPath())
	for _, want := range []string{"<mirrorOf>*</mirrorOf>", "<url>https://pratique.test:8443/maven/</url>", "<password>prq_one</password>", "<server><id>corp</id></server>"} {
		if !strings.Contains(got, want) {
			t.Errorf("settings.xml lacks %s:\n%s", want, got)
		}
	}
	if strings.Count(got, "<servers>") != 1 || strings.Count(got, "<mirrors>") != 1 {
		t.Errorf("one element each:\n%s", got)
	}
	if p := get(t, e.gradlePropertiesPath()); !strings.Contains(p, "pratiquePassword=prq_one") || !strings.Contains(p, "org.gradle.jvmargs") {
		t.Errorf("gradle.properties:\n%s", p)
	}
	script := get(t, e.gradleInitPath())
	if !strings.Contains(script, "'https://pratique.test:8443/maven/'") || !strings.Contains(script, "allowInsecureProtocol = false") || strings.Contains(script, "prq_one") {
		t.Errorf("init script:\n%s", script)
	}

	// A second login replaces the token rather than adding another block.
	if err := e.Configure(server, "prq_two"); err != nil {
		t.Fatal(err)
	}
	if got := get(t, e.mavenSettingsPath()); strings.Contains(got, "prq_one") || strings.Count(got, "<id>pratique</id>") != 2 {
		t.Errorf("relogin:\n%s", got)
	}

	if err := e.Disconnect(); err != nil {
		t.Fatal(err)
	}
	if got := get(t, e.mavenSettingsPath()); got != settings {
		t.Errorf("settings.xml not restored:\n%q", got)
	}
	if got := get(t, e.gradlePropertiesPath()); got != props {
		t.Errorf("gradle.properties not restored:\n%q", got)
	}
	if _, err := os.Stat(e.gradleInitPath()); !os.IsNotExist(err) {
		t.Error("the init script should be gone")
	}
}

func TestMavenFilesLoginCreatedAreRemoved(t *testing.T) {
	e, _, _ := testEnv(t)
	server, _ := ServerURL("http://127.0.0.1:8484")
	os.MkdirAll(filepath.Join(e.Home, ".m2"), 0o700)
	os.MkdirAll(e.gradleHome(), 0o700)
	if err := e.Configure(server, "prq_one"); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(get(t, e.mavenSettingsPath()), xmlBlockStart) {
		t.Fatal("a new settings.xml should be one block")
	}
	if !strings.Contains(get(t, e.gradleInitPath()), "allowInsecureProtocol = true") {
		t.Fatal("plain HTTP needs allowInsecureProtocol")
	}
	if err := e.Disconnect(); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{e.mavenSettingsPath(), e.gradlePropertiesPath(), e.gradleInitPath()} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s should be gone", p)
		}
	}
}

func TestMavenSettingsOfYourOwnAreNotOverwritten(t *testing.T) {
	e, _, _ := testEnv(t)
	server, _ := ServerURL("https://pratique.test")
	put(t, e.mavenSettingsPath(), "<settings><mirrors><mirror><id>corp</id><mirrorOf>central</mirrorOf><url>https://corp</url></mirror></mirrors></settings>\n")
	if err := e.Preflight(server); err == nil || !strings.Contains(err.Error(), "mirror") {
		t.Fatalf("an existing mirror would win over Pratique's: %v", err)
	}
	put(t, e.mavenSettingsPath(), "<settings><servers/></settings>\n")
	if err := e.Preflight(server); err == nil {
		t.Fatal("an empty element can't be added to safely")
	}

	// A one-line file still gets valid XML.
	got, err := setMavenSettings("<settings><localRepository>/r</localRepository></settings>", "https://p/maven/", "t")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(strings.TrimSpace(got), "</settings>") || strings.Index(got, "<mirrors>") < strings.Index(got, "<settings>") {
		t.Fatalf("%s", got)
	}
}
