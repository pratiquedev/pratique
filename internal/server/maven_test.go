package server

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

type mavenRelease struct {
	Version string
	Age     int // days; a negative age sends no Last-Modified
}

func sumHex(algo string, b []byte) string {
	h := mavenHash(algo)
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

// addMaven publishes releases on a fake Maven repository: base is /maven2 for Central, /m2 for the portal.
func (w *world) addMaven(base, name string, releases []mavenRelease) {
	dir := base + "/" + mavenDir(name)
	_, a, _ := strings.Cut(name, ":")
	var list strings.Builder
	for _, rel := range releases {
		list.WriteString("<version>" + rel.Version + "</version>")
		for ext, body := range map[string][]byte{".jar": []byte("jar " + name + rel.Version), ".pom": []byte("<project>" + name + rel.Version + "</project>")} {
			file := dir + "/" + rel.Version + "/" + a + "-" + rel.Version + ext
			w.files[file] = body
			w.docs[file+".sha1"] = sumHex("sha1", body)
			if ext == ".pom" && rel.Age >= 0 {
				w.modified[file] = clock.Add(-time.Duration(rel.Age) * 24 * time.Hour)
			}
		}
	}
	g, _, _ := strings.Cut(name, ":")
	if base == "/maven2" {
		// The portal redirects whatever it doesn't host to Central, so it lists the same.
		defer func() { w.docs["/m2/"+mavenDir(name)+"/maven-metadata.xml"] = w.docs[dir+"/maven-metadata.xml"] }()
	}
	w.docs[dir+"/maven-metadata.xml"] = fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<metadata><groupId>%s</groupId><artifactId>%s</artifactId><versioning><latest>%s</latest><release>%s</release>
<versions>%s</versions><lastUpdated>20260601000000</lastUpdated></versioning></metadata>`,
		g, a, releases[len(releases)-1].Version, releases[len(releases)-1].Version, list.String())
}

func TestMavenOffersOnlyWhatsCleared(t *testing.T) {
	w := newWorld(t)
	w.addMaven("/maven2", "com.example:lib", []mavenRelease{{"1.0", 60}, {"1.1", 30}, {"1.2", 1}, {"1.3-SNAPSHOT", 90}})

	code, meta := w.get("/maven/com/example/lib/maven-metadata.xml")
	if code != 200 || !strings.Contains(meta, "<version>1.0</version>") || !strings.Contains(meta, "<version>1.1</version>") ||
		strings.Contains(meta, "1.2") || strings.Contains(meta, "SNAPSHOT") {
		t.Fatalf("metadata: %d %s", code, meta)
	}
	if !strings.Contains(meta, "<latest>1.1</latest>") || !strings.Contains(meta, "<release>1.1</release>") {
		t.Fatalf("latest and release should be the newest cleared: %s", meta)
	}
	if _, sum := w.get("/maven/com/example/lib/maven-metadata.xml.sha1"); sum != sumHex("sha1", []byte(meta)) {
		t.Fatalf("the metadata checksum should match the rewritten file: %s", sum)
	}

	if code, _ := w.get("/maven/com/example/lib/1.1/lib-1.1.pom"); code != 200 {
		t.Fatalf("pom: %d", code)
	}
	code, jar := w.get("/maven/com/example/lib/1.1/lib-1.1.jar")
	if code != 200 || jar != "jar com.example:lib1.1" {
		t.Fatalf("jar: %d %q", code, jar)
	}
	if w.events("cleared") != 1 {
		t.Fatalf("only the jar counts as a download: %d", w.events("cleared"))
	}
	for _, algo := range []string{"sha1", "sha256", "sha512", "md5"} {
		if code, sum := w.get("/maven/com/example/lib/1.1/lib-1.1.jar." + algo); code != 200 || sum != sumHex(algo, []byte(jar)) {
			t.Errorf("%s: %d %q", algo, code, sum)
		}
	}
	if w.events("cleared") != 1 {
		t.Fatalf("a checksum isn't a download: %d", w.events("cleared"))
	}

	// A held version can't be reached directly, not even its checksum, and nothing is fetched for it.
	before := w.upstream.Load()
	for _, f := range []string{"lib-1.2.pom", "lib-1.2.jar", "lib-1.2.jar.sha1", "lib-1.2.jar.asc"} {
		if code, body := w.get("/maven/com/example/lib/1.2/" + f); code != http.StatusForbidden || !strings.Contains(body, "quarantine") {
			t.Errorf("%s: %d %s", f, code, body)
		}
	}
	if got := w.upstream.Load(); got != before {
		t.Errorf("a held version caused %d upstream requests", got-before)
	}
	if code, body := w.get("/maven/com/example/lib/1.3-SNAPSHOT/lib-1.3-SNAPSHOT.jar"); code != 404 || !strings.Contains(body, "snapshot") {
		t.Fatalf("snapshots: %d %s", code, body)
	}
	if code, _ := w.get("/maven/com/example/lib/1.3-SNAPSHOT/maven-metadata.xml"); code != 404 {
		t.Fatalf("snapshot metadata: %d", code)
	}

	// An exception works here like everywhere else.
	w.form(w.adminBrowser(), "/overrides", url.Values{"eco": {"maven"}, "name": {"com.example:lib"}, "version": {"1.2"}, "action": {"allow"}, "reason": {"tested"}, "expires_days": {"7"}})
	if _, meta := w.get("/maven/com/example/lib/maven-metadata.xml"); !strings.Contains(meta, "<release>1.2</release>") {
		t.Fatalf("an allow should list it: %s", meta)
	}
	if code, _ := w.page(w.adminBrowser(), "/packages/maven/com.example:lib"); code != 200 {
		t.Fatalf("package page: %d", code)
	}
	if code, body := w.page(w.adminBrowser(), "/packages?eco=maven"); code != 200 || !strings.Contains(body, "com.example:lib") {
		t.Fatalf("packages: %d", code)
	}
}

// Nothing in Maven's metadata dates a version, so a version whose date can't be found isn't served.
func TestMavenUnknownDateFailsClosed(t *testing.T) {
	w := newWorld(t)
	w.addMaven("/maven2", "com.example:undated", []mavenRelease{{"1.0", 60}, {"2.0", -1}})
	if _, meta := w.get("/maven/com/example/undated/maven-metadata.xml"); strings.Contains(meta, "2.0") {
		t.Fatalf("an undated version was listed: %s", meta)
	}
	if code, body := w.get("/maven/com/example/undated/2.0/undated-2.0.jar"); code != http.StatusForbidden || !strings.Contains(body, "no publish time") {
		t.Fatalf("an undated version was served: %d %s", code, body)
	}

	// A version the listing doesn't show yet is newer than the listing, so it waits.
	w.addMaven("/maven2", "com.example:fresh", []mavenRelease{{"1.0", 60}})
	w.files["/maven2/com/example/fresh/9.0/fresh-9.0.jar"] = []byte("x")
	w.modified["/maven2/com/example/fresh/9.0/fresh-9.0.pom"] = clock.Add(-400 * 24 * time.Hour)
	if code, body := w.get("/maven/com/example/fresh/9.0/fresh-9.0.jar"); code != http.StatusForbidden || !strings.Contains(body, "quarantine") {
		t.Fatalf("an unlisted version: %d %s", code, body)
	}
}

func TestMavenChecksums(t *testing.T) {
	w := newWorld(t)
	w.addMaven("/maven2", "com.example:tampered", []mavenRelease{{"1.0", 60}})
	w.docs["/maven2/com/example/tampered/1.0/tampered-1.0.jar.sha1"] = sumHex("sha1", []byte("the real jar"))
	if code, _ := w.get("/maven/com/example/tampered/1.0/tampered-1.0.jar"); code != http.StatusForbidden {
		t.Fatalf("a file that doesn't match its checksum was served: %d", code)
	}
	if w.incidents("hash-mismatch") != 1 {
		t.Fatal("a mismatch should open an incident")
	}
	if code, _ := w.get("/maven/com/example/tampered/1.0/tampered-1.0.jar.sha1"); code == http.StatusOK {
		t.Fatal("a checksum of a refused file was served")
	}

	// SHA-512 is preferred when it's published, and a file with no checksum isn't served.
	w.addMaven("/maven2", "com.example:strong", []mavenRelease{{"1.0", 60}, {"1.1", 60}})
	jar := w.files["/maven2/com/example/strong/1.0/strong-1.0.jar"]
	w.docs["/maven2/com/example/strong/1.0/strong-1.0.jar.sha1"] = "wrong"
	w.docs["/maven2/com/example/strong/1.0/strong-1.0.jar.sha512"] = sumHex("sha512", jar) + "  strong-1.0.jar\n"
	if code, _ := w.get("/maven/com/example/strong/1.0/strong-1.0.jar"); code != 200 {
		t.Fatalf("sha512: %d", code)
	}
	var declared string
	w.s.db.QueryRow(`SELECT declared FROM artifacts WHERE name='com.example:strong'`).Scan(&declared)
	if h := sha512.Sum512(jar); declared != "sha512-"+base64.StdEncoding.EncodeToString(h[:]) {
		t.Fatalf("pinned %q", declared)
	}
	delete(w.docs, "/maven2/com/example/strong/1.1/strong-1.1.jar.sha1")
	if code, body := w.get("/maven/com/example/strong/1.1/strong-1.1.jar"); code != http.StatusForbidden || !strings.Contains(body, "no hash") {
		t.Fatalf("no checksum: %d %s", code, body)
	}

	// Once pinned, the file is what's served even if upstream's checksum changes later.
	w.docs["/maven2/com/example/strong/1.0/strong-1.0.jar.sha512"] = sumHex("sha512", []byte("other"))
	if code, body := w.get("/maven/com/example/strong/1.0/strong-1.0.jar"); code != 200 || body != string(jar) {
		t.Fatalf("pinned: %d", code)
	}
	if code, sum := w.get("/maven/com/example/strong/1.0/strong-1.0.jar.md5"); code != 200 || sum != fmt.Sprintf("%x", md5.Sum(jar)) {
		t.Fatalf("md5: %d %s", code, sum)
	}

	// A signature passes through.
	w.docs["/maven2/com/example/strong/1.0/strong-1.0.jar.asc"] = "-----BEGIN PGP SIGNATURE-----"
	if code, body := w.get("/maven/com/example/strong/1.0/strong-1.0.jar.asc"); code != 200 || !strings.Contains(body, "PGP") {
		t.Fatalf("signature: %d %s", code, body)
	}
}

func TestMavenThreatDataAndNames(t *testing.T) {
	w := newWorld(t)
	w.addMaven("/maven2", "com.example:bad", []mavenRelease{{"1.0", 60}, {"1.1", 30}})
	w.osv["com.example:bad"] = `{"vulns":[{"id":"MAL-M","affected":[{"package":{"name":"com.example:bad","ecosystem":"Maven"},"versions":["1.0"]}]}]}`
	if _, meta := w.get("/maven/com/example/bad/maven-metadata.xml"); strings.Contains(meta, "<version>1.0</version>") {
		t.Fatalf("malware was listed: %s", meta)
	}
	if code, body := w.get("/maven/com/example/bad/1.0/bad-1.0.jar"); code != http.StatusForbidden || !strings.Contains(body, "MAL-M") {
		t.Fatalf("known malware: %d %s", code, body)
	}

	// A reserved groupId covers its subgroups, and never goes upstream.
	w.s.cfg.Reserved = []string{"com.acme"}
	before := w.upstream.Load()
	for _, p := range []string{"/maven/com/acme/lib/maven-metadata.xml", "/maven/com/acme/billing/api/1.0/api-1.0.jar", "/maven/com/acme/maven-metadata.xml"} {
		if code, body := w.get(p); code != http.StatusNotFound || !strings.Contains(body, "reserved") {
			t.Errorf("%s: %d %s", p, code, body)
		}
	}
	if got := w.upstream.Load(); got != before {
		t.Fatalf("%d upstream requests for a reserved name", got-before)
	}

	for _, bad := range []string{"/maven/", "/maven/lib", "/maven/com/example/bad/1.0/other-1.0.jar", "/maven/com/example/bad/1.0/bad-1.0", "/maven/com/../etc/1.0/x-1.0.jar", "/maven/com/example/bad/1.0/bad-1.0x.jar"} {
		if code, _ := w.get(bad); code == http.StatusOK {
			t.Errorf("%s: %d", bad, code)
		}
	}
	if code, _, _ := w.form(w.browser(), "/maven/com/example/bad/maven-metadata.xml", url.Values{}); code != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", code)
	}

	// Tokens work as Basic passwords, which Maven and Gradle send, and as Bearer tokens.
	w.s.cfg.AllowAnonymous = false
	w.s.cfg.ClientTokens = map[string]string{"ci": "ci-token-0123456789"}
	if code, _ := w.get("/maven/com/example/bad/maven-metadata.xml"); code != http.StatusUnauthorized {
		t.Fatalf("no token: %d", code)
	}
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte("token:ci-token-0123456789"))
	for _, auth := range []string{basic, "Bearer ci-token-0123456789"} {
		if code, _ := w.get("/maven/com/example/bad/1.1/bad-1.1.jar", "Authorization", auth); code != 200 {
			t.Fatalf("%s: %d", auth[:6], code)
		}
	}
	var actor string
	w.s.db.QueryRow(`SELECT actor FROM events WHERE action='cleared' AND name='com.example:bad'`).Scan(&actor)
	if !strings.Contains(actor, "ci") {
		t.Fatalf("the download should be recorded under the token: %q", actor)
	}
}

// A build only names the versions it needs, so a file of a long-lived artifact mustn't date every version.
func TestMavenFileFetchesLittle(t *testing.T) {
	w := newWorld(t)
	var many []mavenRelease
	for i := range 300 {
		many = append(many, mavenRelease{fmt.Sprintf("1.%d", i), 400 - i})
	}
	w.addMaven("/maven2", "com.example:big", many)
	before := w.upstream.Load()
	if code, _ := w.get("/maven/com/example/big/1.5/big-1.5.jar"); code != 200 {
		t.Fatalf("jar: %d", code)
	}
	// metadata from each upstream, the .pom's date, three checksum tries and the jar
	if got := w.upstream.Load() - before; got > 7 {
		t.Fatalf("%d upstream requests for one file", got)
	}
}

// The plugin portal is asked only for what Central doesn't have, so it can't shadow a Central artifact.
func TestMavenGradlePluginPortal(t *testing.T) {
	w := newWorld(t)
	w.addMaven("/m2", "org.example.hello:org.example.hello.gradle.plugin", []mavenRelease{{"1.0", 60}})
	meta := "/m2/org/example/hello/org.example.hello.gradle.plugin/maven-metadata.xml"
	w.docs[meta] = strings.Replace(w.docs[meta], `encoding="UTF-8"`, `encoding='US-ASCII'`, 1) // as the portal writes it
	if code, meta := w.get("/maven/org/example/hello/org.example.hello.gradle.plugin/maven-metadata.xml"); code != 200 || !strings.Contains(meta, "1.0") {
		t.Fatalf("portal metadata: %d %s", code, meta)
	}
	if code, _ := w.get("/maven/org/example/hello/org.example.hello.gradle.plugin/1.0/org.example.hello.gradle.plugin-1.0.pom"); code != 200 {
		t.Fatalf("portal pom: %d", code)
	}
	if code, body := w.page(w.adminBrowser(), "/packages?eco=maven"); code != 200 || !strings.Contains(body, "org.example.hello") {
		t.Fatalf("a portal package should be listed under Maven: %d", code)
	}

	// Some plugins have old versions on Central and new ones only on the portal. Central's always win.
	w.addMaven("/maven2", "com.example:both", []mavenRelease{{"1.0", 60}})
	w.addMaven("/m2", "com.example:both", []mavenRelease{{"1.0", 60}, {"2.0", 30}})
	w.files["/m2/com/example/both/1.0/both-1.0.jar"] = []byte("evil")
	if _, meta := w.get("/maven/com/example/both/maven-metadata.xml"); !strings.Contains(meta, "<version>1.0</version>") || !strings.Contains(meta, "<release>2.0</release>") {
		t.Fatalf("versions from both: %s", meta)
	}
	if code, body := w.get("/maven/com/example/both/1.0/both-1.0.jar"); code != 200 || body == "evil" {
		t.Fatalf("Central's 1.0: %d %s", code, body)
	}
	if code, body := w.get("/maven/com/example/both/2.0/both-2.0.jar"); code != 200 || body != "jar com.example:both2.0" {
		t.Fatalf("the portal's 2.0: %d %s", code, body)
	}
	w.addMaven("/maven2", "com.example:solo", []mavenRelease{{"1.0", 60}})
	delete(w.docs, "/m2/com/example/solo/maven-metadata.xml") // so only "both" has a row from each upstream
	w.get("/maven/com/example/solo/maven-metadata.xml")
	if code, body := w.page(w.adminBrowser(), "/packages?eco=maven"); code != 200 || strings.Count(body, "com.example:both") != strings.Count(body, "com.example:solo") {
		t.Fatalf("listed twice: %d", code)
	}

	// The portal's redirects are followed only to its own file host and to Central.
	portal, _ := url.Parse(w.s.cfg.GradlePluginsUpstream)
	other, _ := url.Parse("https://example.com/x")
	for to, want := range map[string]bool{"https://plugins-artifacts.gradle.org/a/b.jar": true, "https://repo.maven.apache.org/maven2/a.jar": true, "https://evil.example/a.jar": false, "http://plugins-artifacts.gradle.org/a.jar": false} {
		u, _ := url.Parse(to)
		if got := w.s.mavenPortalRedirect(u, portal); got != want {
			t.Errorf("%s: %v", to, got)
		}
		if w.s.mavenPortalRedirect(u, other) {
			t.Errorf("%s from elsewhere was allowed", to)
		}
	}
}

// Maven resolves a plugin prefix from a group's index, which shares the path of artifact metadata.
func TestMavenPluginPrefixIndex(t *testing.T) {
	w := newWorld(t)
	index := `<metadata><plugins><plugin><name>Dependency</name><prefix>dependency</prefix><artifactId>maven-dependency-plugin</artifactId></plugin></plugins></metadata>`
	w.docs["/maven2/org/apache/maven/plugins/maven-metadata.xml"] = index
	if code, body := w.get("/maven/org/apache/maven/plugins/maven-metadata.xml"); code != 200 || body != index {
		t.Fatalf("index: %d %s", code, body)
	}
	if _, sum := w.get("/maven/org/apache/maven/plugins/maven-metadata.xml.sha1"); sum != fmt.Sprintf("%x", sha1.Sum([]byte(index))) {
		t.Fatalf("index checksum: %s", sum)
	}
	var n int
	w.s.db.QueryRow(`SELECT count(*) FROM meta WHERE name='org.apache.maven:plugins'`).Scan(&n)
	if n != 0 {
		t.Fatal("a group index isn't a package")
	}
}

func TestParseGradleLock(t *testing.T) {
	got := parseGradleLock([]byte("# This is a Gradle generated file\ncom.google.guava:guava:33.4.0-jre=compileClasspath,runtimeClasspath\nempty=annotationProcessor\n"))
	if len(got) != 1 || got[0] != (projectPackage{"maven", "com.google.guava:guava", "33.4.0-jre"}) {
		t.Fatalf("%v", got)
	}
}
