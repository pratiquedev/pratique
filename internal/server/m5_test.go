package server

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func makeTgz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: "package/" + name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(body))
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

// addNPMArchive publishes versions with real archives, in order from oldest to newest.
func (w *world) addNPMArchive(name string, versions []struct {
	Version string
	Age     int
	Files   map[string]string
}) {
	w.t.Helper()
	vs, times := map[string]any{}, map[string]string{}
	latest := ""
	for _, v := range versions {
		body := makeTgz(w.t, v.Files)
		file := fmt.Sprintf("/%s/-/%s-%s.tgz", name, name, v.Version)
		w.files[file] = body
		vs[v.Version] = map[string]any{"name": name, "version": v.Version, "dist": map[string]string{"tarball": w.up.URL + file, "integrity": sri(body)}}
		times[v.Version], latest = days(v.Age), v.Version
	}
	b, _ := json.Marshal(map[string]any{"name": name, "dist-tags": map[string]string{"latest": latest}, "versions": vs, "time": times})
	w.docs["/"+name] = string(b)
}

type npmRel = struct {
	Version string
	Age     int
	Files   map[string]string
}

func spool(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// A malicious archive controls every name, size and type in it.
// readArchive reads every file in an archive, the way a comparison does.
func readArchive(file, path string) ([]string, error) {
	var names []string
	err := walkArchive(file, path, func(name string, _ int64, r io.Reader) error {
		names = append(names, cleanEntryName(name))
		_, err := io.Copy(io.Discard, r)
		return err
	})
	return names, err
}

func TestHostileArchives(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, h := range []*tar.Header{
		{Name: "package/link", Linkname: "/etc/passwd", Typeflag: tar.TypeSymlink},
		{Name: "package/hard", Linkname: "package/index.js", Typeflag: tar.TypeLink},
		{Name: "package/dir/", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "package/dev", Typeflag: tar.TypeChar},
	} {
		tw.WriteHeader(h)
	}
	body := `eval(atob("x"))`
	tw.WriteHeader(&tar.Header{Name: "package/../../../../tmp/pratique-escape.js", Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
	tw.Write([]byte(body))
	tw.Close()
	gz.Close()
	got, err := readArchive("x.tgz", spool(t, "x.tgz", buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || strings.Contains(got[0], "..") {
		t.Fatalf("only the plain file counts, and its name is only a label: %+v", got)
	}
	if _, err := os.Stat("/tmp/pratique-escape.js"); err == nil {
		t.Fatal("an archive entry was written to disk")
	}

	// Too many entries stops the walk, instead of grinding through them.
	var many bytes.Buffer
	zw := zip.NewWriter(&many)
	for i := range maxArchiveEntries + 1 {
		zw.Create(fmt.Sprintf("f%d.txt", i))
	}
	zw.Close()
	if _, err := readArchive("x.zip", spool(t, "x.zip", many.Bytes())); err == nil {
		t.Fatal("too many entries must be an error")
	}
	// A decompression bomb stops at the budget.
	var bomb bytes.Buffer
	zw = zip.NewWriter(&bomb)
	for i := range 3 {
		f, _ := zw.Create(fmt.Sprintf("bomb%d.txt", i))
		chunk := make([]byte, 1<<20)
		for range 256 {
			f.Write(chunk)
		}
	}
	zw.Close()
	seen := int64(0)
	err = walkArchive("x.zip", spool(t, "x.zip", bomb.Bytes()), func(_ string, _ int64, r io.Reader) error {
		b := make([]byte, 1<<16)
		for {
			n, err := r.Read(b)
			seen += int64(n)
			if err != nil {
				return nil
			}
		}
	})
	if err == nil || seen > maxArchiveTotal {
		t.Fatalf("read %d bytes, err %v", seen, err)
	}
	// So does a tar entry, which costs its full size to skip even when nothing reads it.
	var tarBomb bytes.Buffer
	gz2, _ := gzip.NewWriterLevel(&tarBomb, gzip.BestSpeed)
	tw2 := tar.NewWriter(gz2)
	huge := int64(maxArchiveTotal + 1)
	tw2.WriteHeader(&tar.Header{Name: "package/huge.bin", Mode: 0o644, Size: huge, Typeflag: tar.TypeReg})
	chunk := make([]byte, 1<<20)
	for left := huge; left > 0; left -= int64(len(chunk)) {
		tw2.Write(chunk[:min(int64(len(chunk)), left)])
	}
	tw2.Close()
	gz2.Close()
	start := time.Now()
	if _, err := readArchive("x.tgz", spool(t, "x.tgz", tarBomb.Bytes())); !errors.Is(err, errArchiveSkipped) {
		t.Fatalf("tar bomb: %v", err)
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatalf("a tar bomb must be rejected from its header, and took %s", time.Since(start))
	}
	for _, bad := range []string{"x.tgz", "x.zip", "x.rpm"} {
		if _, err := readArchive(bad, spool(t, bad, []byte("garbage"))); err == nil {
			t.Errorf("%s: garbage must be an error", bad)
		}
	}
}

func TestDiffAlgorithm(t *testing.T) {
	a := strings.Split("a b c d e f g h i j k l", " ")
	b := strings.Split("a b X d e f g h i j k l Y", " ")
	ops := lineOps(a, b)
	lines, added, removed := renderOps(ops, a, b)
	if added != 2 || removed != 1 {
		t.Fatalf("+%d -%d", added, removed)
	}
	var text []string
	for _, l := range lines {
		text = append(text, l.Kind+":"+l.Text)
	}
	got := strings.Join(text, " ")
	if !strings.Contains(got, "del:c") || !strings.Contains(got, "add:X") || !strings.Contains(got, "add:Y") || !strings.Contains(got, "gap:") {
		t.Fatalf("%s", got)
	}
	if ops := lineOps(a, a); len(ops) != len(a) {
		t.Fatal("identical input")
	}
	if ops := lineOps(nil, []string{"x"}); len(ops) != 1 || ops[0].kind != '+' {
		t.Fatalf("all new: %+v", ops)
	}
	big := make([]string, 3000)
	other := make([]string, 3000)
	for i := range big {
		big[i], other[i] = fmt.Sprint("a", i), fmt.Sprint("b", i)
	}
	if lineOps(big, other) != nil {
		t.Fatal("a huge rewrite must not build a huge table")
	}
}

func TestPreviousVersionForBackports(t *testing.T) {
	at := func(d int) time.Time { return clock.Add(-time.Duration(d) * 24 * time.Hour) }
	versions := map[string]versionInfo{
		"15.5.1": {Published: at(30)}, "16.0.0": {Published: at(20)}, "16.1.0-rc.1": {Published: at(15)}, "16.1.0": {Published: at(10)}, "15.5.2": {Published: at(5)}, "16.1.1": {Published: at(1)},
	}
	for version, want := range map[string]string{"15.5.2": "15.5.1", "16.1.1": "16.1.0", "16.1.0": "16.0.0", "15.5.1": ""} {
		if got := previousVersion("npm", versions, version, versions[version].Published); got != want {
			t.Errorf("previous of %s = %q, want %q", version, got, want)
		}
	}
}

func TestDiffPage(t *testing.T) {
	w := newWorld(t)
	w.addNPMArchive("demo", []npmRel{
		{"1.0.0", 60, map[string]string{"package.json": `{"name":"demo","version":"1.0.0"}`, "index.js": "one\ntwo\nthree\n", "old.js": "gone\n", "same.js": "same\n"}},
		{"1.0.1", 30, map[string]string{"package.json": `{"name":"demo","version":"1.0.1"}`, "index.js": "one\n<script>alert('xss')</script>\nthree\n", "new.js": `eval(atob("x"))` + "\n", "same.js": "same\n"}},
	})
	admin := w.adminBrowser()
	code, page := w.page(admin, "/diff/npm/demo?to=1.0.1")
	if code != 200 {
		t.Fatalf("diff: %d\n%s", code, page)
	}
	for _, want := range []string{"since 1.0.0", "index.js", "old.js", "new.js", "line-add", "line-del"} {
		if !strings.Contains(page, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(page, "same.js") {
		t.Error("unchanged files shouldn't be listed")
	}
	// Package contents are attacker-controlled, and appear only as text.
	if strings.Contains(page, "<script>alert") || !strings.Contains(page, "&lt;script&gt;alert") {
		t.Error("package contents weren't escaped")
	}
	w.s.cfg.Allowed = []string{"@example.com"}
	if code, _ := w.page(w.sessionFor("dev@example.com"), "/diff/npm/demo?to=1.0.1"); code != 200 {
		t.Fatalf("viewers can compare: %d", code)
	}
	for path, want := range map[string]int{
		"/diff/npm/demo?to=9.9.9":            404,
		"/diff/npm/demo?to=1.0.1&from=9.9.9": 404,
		"/diff/npm/UPPER%20bad?to=1":         404,
		"/diff/nope/demo?to=1":               404,
	} {
		if code, _ := w.page(admin, path); code != want {
			t.Errorf("%s: %d", path, code)
		}
	}
	// Comparisons are expensive, so too many at once get a clear answer instead of more memory.
	diffSlots <- struct{}{}
	diffSlots <- struct{}{}
	busyCode, busyPage := w.page(admin, "/diff/npm/demo?to=1.0.1")
	<-diffSlots
	<-diffSlots
	if busyCode != 503 || !strings.Contains(busyPage, "busy") {
		t.Errorf("busy: %d", busyCode)
	}
	if code, _ := w.page(w.browser(), "/diff/npm/demo?to=1.0.1"); code != 303 {
		t.Errorf("comparison needs a sign-in: %d", code)
	}
}

func TestPolicyPreview(t *testing.T) {
	w := newWorld(t)
	w.addNPMSpec("scripty", []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a", License: "GPL-3.0", Scripts: true}})
	w.addNPMSpec("plain", []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a", License: "MIT"}})
	w.addNPMSpec("reported", []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a", License: "MIT"}})
	token := func(name string) {
		w.s.cfg.ClientTokens[name] = name + "-token-0123456789"
	}
	token("alice")
	token("bob")
	w.s.cfg.AllowAnonymous = false
	pull := func(who, path string) {
		t.Helper()
		if code, _ := w.get(path, "Authorization", "Bearer "+who+"-token-0123456789"); code != 200 {
			t.Fatalf("pull: %d", code)
		}
	}
	pull("alice", "/npm/scripty/-/scripty-1.0.0.tgz")
	pull("bob", "/npm/scripty/-/scripty-1.0.0.tgz")
	pull("alice", "/npm/plain/-/plain-1.0.0.tgz")
	admin := w.adminBrowser()

	settings := func() string { _, s := w.page(admin, "/settings"); return s }
	before := settings()

	code, page := w.page(admin, "/simulate?code=install-script&mode=block")
	if code != 200 {
		t.Fatalf("preview: %d", code)
	}
	if !strings.Contains(page, "scripty") || strings.Contains(page, `>plain<`) || !strings.Contains(page, "bot:alice, bot:bob") {
		t.Fatalf("rule preview:\n%s", page)
	}
	code, page = w.page(admin, "/simulate?code=license&mode=block&param=GPL-3.0")
	if code != 200 || !strings.Contains(page, "scripty") {
		t.Fatalf("license preview: %d", code)
	}
	if _, page = w.page(admin, "/simulate?code=install-script&mode=warn"); !strings.Contains(page, "Only blocking stops downloads") {
		t.Fatal("warn preview")
	}
	if code, _ := w.page(admin, "/simulate?code=nope"); code != 400 {
		t.Fatalf("unknown rule: %d", code)
	}

	// Nothing was saved by any of those.
	if settings() != before {
		t.Fatal("a preview changed a setting")
	}
	if code, _ := w.get("/npm/scripty/-/scripty-1.0.0.tgz", "Authorization", "Bearer alice-token-0123456789"); code != 200 {
		t.Fatalf("a preview affected policy: %d", code)
	}

	// Quarantine is judged by age at the time of the pull, which here was 60 days.
	_, page = w.page(admin, "/simulate?eco=npm&value=30&unit=days")
	if strings.Contains(page, "scripty") {
		t.Fatal("a 30-day window wouldn't have held a 60-day-old release")
	}
	_, page = w.page(admin, "/simulate?eco=npm&value=90&unit=days")
	if !strings.Contains(page, "scripty") || !strings.Contains(page, "Pulled 60 days after release") {
		t.Fatalf("a 90-day window would have held it:\n%s", page)
	}
	if _, page = w.page(admin, "/simulate?eco=pypi&value=90&unit=days"); strings.Contains(page, "scripty") {
		t.Fatal("a Python preview must only look at Python")
	}

	// Later malware reports show what a longer window would have saved.
	w.osv["plain"] = `{"vulns":[{"id":"MAL-77","affected":[{"package":{"name":"plain","ecosystem":"npm"},"versions":["1.0.0"]}]}]}`
	if err := w.s.recheckPackage(t.Context(), "npm", "plain"); err != nil {
		t.Fatal(err)
	}
	if _, page = w.page(admin, "/simulate?eco=npm&value=90&unit=days"); !strings.Contains(page, "MAL-77") || !strings.Contains(page, "later reported as malware") {
		t.Fatalf("malware callout:\n%s", page)
	}
	for _, bad := range []string{"/simulate?eco=nope&value=1&unit=days", "/simulate?eco=npm&value=-1&unit=days", "/simulate?eco=npm&value=9999&unit=days"} {
		if code, _ := w.page(admin, bad); code != 400 {
			t.Errorf("%s: %d", bad, code)
		}
	}
	w.s.cfg.Allowed = []string{"@example.com"}
	if code, _ := w.page(w.sessionFor("dev@example.com"), "/simulate?code=cve&mode=block"); code != 200 {
		t.Fatalf("viewers can preview: %d", code)
	}
}

func (w *world) webhookCapture() chan string {
	w.t.Helper()
	got := make(chan string, 8)
	srv := newHookServer(got)
	w.t.Cleanup(srv.Close)
	w.s.cfg.WebhookURL = srv.URL
	return got
}

func newHookServer(got chan string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- string(b)
	}))
}

func establishedHistory(latest map[string]string, previous map[string]string) []npmRel {
	return []npmRel{
		{"1.0.0", 900, previous}, {"1.1.0", 800, previous}, {"1.2.0", 700, previous}, {"1.3.0", 600, previous},
		{"1.4.0", 60, previous}, {"1.5.0", 2, latest},
	}
}
