package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func TestPyPI(t *testing.T) {
	w := newWorld(t)
	oldWheel, newWheel, addedLate := []byte("old wheel"), []byte("new wheel"), []byte("late wheel")
	sidecar := []byte("Metadata-Version: 2.1")
	w.files["/f/my_pkg-1.0.0-py3-none-any.whl"] = oldWheel
	w.files["/f/my_pkg-1.0.0-py3-none-any.whl.metadata"] = sidecar
	w.files["/f/my_pkg-2.0.0-py3-none-any.whl"] = newWheel
	w.files["/f/my_pkg-1.0.0-cp313-none-any.whl"] = addedLate
	f := func(name, up string, body []byte, extra string) string {
		return fmt.Sprintf(`{"filename":%q,"url":%q,"hashes":{"sha256":%q},"upload-time":%q%s}`, name, w.up.URL+"/f/"+name, hexsum(body), up, extra)
	}
	w.docs["/simple/my-pkg/"] = `{"name":"my-pkg","versions":["1.0.0","2.0.0"],"files":[` +
		f("my_pkg-1.0.0-py3-none-any.whl", oldTime, oldWheel, fmt.Sprintf(`,"core-metadata":{"sha256":%q},"requires-python":">=3.9"`, hexsum(sidecar))) + "," +
		f("my_pkg-2.0.0-py3-none-any.whl", newTime, newWheel, "") + "," +
		f("my_pkg-1.0.0-cp313-none-any.whl", newTime, addedLate, "") + `]}`

	code, body := w.get("/pypi/simple/My_Pkg/", "Accept", pypiJSON)
	if code != 200 {
		t.Fatalf("json: %d %s", code, body)
	}
	var doc pypiDoc
	json.Unmarshal([]byte(body), &doc)
	var installable []pypiFile
	for _, f := range doc.Files {
		if r, yanked := yankedReason(f.Yanked); yanked {
			// Held files are listed as yanked with the reason, and without metadata links.
			if !strings.Contains(r, "Pratique: held") || f.CoreMetadata != nil || f.DistInfo != nil || !strings.Contains(f.URL, "/pypi/blocked/my-pkg/") {
				t.Fatalf("held file should be yanked with a reason: %+v", f)
			}
			continue
		}
		installable = append(installable, f)
	}
	doc.Files = installable
	if code, body := w.get("/pypi/blocked/my-pkg/my_pkg-2.0.0-py3-none-any.whl"); code != http.StatusForbidden || !strings.Contains(body, "?version=2.0.0#why") {
		t.Fatalf("a blocked address is refused with the reason: %d %s", code, body)
	}
	if len(doc.Files) != 1 || doc.Files[0].Filename != "my_pkg-1.0.0-py3-none-any.whl" {
		t.Fatalf("a held file leaked, including the wheel added late to an old release: %+v", doc.Files)
	}
	if !strings.HasPrefix(doc.Files[0].URL, w.front.URL+"/pypi/files/my-pkg/") {
		t.Fatalf("url not rewritten: %s", doc.Files[0].URL)
	}

	code, html := w.get("/pypi/simple/my-pkg/", "Accept", "text/html")
	for _, want := range []string{"#sha256=" + hexsum(oldWheel), `data-requires-python="&gt;=3.9"`, `data-core-metadata="sha256=` + hexsum(sidecar)} {
		if code != 200 || !strings.Contains(html, want) {
			t.Fatalf("html missing %q: %d\n%s", want, code, html)
		}
	}
	if code, b := w.get("/pypi/files/my-pkg/my_pkg-1.0.0-py3-none-any.whl.metadata"); code != 200 || b != string(sidecar) {
		t.Fatalf("sidecar: %d %q", code, b)
	}
	if code, _ := w.get("/pypi/files/my-pkg/my_pkg-1.0.0-py3-none-any.whl"); code != 200 {
		t.Fatalf("wheel: %d", code)
	}
	if code, _ := w.get("/pypi/files/my-pkg/my_pkg-2.0.0-py3-none-any.whl"); code != 403 {
		t.Fatalf("held wheel: %d", code)
	}
	if code, _ := w.get("/pypi/files/my-pkg/my_pkg-1.0.0-cp313-none-any.whl"); code != 403 {
		t.Fatalf("late wheel: %d", code)
	}
}

func TestOldPythonInstallersAreIgnored(t *testing.T) {
	w := newWorld(t)
	wheel := []byte("w")
	w.files["/f/pkg-1.0.0-py3-none-any.whl"] = wheel
	w.docs["/simple/pkg/"] = fmt.Sprintf(`{"name":"pkg","versions":["1.0.0"],"files":[
		{"filename":"pkg-0.1.win32-py2.5.exe","url":"https://files.pythonhosted.org/x.exe","hashes":{"sha256":"aa"},"upload-time":%q},
		{"filename":"pkg-1.0.0-py3-none-any.whl","url":%q,"hashes":{"sha256":%q},"upload-time":%q}]}`, days(3000), w.up.URL+"/f/pkg-1.0.0-py3-none-any.whl", hexsum(wheel), days(30))
	code, body := w.get("/pypi/simple/pkg/", "Accept", pypiJSON)
	if code != 200 || strings.Contains(body, ".exe") {
		t.Fatalf("%d %s", code, body)
	}
	if w.events("refused") != 0 {
		t.Fatal("an installer no client can use isn't a refusal")
	}
	if code, page := w.page(w.adminBrowser(), "/packages/pypi/pkg"); code != 200 || strings.Contains(page, "Unreadable filename") {
		t.Fatalf("package page: %d", code)
	}
	if code, _ := w.get("/pypi/files/pkg/pkg-0.1.win32-py2.5.exe"); code != 403 {
		t.Fatalf("asked for directly, it's still refused: %d", code)
	}
}

// A gateway can redirect files.pythonhosted.org to /pypi/, so the file addresses lockfiles record still
// reach the policy. Without a token, the client is told how to connect.
func TestRedirectedPyPIFileAddress(t *testing.T) {
	w := newWorld(t)
	wheel := []byte("wheel")
	w.addPyPIFile("my-pkg", "my_pkg-1.0.0-py3-none-any.whl", wheel, oldTime)
	if code, b := w.get("/pypi/packages/ab/cd/0123456789abcdef/my_pkg-1.0.0-py3-none-any.whl"); code != 200 || b != string(wheel) {
		t.Fatalf("redirected file address: %d", code)
	}
	if code, _ := w.get("/pypi/packages/ab/cd/0123456789abcdef/my_pkg-9.9.9-py3-none-any.whl"); code != 404 {
		t.Fatalf("a file the listing doesn't name: %d", code)
	}
	w.s.cfg.AllowAnonymous = false
	w.s.cfg.ClientTokens = map[string]string{"ci": "ci-token-0123456789"}
	if code, b := w.get("/pypi/packages/ab/cd/0123456789abcdef/my_pkg-1.0.0-py3-none-any.whl"); code != 401 || !strings.Contains(b, "/connect") {
		t.Fatalf("no token: %d %s", code, b)
	}
	w.addNPM("demo", "1.0.0", map[string]string{"1.0.0": oldTime})
	code, b := w.get("/npm/demo")
	var doc struct{ Error string }
	if code != 401 || json.Unmarshal([]byte(b), &doc) != nil || !strings.Contains(doc.Error, "/connect") {
		t.Fatalf("missing token: %d %s", code, b)
	}
	// npm prints its own text for a 401, never the body, but it prints an npm-notice header.
	resp, err := http.Get(w.front.URL + "/npm/demo")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !strings.Contains(resp.Header.Get("npm-notice"), "/connect") {
		t.Fatalf("npm-notice: %q", resp.Header.Get("npm-notice"))
	}
}
