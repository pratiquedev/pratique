package server

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"
)

// A pin belongs to a version: a new file name for a pinned npm version is refused, as a new hash is.
func TestNPMPinHoldsWhenTheTarballIsRenamed(t *testing.T) {
	w := newWorld(t)
	w.addNPM("pinme", "1.0.0", map[string]string{"1.0.0": oldTime})
	if code, body := w.get("/npm/pinme/-/pinme-1.0.0.tgz"); code != 200 {
		t.Fatalf("first download: %d %q", code, body)
	}
	w.advance(10 * time.Minute) // past the metadata cache
	body := []byte("different bytes for the same version")
	w.files["/pinme/-/pinme-1.0.0-r2.tgz"] = body
	b, _ := json.Marshal(map[string]any{"name": "pinme", "dist-tags": map[string]string{"latest": "1.0.0"},
		"versions": map[string]any{"1.0.0": map[string]any{"name": "pinme", "version": "1.0.0",
			"dist": map[string]string{"tarball": w.up.URL + "/pinme/-/pinme-1.0.0-r2.tgz", "integrity": sri(body)}}},
		"time": map[string]string{"created": oldTime, "modified": newTime, "1.0.0": oldTime}})
	w.docs["/pinme"] = string(b)
	before := w.incidents("hash-changed")
	code, got := w.get("/npm/pinme/-/pinme-1.0.0-r2.tgz")
	if code != 403 || !strings.Contains(got, "changed the file") || w.incidents("hash-changed") != before+1 {
		t.Errorf("renamed tarball: %d %q, %d new incidents; want 403 and 1 incident", code, got, w.incidents("hash-changed")-before)
	}
}

// A stored Maven file of a refused version must not be served through another version's directory.
func TestMavenFileIsNotServedThroughAnotherVersion(t *testing.T) {
	w := newWorld(t)
	admin := w.adminBrowser()
	w.addMaven("/maven2", "com.example:lib", []mavenRelease{{"1.0", 60}, {"1.0.1", 30}})
	direct, alias := "/maven/com/example/lib/1.0.1/lib-1.0.1.jar", "/maven/com/example/lib/1.0/lib-1.0.1.jar"
	if code, body := w.get(direct); code != 200 {
		t.Fatalf("first download of 1.0.1: %d %q", code, body)
	}
	if code, body, _ := w.form(admin, "/overrides", url.Values{"eco": {"maven"}, "name": {"com.example:lib"}, "version": {"1.0.1"}, "action": {"block"}, "reason": {"test"}}); code >= 400 {
		t.Fatalf("block form: %d %s", code, body)
	}
	if code, _ := w.get(direct); code != 403 {
		t.Fatalf("1.0.1 on its own path: %d, want 403", code)
	}
	before := w.events("cleared")
	if code, body := w.get(alias); code == 200 || w.events("cleared") != before {
		t.Errorf("1.0.1 through the 1.0 directory: %d %q, want a refusal and no cleared event", code, body)
	}
}
