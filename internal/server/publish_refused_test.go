package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// A refused npm publish answers at once and leaves its audit event. On SQLite the event needs the
// write lock, so the publish must give its transaction up first.
func TestRefusedNPMPublishIsFastAndRecorded(t *testing.T) {
	w := newWorld(t)
	if w.s.db.Postgres() {
		t.Skip("SQLite only")
	}
	admin := w.adminBrowser()
	owner := w.mintToken(admin, url.Values{"name": {"ci-a"}, "kind": {"bot"}, "publish": {"on"}, "expires_days": {"30"}})
	other := w.mintToken(admin, url.Values{"name": {"ci-b"}, "kind": {"bot"}, "publish": {"on"}, "expires_days": {"30"}})

	put := func(name, version, tok string) (int, time.Duration) {
		b, _ := json.Marshal(map[string]any{
			"name": name, "dist-tags": map[string]string{"latest": version},
			"versions":     map[string]any{version: map[string]any{"name": name, "version": version, "dist": map[string]string{}}},
			"_attachments": map[string]any{"x.tgz": map[string]string{"data": base64.StdEncoding.EncodeToString([]byte("tarball " + version))}},
		})
		req, _ := http.NewRequest("PUT", w.front.URL+"/npm/"+strings.ReplaceAll(name, "/", "%2f"), bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+tok)
		start := time.Now()
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0, time.Since(start)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return resp.StatusCode, time.Since(start)
	}
	if code, _ := put("@acme/thing", "1.0.0", owner); code != 201 {
		t.Fatalf("owner publish: %d", code)
	}
	before := w.events("write-refused")
	code, took := put("@acme/thing", "1.1.0", other)
	if code != 403 || took > 3*time.Second || w.events("write-refused") != before+1 {
		t.Errorf("refused publish: %d in %v, %d new events; want 403 at once and 1 event", code, took, w.events("write-refused")-before)
	}
}
