package server

import (
	"fmt"
	"strings"
	"testing"

	"github.com/pratiquedev/pratique/internal/policy"
)

const (
	lateOld  = "fixpy-1.0.0.tar.gz"
	lateFix  = "fixpy-1.0.1.tar.gz"
	lateLate = "fixpy-1.0.1-cp312-none-any.whl"
)

// lateWheelWorld lists an affected release, the fix release, and a wheel added to the fix release one day ago.
func lateWheelWorld(t *testing.T, oldDays int) *world {
	w := newWorld(t)
	entry := func(file, at string) string {
		w.files["/f/"+file] = []byte("body " + file)
		return fmt.Sprintf(`{"filename":%q,"url":%q,"hashes":{"sha256":%q},"upload-time":%q}`, file, w.up.URL+"/f/"+file, hexsum([]byte("body "+file)), at)
	}
	w.docs["/simple/fixpy/"] = `{"name":"fixpy","versions":["1.0.0","1.0.1"],"files":[` +
		entry(lateOld, days(oldDays)) + "," + entry(lateFix, days(40)) + "," + entry(lateLate, days(1)) + `]}`
	w.osv["fixpy"] = strings.ReplaceAll(strings.ReplaceAll(vulnFixedIn101, "%s", "fixpy"), `"npm"`, `"PyPI"`)
	return w
}

func lateWheelUse(t *testing.T, w *world) {
	if code, body := w.get("/pypi/files/fixpy/" + lateOld); code != 200 {
		t.Fatalf("affected version download: %d %s", code, body)
	}
}

// Fast-track covers the fix release as first published. A file added to it later waits its own quarantine.
func TestFastTrackSkipsAFileAddedLaterToTheFixRelease(t *testing.T) {
	w := lateWheelWorld(t, 60)
	lateWheelUse(t, w)
	w.setRule(policy.FastTrackRule, policy.ModeFastTrack, "high")
	if code, body := w.get("/pypi/files/fixpy/" + lateLate); code != 403 || !strings.Contains(body, "quarantine") {
		t.Errorf("late wheel of the fix release: %d %s, want a quarantine hold", code, body)
	}
	if code, body := w.get("/pypi/files/fixpy/" + lateFix); code != 200 {
		t.Errorf("first file of the fix release: %d %s, want 200", code, body)
	}
}
