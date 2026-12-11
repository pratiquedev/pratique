package server

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// A registry that changes only the date of a held release must not end the hold.

func backdatedIncidents(w *world, eco, name string) int {
	var n int
	w.s.db.QueryRow(`SELECT count(*) FROM incidents WHERE kind='backdated' AND eco=? AND name=?`, eco, name).Scan(&n)
	return n
}

func TestNPMDateMovedBackKeepsTheHold(t *testing.T) {
	w := newWorld(t)
	w.addNPM("rdtrk", "1.0.0", map[string]string{"1.0.0": oldTime})
	w.addNPM("rdctl", "1.0.0", map[string]string{"1.0.0": oldTime})
	w.packument("rdtrk") // both packages are now tracked
	w.packument("rdctl")

	// t0+2h: the registry lists 2.0.0 with an honest date, 5 minutes old.
	w.advance(2 * time.Hour)
	honestAt := clock.Add(2*time.Hour - 5*time.Minute)
	honest := honestAt.Format(time.RFC3339)
	w.addNPM("rdtrk", "2.0.0", map[string]string{"1.0.0": oldTime, "2.0.0": honest})
	if code, body := w.get("/npm/rdtrk/-/rdtrk-2.0.0.tgz"); code != 403 || !strings.Contains(body, "quarantine") {
		t.Fatalf("step 1: want a quarantine hold, got %d %s", code, body)
	}
	if tag := w.packument("rdtrk")["dist-tags"].(map[string]any)["latest"]; tag != "1.0.0" {
		t.Fatalf("step 1: latest tag = %v, want 1.0.0", tag)
	}

	// Time-only control: the clock moves 3 days, the date stays. The hold stays.
	w.advance(3 * 24 * time.Hour)
	if code, body := w.get("/npm/rdtrk/-/rdtrk-2.0.0.tgz"); code != 403 || !strings.Contains(body, "quarantine") {
		t.Fatalf("time control: want a quarantine hold, got %d %s", code, body)
	}

	// t0+3d+10m: the registry changes only the date of 2.0.0. The control package gets 2.0.0
	// with the same old date on first sight.
	at := 3*24*time.Hour + 10*time.Minute
	w.advance(at)
	if !clock.Add(at).Before(honestAt.Add(7 * 24 * time.Hour)) {
		t.Fatal("test bug: the honest quarantine already ended")
	}
	w.addNPM("rdtrk", "2.0.0", map[string]string{"1.0.0": oldTime, "2.0.0": oldTime})
	w.addNPM("rdctl", "2.0.0", map[string]string{"1.0.0": oldTime, "2.0.0": oldTime})

	ccode, cbody := w.get("/npm/rdctl/-/rdctl-2.0.0.tgz")
	if ccode != 403 || !strings.Contains(cbody, "quarantine") || backdatedIncidents(w, "npm", "rdctl") != 1 {
		t.Fatalf("control: want 403 quarantine and 1 backdated incident")
	}

	code, body := w.get("/npm/rdtrk/-/rdtrk-2.0.0.tgz")
	if code != 403 || !strings.Contains(body, "quarantine") || backdatedIncidents(w, "npm", "rdtrk") != 1 {
		t.Errorf("a version whose date moved back: %d %s, %d incidents; want a quarantine hold and 1 incident", code, body, backdatedIncidents(w, "npm", "rdtrk"))
	}
}

func pypiSimple(w *world, project string, files map[string]string) {
	var entries []string
	for file, uploaded := range files {
		body := []byte("wheel " + file)
		w.files["/f/"+file] = body
		entries = append(entries, fmt.Sprintf(`{"filename":%q,"url":%q,"hashes":{"sha256":%q},"upload-time":%q}`, file, w.up.URL+"/f/"+file, hexsum(body), uploaded))
	}
	w.docs["/simple/"+project+"/"] = fmt.Sprintf(`{"name":%q,"versions":["1.0.0","2.0.0"],"files":[%s]}`, project, strings.Join(entries, ","))
}

func TestPyPIDateMovedBackKeepsTheHold(t *testing.T) {
	w := newWorld(t)
	a, b := "rdpy-1.0.0-py3-none-any.whl", "rdpy-2.0.0-py3-none-any.whl"
	ca, cb := "rdpc-1.0.0-py3-none-any.whl", "rdpc-2.0.0-py3-none-any.whl"
	pypiSimple(w, "rdpy", map[string]string{a: oldTime})
	pypiSimple(w, "rdpc", map[string]string{ca: oldTime})
	if code, body := w.get("/pypi/files/rdpy/" + a); code != 200 {
		t.Fatalf("setup: %d %s", code, body)
	}
	if code, body := w.get("/pypi/files/rdpc/" + ca); code != 200 {
		t.Fatalf("setup control: %d %s", code, body)
	}

	w.advance(2 * time.Hour)
	honestAt := clock.Add(2*time.Hour - 5*time.Minute)
	pypiSimple(w, "rdpy", map[string]string{a: oldTime, b: honestAt.Format(time.RFC3339)})
	if code, body := w.get("/pypi/files/rdpy/" + b); code != 403 || !strings.Contains(body, "quarantine") {
		t.Fatalf("step 1: want a quarantine hold, got %d %s", code, body)
	}

	w.advance(3 * 24 * time.Hour)
	if code, body := w.get("/pypi/files/rdpy/" + b); code != 403 || !strings.Contains(body, "quarantine") {
		t.Fatalf("time control: want a quarantine hold, got %d %s", code, body)
	}

	w.advance(3*24*time.Hour + 10*time.Minute)
	pypiSimple(w, "rdpy", map[string]string{a: oldTime, b: oldTime})
	pypiSimple(w, "rdpc", map[string]string{ca: oldTime, cb: oldTime})

	ccode, cbody := w.get("/pypi/files/rdpc/" + cb)
	if ccode != 403 || !strings.Contains(cbody, "quarantine") || backdatedIncidents(w, "pypi", "rdpc") != 1 {
		t.Fatalf("control: want 403 quarantine and 1 backdated incident")
	}

	code, body := w.get("/pypi/files/rdpy/" + b)
	if code != 403 || !strings.Contains(body, "quarantine") || backdatedIncidents(w, "pypi", "rdpy") != 1 {
		t.Errorf("a file whose date moved back: %d %s, %d incidents; want a quarantine hold and 1 incident", code, body, backdatedIncidents(w, "pypi", "rdpy"))
	}
}
