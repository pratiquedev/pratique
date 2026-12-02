package server

import (
	"net/url"
	"testing"
	"time"
)

// A window is whole hours or days. Anything else is refused, and a huge number can't overflow into a
// short or negative quarantine.
func TestFormWindow(t *testing.T) {
	for _, c := range []struct {
		value, unit string
		want        time.Duration
		ok          bool
	}{
		{"7", "days", 7 * 24 * time.Hour, true},
		{"12", "hours", 12 * time.Hour, true},
		{"0", "days", 0, true},
		{"365", "days", maxQuarantine, true},
		{"366", "days", 0, false},
		{"8761", "hours", 0, false},
		{"213504", "days", 0, false},
		{"9223372036854775807", "days", 0, false},
		{"-1", "days", 0, false},
		{"3", "weeks", 0, false},
		{"abc", "days", 0, false},
	} {
		got, ok := formWindow(c.value, c.unit, maxQuarantine)
		if ok != c.ok || got != c.want {
			t.Errorf("%s %s: got %v, %v", c.value, c.unit, got, ok)
		}
	}
}

// The forms that set a quarantine refuse what formWindow refuses, so nothing is saved.
func TestQuarantineFormsRefuseOverflow(t *testing.T) {
	w := newWorld(t)
	admin := w.adminBrowser()
	for _, v := range []url.Values{
		{"eco": {"npm"}, "value": {"213504"}, "unit": {"days"}},
		{"eco": {"npm"}, "value": {"3"}, "unit": {"weeks"}},
	} {
		if code, _, _ := w.form(admin, "/settings/quarantine", v); code != 400 {
			t.Errorf("%v: %d", v, code)
		}
	}
	var n int
	w.s.db.QueryRow(`SELECT count(*) FROM quarantine`).Scan(&n)
	if n != 0 {
		t.Fatalf("a refused form saved %d quarantine rows", n)
	}
	if code, _, _ := w.form(admin, "/settings/metadata-cache", url.Values{"value": {"5"}, "unit": {"days"}}); code != 400 {
		t.Errorf("metadata cache in days: %d", code)
	}
}
