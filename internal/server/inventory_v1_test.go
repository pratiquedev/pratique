package server

import (
	"bytes"
	"runtime"
	"strings"
	"testing"
)

// nestedNPMv1 builds an npm v1 lockfile with `depth` nested "dependencies" levels and one pad string at the leaf.
func nestedNPMv1(depth, pad int) []byte {
	var b bytes.Buffer
	b.WriteString(`{"lockfileVersion":1,"dependencies":`)
	for range depth {
		b.WriteString(`{"a":{"dependencies":`)
	}
	b.WriteString(`{"p":{"version":"1.0.0","pad":"` + strings.Repeat("x", pad) + `"}}`)
	for range depth {
		b.WriteString(`}}`)
	}
	b.WriteString(`}`)
	return b.Bytes()
}

// A deep v1 lockfile must not cost memory in proportion to its depth times its size.
func TestNestedNPMv1LockfileIsDecodedOnce(t *testing.T) {
	data := nestedNPMv1(400, 64<<10)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	out, err := parseNPMLock(data)
	runtime.ReadMemStats(&after)
	if err != nil || len(out) != 1 || out[0].Version != "1.0.0" {
		t.Fatalf("parse: %v %v", out, err)
	}
	if got, limit := after.TotalAlloc-before.TotalAlloc, uint64(16*len(data)); got > limit {
		t.Errorf("parsing %d bytes allocated %d, want under %d", len(data), got, limit)
	}
	// An entry of the wrong type is skipped, and the others still count.
	out, err = parseNPMLock([]byte(`{"lockfileVersion":1,"dependencies":{"bad":"text","good":{"version":"2.0.0"}}}`))
	if err != nil || len(out) != 1 || out[0].Name != "good" {
		t.Errorf("wrong-type entry: %v %v", out, err)
	}
}
