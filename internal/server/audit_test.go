package server

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestAuditLogDetectsTampering(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name, sql string
		want      string
	}{
		{"changed event", `UPDATE events SET actor='innocent' WHERE id=3`, "was changed"},
		{"changed verdict", `UPDATE events SET action='refused' WHERE id=2`, "was changed"},
		{"removed event", `DELETE FROM events WHERE id=3`, "doesn't follow"},
		{"removed newest", `DELETE FROM events WHERE id=5`, "newest events were removed"},
		{"inserted unsigned event", `INSERT INTO events (ts, actor, ip, eco, name, version, file, action, rule, detail) VALUES (1,'x','','','','','','cleared','','')`, "inserted later"},
		{"forged signature", `UPDATE events SET sig='AAAA' WHERE id=2`, "invalid signature"},
		{"stripped signature", `UPDATE events SET sig='' WHERE id=2`, "isn't signed"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			pub, priv := auditKeypair(t)
			w.s.cfg.AuditKey = priv
			seedEvents(t, w, 5)
			if r, err := verifyChain(ctx, w.s.db, pub, ""); err != nil || r.Chained != 5 || r.Signed != 5 {
				t.Fatalf("a clean log must verify: %+v %v", r, err)
			}
			if _, err := w.s.db.Exec(c.sql); err != nil {
				t.Fatal(err)
			}
			_, err := verifyChain(ctx, w.s.db, pub, "")
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
		})
	}
}

// Someone who can write to the database can rebuild the chain, but not the signatures, and an
// unsigned rebuild can't reach back past a published anchor.
func TestAuditRebuildAndTruncationNeedTheKeyAndAnchor(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	pub, priv := auditKeypair(t)
	w.s.cfg.AuditKey = priv
	seedEvents(t, w, 3)
	r, err := verifyChain(ctx, w.s.db, pub, "")
	if err != nil {
		t.Fatal(err)
	}
	anchor := r.Head
	seedEvents(t, w, 2)
	if _, err := verifyChain(ctx, w.s.db, pub, anchor); err != nil {
		t.Fatalf("anchor from earlier: %v", err)
	}

	// Remove all but the first event, and rewrite the head to match. The chain itself looks fine.
	var firstHash string
	w.s.db.QueryRow(`SELECT hash FROM events WHERE id=1`).Scan(&firstHash)
	w.s.db.Exec(`DELETE FROM events WHERE id>1`)
	w.s.db.Exec(`UPDATE chain_head SET hash=? WHERE id=1`, firstHash)
	if _, err := verifyChain(ctx, w.s.db, pub, ""); err != nil {
		t.Fatalf("expected: without an anchor, truncation with a rewritten head can't be seen: %v", err)
	}
	if _, err := verifyChain(ctx, w.s.db, pub, anchor); err == nil || !strings.Contains(err.Error(), "anchor") {
		t.Fatalf("the anchor must expose it: %v", err)
	}

	// A chain rebuilt without the key verifies only until signatures are required.
	w2 := newWorld(t)
	seedEvents(t, w2, 2)
	if _, err := verifyChain(ctx, w2.s.db, nil, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyChain(ctx, w2.s.db, pub, ""); err == nil {
		t.Fatal("unsigned events must fail when a public key is given")
	}
}

func TestAuditChainStaysValidUnderConcurrency(t *testing.T) {
	w := newWorld(t)
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w.s.logEvent(context.Background(), event{Actor: "a", Action: "cleared", Name: fmt.Sprint(i)})
		}()
	}
	wg.Wait()
	r, err := verifyChain(context.Background(), w.s.db, nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if r.Chained != 40 {
		t.Fatalf("lost events: %d of 40", r.Chained)
	}
}

// A client hanging up mustn't erase the record of what it did.
func TestAuditSurvivesCancelledRequest(t *testing.T) {
	w := newWorld(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	w.s.logEvent(ctx, event{Actor: "a", Action: "refused", Name: "x"})
	if w.events("refused") != 1 {
		t.Fatal("event lost")
	}
}

func TestLegacyEventsBeforeTheChain(t *testing.T) {
	w := newWorld(t)
	if _, err := w.s.db.Exec(`INSERT INTO events (ts, actor, ip, eco, name, version, file, action, rule, detail) VALUES (1,'old','','','','','','cleared','','')`); err != nil {
		t.Fatal(err)
	}
	seedEvents(t, w, 2)
	r, err := verifyChain(context.Background(), w.s.db, nil, "")
	if err != nil || r.Legacy != 1 || r.Chained != 2 {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestPublishAnchorGoesToWebhook(t *testing.T) {
	w := newWorld(t)
	got := make(chan string, 1)
	hook := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- string(b)
	}))
	defer hook.Close()
	w.s.cfg.WebhookURL = hook.URL
	seedEvents(t, w, 1)
	if err := w.s.publishAnchor(t.Context()); err != nil {
		t.Fatal(err)
	}
	var head string
	w.s.db.QueryRow(`SELECT hash FROM chain_head WHERE id=1`).Scan(&head)
	select {
	case b := <-got:
		if !strings.Contains(b, head) {
			t.Fatalf("anchor: %s", b)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no anchor")
	}
}

func TestClearedHashesLookLegacyUntilAnAnchorIsChecked(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	pub, priv := auditKeypair(t)
	w.s.cfg.AuditKey = priv
	seedEvents(t, w, 3)
	r, err := verifyChain(ctx, w.s.db, pub, "")
	if err != nil {
		t.Fatal(err)
	}
	anchor := r.Head
	if _, err := w.s.db.Exec(`UPDATE events SET hash=NULL, prev=NULL, sig=NULL, actor='forged'`); err != nil {
		t.Fatal(err)
	}
	if _, err := w.s.db.Exec(`UPDATE chain_head SET hash='' WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	r, err = verifyChain(ctx, w.s.db, pub, "")
	if err != nil || r.Legacy != 3 {
		t.Fatalf("without outside data this reads as an old log, which the CLI warns about: %+v %v", r, err)
	}
	if _, err := verifyChain(ctx, w.s.db, pub, anchor); err == nil {
		t.Fatal("the anchor must expose it")
	}
}

func TestAuditKeyConfig(t *testing.T) {
	if _, err := parseAuditKey("not-a-key"); err == nil {
		t.Fatal("bad key accepted")
	}
	_, priv := auditKeypair(t)
	got, err := parseAuditKey(base64.StdEncoding.EncodeToString(priv.Seed()))
	if err != nil || !got.Equal(priv) {
		t.Fatalf("round trip: %v", err)
	}
	t.Setenv("PRATIQUE_DATABASE_URL", "mysql://nope")
	if _, err := configFromEnv(); err == nil {
		t.Fatal("non-Postgres URL accepted")
	}
}

func TestVerifyLogRefusesUnchainedEvents(t *testing.T) {
	w := newWorld(t)
	seedEvents(t, w, 3)
	t.Setenv("PRATIQUE_DATA", w.s.cfg.DataDir)
	t.Setenv("PRATIQUE_DATABASE_URL", w.s.cfg.DatabaseURL)
	if err := runVerifyLog(nil); err != nil {
		t.Fatal(err)
	}
	// A forged download by a named person, placed before the chain starts.
	_, err := w.s.db.Exec(`INSERT INTO events (id, ts, actor, ip, eco, name, version, file, action, rule, detail) VALUES (-1,?,?,?,?,?,?,?,?,?,?)`,
		clock.Unix(), "alice@example.com", "10.0.0.5", "npm", "evil", "1.0.0", "evil-1.0.0.tgz", "cleared", "age", "sha256:x")
	if err != nil {
		t.Fatal(err)
	}
	if err := runVerifyLog(nil); err == nil || !strings.Contains(err.Error(), "aren't protected") {
		t.Fatalf("got %v", err)
	}
	if err := runVerifyLog([]string{"--allow-legacy"}); err != nil {
		t.Fatal(err)
	}
}

// Retention removes old events, and the log still verifies, because a signed event records where the
// chain now starts. Cutting old events by hand, or past that record, still fails.
func TestEventRetentionKeepsTheChainCheckable(t *testing.T) {
	ctx := context.Background()
	setup := func(t *testing.T) (*world, ed25519.PublicKey) {
		w := newWorld(t)
		pub, priv := auditKeypair(t)
		w.s.cfg.AuditKey = priv
		seedEvents(t, w, 3)
		w.advance(40 * 24 * time.Hour)
		seedEvents(t, w, 2)
		return w, pub
	}
	count := func(w *world) (n int) {
		w.s.db.QueryRow(`SELECT count(*) FROM events`).Scan(&n)
		return n
	}

	t.Run("off by default", func(t *testing.T) {
		w, _ := setup(t)
		before := count(w)
		if err := w.s.pruneEvents(ctx); err != nil || count(w) != before {
			t.Fatalf("retention ran while off: %v", err)
		}
	})
	t.Run("pruned log verifies", func(t *testing.T) {
		w, pub := setup(t)
		w.s.cfg.EventsDays = 30
		if err := w.s.pruneEvents(ctx); err != nil {
			t.Fatal(err)
		}
		if n := count(w); n != 3 {
			t.Fatalf("want the 2 recent events and the retention record, got %d", n)
		}
		r, err := verifyChain(ctx, w.s.db, pub, "")
		if err != nil || r.Base == "" || r.Chained != 3 {
			t.Fatalf("a pruned log must verify: %+v %v", r, err)
		}
		if err := w.s.pruneEvents(ctx); err != nil || count(w) != 3 {
			t.Fatalf("a second run with nothing old must do nothing: %v", err)
		}
		// Cutting one more event by hand goes past what the record names.
		w.s.db.Exec(`DELETE FROM events WHERE id=(SELECT min(id) FROM events)`)
		if _, err := verifyChain(ctx, w.s.db, pub, ""); err == nil {
			t.Fatal("a cut past the retention record verified")
		}
	})
	t.Run("in batches", func(t *testing.T) {
		w, pub := setup(t)
		w.s.cfg.EventsDays = 30
		defer func(n int64) { pruneBatch = n }(pruneBatch)
		pruneBatch = 2
		if err := w.s.pruneEvents(ctx); err != nil {
			t.Fatal(err)
		}
		if n := count(w); n != 4 {
			t.Fatalf("want the 2 recent events and a retention record for each of 2 batches, got %d", n)
		}
		if r, err := verifyChain(ctx, w.s.db, pub, ""); err != nil || r.Base == "" || r.Chained != 4 {
			t.Fatalf("a log pruned in batches must verify: %+v %v", r, err)
		}
	})
	t.Run("hand-deleted old events fail", func(t *testing.T) {
		w, pub := setup(t)
		w.s.db.Exec(`DELETE FROM events WHERE id IN (SELECT id FROM events ORDER BY id LIMIT 2)`)
		if _, err := verifyChain(ctx, w.s.db, pub, ""); err == nil || !strings.Contains(err.Error(), "without a retention record") {
			t.Fatalf("got %v", err)
		}
	})
}

// A database writer must not get the retention job to remove changed rows and sign the removal.
func TestEventRetentionStopsOnAChangedRow(t *testing.T) {
	ctx := context.Background()
	setup := func(t *testing.T) *world {
		w := newWorld(t)
		_, priv := auditKeypair(t)
		w.s.cfg.AuditKey = priv
		w.s.cfg.EventsDays = 30
		seedEvents(t, w, 3)
		w.advance(40 * 24 * time.Hour)
		seedEvents(t, w, 2)
		return w
	}
	count := func(w *world) (n int) {
		w.s.db.QueryRow(`SELECT count(*) FROM events`).Scan(&n)
		return n
	}
	for name, c := range map[string]struct{ sql, want string }{
		"back-dated recent rows":              {`UPDATE events SET ts=0 WHERE id < (SELECT max(id) FROM events)`, "doesn't match its hash"},
		"old row without signature":           {`UPDATE events SET sig='' WHERE id=(SELECT min(id) FROM events)`, "no valid signature"},
		"all rows back-dated, hashes cleared": {`UPDATE events SET ts=0, prev=NULL, hash=NULL, sig=NULL`, "has no hash"},
	} {
		t.Run(name, func(t *testing.T) {
			w := setup(t)
			if _, err := w.s.db.Exec(c.sql); err != nil {
				t.Fatal(err)
			}
			w.s.db.Exec(`UPDATE chain_head SET hash='' WHERE id=1 AND (SELECT count(*) FROM events WHERE hash IS NOT NULL)=0`)
			err := w.s.pruneEvents(ctx)
			if err == nil || !strings.Contains(err.Error(), c.want) || count(w) != 5 {
				t.Errorf("prune: err=%v events=%d, want an error with %q and all 5 rows kept", err, count(w), c.want)
			}
		})
	}
}

// A writer that holds the chain head must not hold every request with it: the event is given up and counted.
func TestAuditWriteGivesUpWhenTheHeadIsHeld(t *testing.T) {
	w := newWorld(t)
	defer func(d time.Duration) { auditWriteTimeout = d }(auditWriteTimeout)
	auditWriteTimeout = 100 * time.Millisecond
	tx, err := w.s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE chain_head SET hash=hash WHERE id=1`); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	w.s.logEvent(context.Background(), event{Actor: "test", Action: "cleared"})
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("the write waited %s for the head", took)
	}
	if n := w.s.auditFailures.Load(); n != 1 {
		t.Fatalf("want 1 counted failure, got %d", n)
	}
}
