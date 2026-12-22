package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pratiquedev/pratique/internal/database"
)

// The audit log is a hash chain: each event's hash covers its fields and the previous hash, so
// changing, removing or inserting an event breaks every hash after it. Each hash is also signed
// with a key the database never sees, so someone who can write to the database can't rebuild the
// chain. Two things still need something outside the database, which the published anchors provide:
// removing the newest events leaves a valid shorter chain, and clearing every hash makes the whole
// log look older than the chain, which a server upgraded from before it legitimately has.

func chainHash(prev string, ts int64, e event) string {
	// JSON keeps field boundaries unambiguous. The encoding of this array must never change.
	b, _ := json.Marshal([]any{prev, ts, e.Actor, e.IP, e.Eco, e.Name, e.Version, e.File, e.Action, e.Rule, e.Detail})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func parseAuditKey(v string) (ed25519.PrivateKey, error) {
	seed, err := base64.StdEncoding.DecodeString(v)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("PRATIQUE_AUDIT_KEY must come from `pratique audit-keygen`")
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func runAuditKeygen() error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	fmt.Printf("PRATIQUE_AUDIT_KEY=%s\n", base64.StdEncoding.EncodeToString(priv.Seed()))
	fmt.Printf("Public key, for verify-log: %s\n", base64.StdEncoding.EncodeToString(pub))
	return nil
}

// logEvent appends to the chain. Updating the head row first takes its lock on both databases, so
// concurrent writers, including other replicas, append one at a time. The write ignores request
// cancellation, because a client hanging up mustn't erase a record of what it did.
func (s *Server) logEvent(ctx context.Context, e event) {
	if e.Action == "refused" || e.Action == "held" {
		s.blockedDirty.Store(true)
	}
	// Every append waits for the same row. The limit is SQLite's busy timeout, so a writer that holds
	// the row too long costs events, which the metric shows, instead of every database connection.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditWriteTimeout)
	defer cancel()
	if err := s.appendEvent(ctx, e); err != nil {
		s.auditFailures.Add(1)
		slog.Error("audit log write failed", "err", err, "action", e.Action, "name", e.Name)
	}
}

func (s *Server) appendEvent(ctx context.Context, e event) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := s.appendEventTx(ctx, tx, e); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Server) appendEventTx(ctx context.Context, tx *database.Tx, e event) error {
	if _, err := tx.ExecContext(ctx, `UPDATE chain_head SET hash=hash WHERE id=1`); err != nil {
		return err
	}
	var prev string
	if err := tx.QueryRowContext(ctx, `SELECT hash FROM chain_head WHERE id=1`).Scan(&prev); err != nil {
		return err
	}
	ts := s.now().Unix()
	hash := chainHash(prev, ts, e)
	sig := ""
	if s.cfg.AuditKey != nil {
		sig = base64.StdEncoding.EncodeToString(ed25519.Sign(s.cfg.AuditKey, []byte(hash)))
	}
	_, err := tx.ExecContext(ctx,
		`INSERT INTO events (ts, actor, ip, eco, name, version, file, action, rule, detail, prev, hash, sig) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		ts, e.Actor, e.IP, e.Eco, e.Name, e.Version, e.File, e.Action, e.Rule, e.Detail, prev, hash, sig)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `UPDATE chain_head SET hash=? WHERE id=1`, hash)
	return err
}

// retentionMarker ends the detail of the event that records a prune. It names the hash of the last
// removed event, which is the prev of the oldest one kept, so verify-log can start the chain there.
const retentionMarker = "through hash "

var auditWriteTimeout = 10 * time.Second // replaced in tests

// pruneBatch is how many ids one transaction of pruneEvents covers. Appends on every replica wait while
// it checks and deletes them, so it is small enough to take well under a second.
var pruneBatch int64 = 5000

// pruneEvents removes events older than PRATIQUE_EVENTS_DAYS, a batch at a time. The chain stays
// checkable: in the same transaction as each batch it appends a chained, signed event naming the hash of
// the last removed event, and verify-log accepts a log that starts mid-chain only when such an event
// names where it starts. A large first run leaves one such event per batch.
func (s *Server) pruneEvents(ctx context.Context) error {
	if s.cfg.EventsDays <= 0 {
		return nil
	}
	var total int64
	for {
		n, err := s.pruneEventsBatch(ctx)
		total += n
		if err != nil || n == 0 {
			if total > 0 {
				slog.Info("removed old audit events", "events", total, "days", s.cfg.EventsDays)
			}
			return err
		}
	}
}

func (s *Server) pruneEventsBatch(ctx context.Context) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	// The head lock keeps appends out until this commits, so ids below the cut stay a prefix.
	if _, err := tx.ExecContext(ctx, `UPDATE chain_head SET hash=hash WHERE id=1`); err != nil {
		return 0, err
	}
	cutoff := s.now().AddDate(0, 0, -s.cfg.EventsDays).Unix()
	var keepFrom, oldest sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT min(id) FROM events WHERE ts>=?`, cutoff).Scan(&keepFrom); err != nil {
		return 0, err
	}
	if !keepFrom.Valid {
		if err := tx.QueryRowContext(ctx, `SELECT coalesce(max(id),0)+1 FROM events`).Scan(&keepFrom); err != nil {
			return 0, err
		}
	}
	if err := tx.QueryRowContext(ctx, `SELECT min(id) FROM events`).Scan(&oldest); err != nil {
		return 0, err
	}
	if oldest.Valid && keepFrom.Int64 > oldest.Int64+pruneBatch {
		keepFrom.Int64 = oldest.Int64 + pruneBatch
	}
	var n int64
	var last string
	err = tx.QueryRowContext(ctx, `SELECT count(*), coalesce((SELECT hash FROM events WHERE id<? ORDER BY id DESC LIMIT 1),'') FROM events WHERE id<?`,
		keepFrom.Int64, keepFrom.Int64).Scan(&n, &last)
	if err != nil || n == 0 {
		return 0, err
	}
	// The rows to remove must still be the ones that were written and signed. The cut comes from the
	// stored ts, so a changed row stops the job instead of being removed and signed off.
	if err := s.checkRowsToPrune(ctx, tx, keepFrom.Int64); err != nil {
		return 0, err
	}
	detail := fmt.Sprintf("removed %d events older than %d days, %s%s", n, s.cfg.EventsDays, retentionMarker, last)
	if err := s.appendEventTx(ctx, tx, event{Actor: "pratique", Action: "setting", Rule: "retention", Detail: detail}); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM events WHERE id<?`, keepFrom.Int64); err != nil {
		return 0, err
	}
	return n, tx.Commit()
}

// checkRowsToPrune recomputes the hash of each chained event below the cut, and checks its signature
// when this server signs.
func (s *Server) checkRowsToPrune(ctx context.Context, tx *database.Tx, keepFrom int64) error {
	rows, err := tx.QueryContext(ctx, `SELECT id, ts, actor, ip, eco, name, version, file, action, rule, detail, prev, hash, sig FROM events WHERE id<? ORDER BY id`, keepFrom)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id, ts int64
		var e event
		var prev, hash, sig sql.NullString
		if err := rows.Scan(&id, &ts, &e.Actor, &e.IP, &e.Eco, &e.Name, &e.Version, &e.File, &e.Action, &e.Rule, &e.Detail, &prev, &hash, &sig); err != nil {
			return err
		}
		if !hash.Valid {
			// A signing server must not sign off rows that it can't check. Without a key, these are
			// the events from before the chain.
			if s.cfg.AuditKey != nil {
				return fmt.Errorf("retention stopped: event %d has no hash, so it can't be checked", id)
			}
			continue
		}
		if chainHash(prev.String, ts, e) != hash.String {
			return fmt.Errorf("retention stopped: event %d doesn't match its hash, so the log was changed", id)
		}
		if s.cfg.AuditKey != nil {
			raw, err := base64.StdEncoding.DecodeString(sig.String)
			if err != nil || !ed25519.Verify(s.cfg.AuditKey.Public().(ed25519.PublicKey), []byte(hash.String), raw) {
				return fmt.Errorf("retention stopped: event %d has no valid signature, so the log was changed", id)
			}
		}
	}
	return rows.Err()
}

type chainReport struct {
	Legacy  int // events from before the chain existed, which can't be checked
	Chained int
	Signed  int
	Head    string
	Anchor  bool
	Base    string // where the chain starts after retention removed older events, or empty
}

// verifyChain walks the log in order and returns an error at the first problem. A public key
// requires every chained event to be signed. An anchor is a head published earlier, which must
// still be in the chain, and that's what catches the newest events being removed.
func verifyChain(ctx context.Context, db *database.DB, pub ed25519.PublicKey, anchor string) (chainReport, error) {
	var r chainReport
	rows, err := db.QueryContext(ctx, `SELECT id, ts, actor, ip, eco, name, version, file, action, rule, detail, prev, hash, sig FROM events ORDER BY id`)
	if err != nil {
		return r, err
	}
	defer rows.Close()
	last := ""
	baseRecorded := false
	for rows.Next() {
		var id, ts int64
		var e event
		var prev, hash, sig sql.NullString
		if err := rows.Scan(&id, &ts, &e.Actor, &e.IP, &e.Eco, &e.Name, &e.Version, &e.File, &e.Action, &e.Rule, &e.Detail, &prev, &hash, &sig); err != nil {
			return r, err
		}
		if !hash.Valid {
			if r.Chained > 0 {
				return r, fmt.Errorf("event %d has no hash, but follows chained events, so it was inserted later", id)
			}
			r.Legacy++
			continue
		}
		// After retention, the oldest kept event follows one that's gone. That's accepted here, and
		// only stands if a chained retention event below names that hash.
		if r.Chained == 0 && r.Legacy == 0 && last == "" && prev.String != "" {
			r.Base, last = prev.String, prev.String
		}
		if prev.String != last {
			return r, fmt.Errorf("event %d doesn't follow the event before it, so an event was removed, inserted or changed", id)
		}
		if got := chainHash(last, ts, e); got != hash.String {
			return r, fmt.Errorf("event %d was changed: its contents don't match its hash", id)
		}
		if sig.String != "" {
			raw, err := base64.StdEncoding.DecodeString(sig.String)
			if pub != nil && (err != nil || !ed25519.Verify(pub, []byte(hash.String), raw)) {
				return r, fmt.Errorf("event %d has an invalid signature", id)
			}
			r.Signed++
		} else if pub != nil {
			return r, fmt.Errorf("event %d isn't signed", id)
		}
		if anchor != "" && hash.String == anchor {
			r.Anchor = true
		}
		if r.Base != "" && e.Action == "setting" && e.Rule == "retention" && strings.HasSuffix(e.Detail, retentionMarker+r.Base) {
			baseRecorded = true
		}
		last = hash.String
		r.Chained++
	}
	if err := rows.Err(); err != nil {
		return r, err
	}
	if r.Base != "" && !baseRecorded {
		return r, errors.New("the oldest events were removed without a retention record, so the log was cut")
	}
	r.Head = last
	var head string
	if err := db.QueryRowContext(ctx, `SELECT hash FROM chain_head WHERE id=1`).Scan(&head); err != nil {
		return r, err
	}
	if head != last {
		return r, errors.New("the newest events were removed: the log ends before the recorded head")
	}
	if anchor != "" && !r.Anchor {
		return r, errors.New("the anchor isn't in the chain, so events were removed or the chain was rebuilt")
	}
	return r, nil
}

// publishAnchor sends the chain head to the alert webhook, outside this server's control, so that
// later truncation can be proven with verify-log --anchor.
func (s *Server) publishAnchor(ctx context.Context) error {
	if s.conf().WebhookURL == "" {
		return nil
	}
	var head string
	var count int64
	err := s.db.QueryRowContext(ctx, `SELECT (SELECT hash FROM chain_head WHERE id=1), (SELECT count(*) FROM events)`).Scan(&head, &count)
	if err != nil {
		return err
	}
	if head == "" {
		return nil
	}
	s.notify("Pratique audit anchor", fmt.Sprintf("%d events, head %s. Keep this to check the log later with: pratique verify-log --anchor %s", count, head, head))
	return nil
}

func runVerifyLog(args []string) error {
	fl := flag.NewFlagSet("verify-log", flag.ContinueOnError)
	pubText := fl.String("public-key", "", "public key from audit-keygen, to require valid signatures")
	anchor := fl.String("anchor", "", "a head published earlier, to detect removed events")
	allowLegacy := fl.Bool("allow-legacy", false, "accept events from before the chain existed, which can't be checked")
	if err := fl.Parse(args); err != nil {
		return err
	}
	var pub ed25519.PublicKey
	if *pubText != "" {
		raw, err := base64.StdEncoding.DecodeString(*pubText)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return errors.New("--public-key must be the public key from audit-keygen")
		}
		pub = raw
	}
	db, err := database.Open(os.Getenv("PRATIQUE_DATABASE_URL"), filepath.Join(env("PRATIQUE_DATA", "./data"), "pratique.db"))
	if err != nil {
		return err
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	r, err := verifyChain(ctx, db, pub, *anchor)
	if err != nil {
		return fmt.Errorf("the audit log failed verification after %d good events: %w", r.Chained, err)
	}
	// Unchained rows are read like any other by who-pulled and incident queries, so they're not a footnote.
	if r.Legacy > 0 && !*allowLegacy {
		return fmt.Errorf("%d events aren't protected by the chain. If this server ran before the chain existed, pass --allow-legacy. Otherwise someone added or cleared them", r.Legacy)
	}
	fmt.Printf("Audit log verified: %d chained events, %d signed, %d from before the chain.\nHead: %s\n", r.Chained, r.Signed, r.Legacy, r.Head)
	if r.Legacy > 0 {
		fmt.Printf("WARNING: %d events aren't protected by the chain, so they could have been added or changed.\n", r.Legacy)
	}
	if pub == nil {
		fmt.Println("Signatures weren't checked. Pass --public-key to require them.")
	}
	if *anchor == "" {
		fmt.Println("Removal of the newest events wasn't checked. Pass --anchor with a published head.")
	}
	if r.Base != "" {
		fmt.Printf("Older events were removed by PRATIQUE_EVENTS_DAYS, as a signed retention event records. The chain is checked from %s.\n", r.Base)
	}
	return nil
}
