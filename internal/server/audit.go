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
	"time"

	"github.com/justpolidor/pratique/internal/database"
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
	ctx = context.WithoutCancel(ctx)
	if err := s.appendEvent(ctx, e); err != nil {
		slog.Error("audit log write failed", "err", err, "action", e.Action, "name", e.Name)
	}
}

func (s *Server) appendEvent(ctx context.Context, e event) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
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
	_, err = tx.ExecContext(ctx,
		`INSERT INTO events (ts, actor, ip, eco, name, version, file, action, rule, detail, prev, hash, sig) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		ts, e.Actor, e.IP, e.Eco, e.Name, e.Version, e.File, e.Action, e.Rule, e.Detail, prev, hash, sig)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE chain_head SET hash=? WHERE id=1`, hash); err != nil {
		return err
	}
	return tx.Commit()
}

type chainReport struct {
	Legacy  int // events from before the chain existed, which can't be checked
	Chained int
	Signed  int
	Head    string
	Anchor  bool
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
		last = hash.String
		r.Chained++
	}
	if err := rows.Err(); err != nil {
		return r, err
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
	if s.cfg.WebhookURL == "" {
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
	return nil
}
