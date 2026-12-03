package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRestorePutsABackupBack(t *testing.T) {
	if os.Getenv(testDatabaseEnv) != "" || os.Getenv(testS3Env) != "" {
		t.Skip("restore only handles SQLite and local disk; other backends use their own tools")
	}
	serverRunning = func() bool { return false }
	w := newWorld(t)
	w.addNPM("demo", "1.0.0", map[string]string{"1.0.0": oldTime})
	w.get("/npm/demo/-/demo-1.0.0.tgz")
	t.Setenv("PRATIQUE_DATA", w.s.cfg.DataDir)
	backup := filepath.Join(t.TempDir(), "backup")
	if err := runBackup([]string{backup}); err != nil {
		t.Fatal(err)
	}

	fresh := t.TempDir()
	t.Setenv("PRATIQUE_DATA", fresh)
	if err := runRestore([]string{backup}); err != nil {
		t.Fatal(err)
	}
	if err := runRestore([]string{backup}); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("restoring over a database needs --force: %v", err)
	}
	if err := runRestore([]string{"--force", backup}); err != nil {
		t.Fatal(err)
	}
	kept, _ := filepath.Glob(filepath.Join(fresh, "pratique.db.before-restore-*"))
	if len(kept) == 0 {
		t.Fatal("the replaced database should be kept")
	}
	cfg := w.s.cfg
	cfg.DataDir = fresh
	restored, err := newServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.db.Close()
	var sum string
	if err := restored.db.QueryRow(`SELECT sha256 FROM artifacts WHERE name='demo'`).Scan(&sum); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(fresh, "blobs")); err != nil {
		t.Fatal("blobs should be restored")
	}

	bad := t.TempDir()
	os.WriteFile(filepath.Join(bad, "pratique.db"), []byte("not a database"), 0o600)
	if err := runRestore([]string{"--force", bad}); err == nil {
		t.Fatal("a broken backup must be refused")
	}
	serverRunning = func() bool { return true }
	if err := runRestore([]string{"--force", backup}); err == nil || !strings.Contains(err.Error(), "stop it") {
		t.Fatalf("restore while running: %v", err)
	}
}

func TestTokenCommand(t *testing.T) {
	w := newWorld(t)
	ctx := t.Context()
	for _, bad := range [][]string{
		{"--bot"},
		{"--name", "ci"},
		{"--name", "ci", "--bot", "--owner", "a@example.com"},
		{"--name", "me", "--owner", "a@example.com", "--publish", "--days", "0"},
		{"--name", "ci", "--bot", "--team", "nope"},
	} {
		if err := w.s.cliCreateToken(ctx, bad); err == nil {
			t.Errorf("%v should be refused", bad)
		}
	}
	r, wr, _ := os.Pipe()
	stdout := os.Stdout
	os.Stdout = wr
	err := w.s.cliCreateToken(ctx, []string{"--name", "ci", "--bot", "--days", "30"})
	os.Stdout = stdout
	wr.Close()
	buf := make([]byte, 200)
	n, _ := r.Read(buf)
	tok := strings.TrimSpace(string(buf[:n]))
	if err != nil || !strings.HasPrefix(tok, "prq_") {
		t.Fatalf("create: %v %q", err, tok)
	}
	p, ok, err := w.s.lookupClientToken(ctx, tok)
	if err != nil || !ok || p.Actor != "bot:ci" {
		t.Fatalf("the new token should work as bot:ci: %v %v %+v", err, ok, p)
	}
}
