package server

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/pratiquedev/pratique/internal/database"
)

// runRestore puts a backup made by runBackup back into PRATIQUE_DATA. The server must be stopped,
// because it keeps the database open. The data it replaces is kept beside it, not deleted.
func runRestore(args []string) error {
	fl := flag.NewFlagSet("restore", flag.ContinueOnError)
	force := fl.Bool("force", false, "replace an existing database; it is kept as pratique.db.before-restore-TIME")
	if err := fl.Parse(args); err != nil {
		return err
	}
	if fl.NArg() != 1 {
		return errors.New("usage: pratique restore [--force] DIR")
	}
	if os.Getenv("PRATIQUE_DATABASE_URL") != "" {
		return errors.New("this server uses Postgres, so restore with pg_restore. See docs/OPERATIONS.md")
	}
	if serverRunning() {
		return errors.New("Pratique is running on PRATIQUE_LISTEN; stop it before you restore")
	}
	src, dst := fl.Arg(0), env("PRATIQUE_DATA", "./data")
	backup := filepath.Join(src, "pratique.db")
	if err := checkSQLite(backup); err != nil {
		return fmt.Errorf("%s isn't a usable backup: %w", backup, err)
	}
	target := filepath.Join(dst, "pratique.db")
	if _, err := os.Stat(target); err == nil {
		if !*force {
			return fmt.Errorf("%s already has a database; pass --force to replace it (the current one is kept)", dst)
		}
		stamp := time.Now().UTC().Format("20060102T150405Z")
		for _, suffix := range []string{"", "-wal", "-shm"} {
			if err := os.Rename(target+suffix, target+".before-restore-"+stamp+suffix); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
		fmt.Printf("Kept the current database as %s\n", target+".before-restore-"+stamp)
	}
	if err := copyFile(backup, target); err != nil {
		return fmt.Errorf("copying database: %w", err)
	}
	// The secrets saved in the UI were encrypted with the backup's key, so it replaces the one here.
	if key := filepath.Join(src, secretsKeyFile); fileExists(key) {
		here := filepath.Join(dst, secretsKeyFile)
		if fileExists(here) {
			if err := os.Rename(here, here+".before-restore-"+time.Now().UTC().Format("20060102T150405Z")); err != nil {
				return err
			}
		}
		if err := copyFile(key, here); err != nil {
			return fmt.Errorf("copying the secrets key: %w", err)
		}
	}
	n, err := copyNewBlobs(filepath.Join(src, "blobs"), filepath.Join(dst, "blobs"))
	if err != nil {
		return fmt.Errorf("copying blobs: %w", err)
	}
	fmt.Printf("Restored the database and %d files to %s. Start Pratique to use them.\n", n, dst)
	return nil
}

func checkSQLite(path string) error {
	if _, err := os.Stat(path); err != nil {
		return err
	}
	db, err := database.OpenSQLite(path)
	if err != nil {
		return err
	}
	defer db.Close()
	var res string
	if err := db.QueryRow(`PRAGMA integrity_check`).Scan(&res); err != nil {
		return err
	}
	if res != "ok" {
		return errors.New(res)
	}
	return nil
}

// copyNewBlobs copies files missing from dst. Blobs are immutable, so existing ones are left alone.
func copyNewBlobs(src, dst string) (int, error) {
	copied := 0
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasPrefix(d.Name(), "incoming-") || strings.HasPrefix(d.Name(), "ready-") {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if _, err := os.Stat(target); err == nil {
			return nil
		}
		if err := copyFile(p, target); err != nil {
			return err
		}
		copied++
		return nil
	})
	if os.IsNotExist(err) {
		err = nil
	}
	return copied, err
}

// serverRunning reports whether something answers on the configured listen address.
var serverRunning = func() bool {
	addr := env("PRATIQUE_LISTEN", "127.0.0.1:8484")
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	c, err := net.DialTimeout("tcp", net.JoinHostPort(host, port), time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

// runToken manages access tokens from the server's shell, for setup scripts and automation.
func runToken(configPath string, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: pratique token create|list|revoke")
	}
	managed, err := loadConfigFile(configPath)
	if err != nil {
		return err
	}
	cfg, err := configFromEnv()
	if err != nil {
		return err
	}
	cfg.Managed = managed
	s, err := newServer(cfg)
	if err != nil {
		return err
	}
	defer s.db.Close()
	ctx := context.Background()
	switch args[0] {
	case "create":
		return s.cliCreateToken(ctx, args[1:])
	case "list":
		return s.cliListTokens(ctx)
	case "revoke":
		if len(args) != 2 {
			return errors.New("usage: pratique token revoke ID")
		}
		id, err := strconv.ParseInt(args[1], 10, 64)
		if err != nil {
			return fmt.Errorf("%q isn't a token ID; pratique token list shows them", args[1])
		}
		var name string
		if err := s.db.QueryRowContext(ctx, `DELETE FROM tokens WHERE id=? RETURNING name`, id).Scan(&name); err != nil {
			return fmt.Errorf("no token with ID %d", id)
		}
		s.logEvent(ctx, event{Actor: "cli", Action: "token", Rule: "revoked", Detail: fmt.Sprintf("revoked token %q from the command line", name)})
		fmt.Fprintf(os.Stderr, "Revoked token %q\n", name)
		return nil
	}
	return fmt.Errorf("unknown token command %q; use create, list or revoke", args[0])
}

func (s *Server) cliCreateToken(ctx context.Context, args []string) error {
	fl := flag.NewFlagSet("token create", flag.ContinueOnError)
	name := fl.String("name", "", "what the token is for, such as ci; shown in the audit log")
	bot := fl.Bool("bot", false, "a token for a CI system or service: records name it, not a person")
	owner := fl.String("owner", "", "the person's email, for a personal token")
	publish := fl.Bool("publish", false, "allow publishing private packages")
	team := fl.String("team", "", "the team whose policy applies")
	days := fl.Int("days", 90, "days until it expires; 0 never expires")
	if err := fl.Parse(args); err != nil {
		return err
	}
	*name = strings.TrimSpace(*name)
	switch {
	case *name == "" || len(*name) > 60:
		return errors.New("--name is required, up to 60 characters")
	case *bot == (*owner != ""):
		return errors.New("give either --bot or --owner EMAIL")
	case *days < 0 || *days > 365:
		return errors.New("--days must be from 0 to 365")
	case *publish && !*bot && (*days == 0 || *days > maxPublishTokenDays):
		return fmt.Errorf("a personal token with publish access must expire within %d days", maxPublishTokenDays)
	}
	if *team != "" {
		t, err := s.loadTeam(ctx, *team)
		if err != nil {
			return err
		}
		if t == nil {
			return fmt.Errorf("there's no team called %q", *team)
		}
	}
	creator := *owner
	if *bot {
		creator = "cli"
	}
	plain, err := s.createToken(ctx, creator, *name, tokenOptions{Publish: *publish, Bot: *bot, Team: *team}, time.Duration(*days)*24*time.Hour)
	if err != nil {
		return err
	}
	s.logEvent(ctx, event{Actor: "cli", Action: "token", Rule: "created", Detail: fmt.Sprintf("created token %q from the command line (publish access: %t, bot: %t)", *name, *publish, *bot)})
	// Only the token goes to standard output, so a script can capture it.
	fmt.Println(plain)
	return nil
}

func (s *Server) cliListTokens(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, owner, publish, bot, triage, coalesce(last_used,0), coalesce(expires_at,0) FROM tokens ORDER BY id`)
	if err != nil {
		return err
	}
	defer rows.Close()
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tNAME\tOWNER\tKIND\tACCESS\tEXPIRES\tLAST USED")
	for rows.Next() {
		var id, used, exp int64
		var name, owner string
		var publish, bot, triage bool
		if err := rows.Scan(&id, &name, &owner, &publish, &bot, &triage, &used, &exp); err != nil {
			return err
		}
		kind, access := "person", "read"
		switch {
		case triage:
			kind, access = "ai-agent", "triage"
		case bot:
			kind = "bot"
		}
		if publish {
			access = "read+publish"
		}
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%s\t%s\n", id, name, owner, kind, access, dateOr(exp, "never"), dateOr(used, "never"))
	}
	if err := rows.Err(); err != nil {
		return err
	}
	return tw.Flush()
}

func dateOr(unix int64, none string) string {
	if unix == 0 {
		return none
	}
	return time.Unix(unix, 0).UTC().Format("2006-01-02")
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
