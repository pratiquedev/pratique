package server

import (
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"slices"

	"github.com/pratiquedev/pratique/internal/lockfile"
)

// runLockcheck fails CI when a lockfile would fetch from anywhere but Pratique.
func runLockcheck(args []string) error {
	fl := flag.NewFlagSet("lockcheck", flag.ContinueOnError)
	registry := fl.String("registry", os.Getenv("PRATIQUE_PUBLIC_URL"), "Pratique's public URL")
	if err := fl.Parse(args); err != nil {
		return err
	}
	u, err := url.Parse(*registry)
	if err != nil || u.Host == "" {
		return errors.New("--registry must be Pratique's URL, such as https://pratique.example.com")
	}
	roots := fl.Args()
	if len(roots) == 0 {
		roots = []string{"."}
	}
	var findings []lockfile.Finding
	scanned := 0
	scan := func(p string) error {
		base := filepath.Base(p)
		if _, known := lockfile.Sources[base]; !known && !lockfile.IsRequirements(base) {
			return nil
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		got, err := lockfile.Scan(f, p, u.Host)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		scanned++
		findings = append(findings, got...)
		return nil
	}
	for _, root := range roots {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if p != root && slices.Contains(lockfile.SkipDirs, d.Name()) {
					return filepath.SkipDir
				}
				return nil
			}
			return scan(p)
		})
		if err != nil {
			return err
		}
	}
	for _, f := range findings {
		fmt.Printf("%s:%d: %s\n", f.File, f.Line, f.Source)
	}
	switch {
	case len(findings) > 0:
		return fmt.Errorf("%d source(s) bypass %s, across %d lockfile(s). Regenerate them with Pratique as the registry", len(findings), u.Host, scanned)
	case scanned == 0:
		return errors.New("no lockfiles found, so nothing was checked")
	}
	fmt.Printf("%d lockfile(s) checked. All sources use %s\n", scanned, u.Host)
	return nil
}
