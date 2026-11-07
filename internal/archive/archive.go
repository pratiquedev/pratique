// Package archive reads the files inside a package archive without running or unpacking it.
package archive

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
)

// Reading a package never runs it or writes its files out. Everything an archive claims is untrusted,
// so paths are only labels, anything but a plain file is skipped, nested archives aren't opened, and
// these limits apply to every read.
const (
	MaxBytes     = 256 << 20 // larger archives can't be compared
	MaxEntries   = 20000
	MaxTotal     = 512 << 20 // uncompressed bytes read from one archive, across all entries
	MaxEntryName = 4096      // a longer entry name makes the archive unreadable
)

// Walk calls visit for each plain file. It reads from a local spool file, so zip's random
// access doesn't need a whole package in memory, and nothing inside the archive is written out.
func Walk(file, spool string, visit func(name string, size int64, r io.Reader) error) error {
	lower := strings.ToLower(file)
	budget := int64(MaxTotal)
	entries := 0
	check := func(name string) error {
		entries++
		if entries > MaxEntries {
			return fmt.Errorf("%w: too many files in the archive", ErrSkipped)
		}
		// Names are kept for the whole walk, and a small archive can hold thousands of huge ones.
		if len(name) > MaxEntryName {
			return fmt.Errorf("%w: an entry name is too long", ErrOdd)
		}
		if budget <= 0 {
			return fmt.Errorf("%w: the archive is too large once uncompressed", ErrSkipped)
		}
		return nil
	}
	switch {
	case strings.HasSuffix(lower, ".tgz") || strings.HasSuffix(lower, ".tar.gz"):
		f, err := os.Open(spool)
		if err != nil {
			return err
		}
		defer f.Close()
		gz, err := gzip.NewReader(f)
		if err != nil {
			return fmt.Errorf("not a gzip archive: %w", err)
		}
		defer gz.Close()
		tr := tar.NewReader(gz)
		for {
			hdr, err := tr.Next()
			if errors.Is(err, io.EOF) {
				return nil
			}
			if err != nil {
				return err
			}
			if err := check(hdr.Name); err != nil {
				return err
			}
			// Everything else is treated as a file, because that's what unpackers do with types such as
			// contiguous files, so an unusual type can't hide content from inspection.
			switch hdr.Typeflag {
			case tar.TypeDir, tar.TypeSymlink, tar.TypeLink, tar.TypeChar, tar.TypeBlock, tar.TypeFifo, tar.TypeXGlobalHeader:
				continue
			}
			// Skipping an entry still decompresses it, so its whole size counts, read or not.
			if hdr.Size > budget {
				return fmt.Errorf("%w: the archive is too large once uncompressed", ErrSkipped)
			}
			budget -= hdr.Size
			if err := visit(hdr.Name, hdr.Size, tr); err != nil {
				return err
			}
		}
	case strings.HasSuffix(lower, ".zip") || strings.HasSuffix(lower, ".whl") || strings.HasSuffix(lower, ".egg"):
		zr, err := zip.OpenReader(spool)
		if err != nil {
			return fmt.Errorf("not a zip archive: %w", err)
		}
		defer zr.Close()
		for _, f := range zr.File {
			// Mode bits aren't a reason to skip: installers extract these entries as ordinary files.
			if strings.HasSuffix(f.Name, "/") {
				continue
			}
			if err := check(f.Name); err != nil {
				return err
			}
			rc, err := f.Open()
			if err != nil {
				// Python can read compression Go can't, so skipping just this entry could hide its code.
				return fmt.Errorf("%w: an entry can't be read", ErrOdd)
			}
			lr := &io.LimitedReader{R: rc, N: budget}
			err = visit(f.Name, int64(f.UncompressedSize64), lr)
			rc.Close()
			if err != nil {
				return err
			}
			budget = lr.N
		}
		return nil
	}
	return ErrUnsupported
}

var ErrUnsupported = errors.New("unsupported archive format")

// StripTopFolder removes the wrapping folder most archives have (package/, owner-repo-hash/,
// name-1.0/), so paths line up between releases. It only strips when every file shares it.
func StripTopFolder(paths []string) string {
	top := ""
	for _, p := range paths {
		i := strings.Index(p, "/")
		if i <= 0 {
			return ""
		}
		if top == "" {
			top = p[:i+1]
		} else if !strings.HasPrefix(p, top) {
			return ""
		}
	}
	return top
}

// CleanEntryName only tidies a label. Entry names are never used as filesystem paths.
func CleanEntryName(name string) string {
	name = strings.ToValidUTF8(strings.ReplaceAll(name, "\x00", ""), "?")
	return strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(name, "\\", "/")), "/")
}

var (
	ErrSkipped = errors.New("too large to inspect")
	ErrOdd     = fmt.Errorf("%w: unusual archive", ErrSkipped)
)
