package archive

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func spool(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// A malicious archive controls every name, size and type in it.
// readArchive reads every file in an archive, the way a comparison does.
func readArchive(file, path string) ([]string, error) {
	var names []string
	err := Walk(file, path, func(name string, _ int64, r io.Reader) error {
		names = append(names, CleanEntryName(name))
		_, err := io.Copy(io.Discard, r)
		return err
	})
	return names, err
}

func TestHostileArchives(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, h := range []*tar.Header{
		{Name: "package/link", Linkname: "/etc/passwd", Typeflag: tar.TypeSymlink},
		{Name: "package/hard", Linkname: "package/index.js", Typeflag: tar.TypeLink},
		{Name: "package/dir/", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "package/dev", Typeflag: tar.TypeChar},
	} {
		tw.WriteHeader(h)
	}
	body := `eval(atob("x"))`
	tw.WriteHeader(&tar.Header{Name: "package/../../../../tmp/pratique-escape.js", Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
	tw.Write([]byte(body))
	tw.Close()
	gz.Close()
	got, err := readArchive("x.tgz", spool(t, "x.tgz", buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || strings.Contains(got[0], "..") {
		t.Fatalf("only the plain file counts, and its name is only a label: %+v", got)
	}
	if _, err := os.Stat("/tmp/pratique-escape.js"); err == nil {
		t.Fatal("an archive entry was written to disk")
	}

	// Too many entries stops the walk, instead of grinding through them.
	var many bytes.Buffer
	zw := zip.NewWriter(&many)
	for i := range MaxEntries + 1 {
		zw.Create(fmt.Sprintf("f%d.txt", i))
	}
	zw.Close()
	if _, err := readArchive("x.zip", spool(t, "x.zip", many.Bytes())); err == nil {
		t.Fatal("too many entries must be an error")
	}
	// A decompression bomb stops at the budget.
	var bomb bytes.Buffer
	zw = zip.NewWriter(&bomb)
	for i := range 3 {
		f, _ := zw.Create(fmt.Sprintf("bomb%d.txt", i))
		chunk := make([]byte, 1<<20)
		for range 256 {
			f.Write(chunk)
		}
	}
	zw.Close()
	seen := int64(0)
	err = Walk("x.zip", spool(t, "x.zip", bomb.Bytes()), func(_ string, _ int64, r io.Reader) error {
		b := make([]byte, 1<<16)
		for {
			n, err := r.Read(b)
			seen += int64(n)
			if err != nil {
				return nil
			}
		}
	})
	if err == nil || seen > MaxTotal {
		t.Fatalf("read %d bytes, err %v", seen, err)
	}
	// So does a tar entry, which costs its full size to skip even when nothing reads it.
	var tarBomb bytes.Buffer
	gz2, _ := gzip.NewWriterLevel(&tarBomb, gzip.BestSpeed)
	tw2 := tar.NewWriter(gz2)
	huge := int64(MaxTotal + 1)
	tw2.WriteHeader(&tar.Header{Name: "package/huge.bin", Mode: 0o644, Size: huge, Typeflag: tar.TypeReg})
	chunk := make([]byte, 1<<20)
	for left := huge; left > 0; left -= int64(len(chunk)) {
		tw2.Write(chunk[:min(int64(len(chunk)), left)])
	}
	tw2.Close()
	gz2.Close()
	start := time.Now()
	if _, err := readArchive("x.tgz", spool(t, "x.tgz", tarBomb.Bytes())); !errors.Is(err, ErrSkipped) {
		t.Fatalf("tar bomb: %v", err)
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatalf("a tar bomb must be rejected from its header, and took %s", time.Since(start))
	}
	for _, bad := range []string{"x.tgz", "x.zip", "x.rpm"} {
		if _, err := readArchive(bad, spool(t, bad, []byte("garbage"))); err == nil {
			t.Errorf("%s: garbage must be an error", bad)
		}
	}
}

func TestHugeEntryNamesMakeAnArchiveUnreadable(t *testing.T) {
	body := rawTgz(t, func(tw *tar.Writer) {
		if err := tw.WriteHeader(&tar.Header{Name: "package/" + strings.Repeat("A", MaxEntryName+1), Mode: 0o644, Typeflag: tar.TypeReg, Format: tar.FormatPAX}); err != nil {
			t.Fatal(err)
		}
	})
	if _, err := readArchive("x.tgz", spool(t, "x.tgz", body)); !errors.Is(err, ErrSkipped) {
		t.Fatalf("got %v", err)
	}
}

func TestContiguousEntriesCountTowardsTheSizeLimit(t *testing.T) {
	size := int64(MaxTotal + 1<<20)
	zeros := make([]byte, 1<<20)
	body := rawTgz(t, func(tw *tar.Writer) {
		if err := tw.WriteHeader(&tar.Header{Name: "package/x", Mode: 0o644, Size: size, Typeflag: tar.TypeCont, Format: tar.FormatGNU}); err != nil {
			t.Fatal(err)
		}
		for range size >> 20 {
			tw.Write(zeros)
		}
	})
	if _, err := readArchive("x.tgz", spool(t, "x.tgz", body)); !errors.Is(err, ErrSkipped) {
		t.Fatalf("got %v", err)
	}
}

func rawTgz(t *testing.T, write func(*tar.Writer)) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	write(tw)
	tw.Close()
	gz.Close()
	return buf.Bytes()
}
