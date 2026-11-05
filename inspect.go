package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"golang.org/x/mod/semver"
)

// Release inspection reads what's inside a package without ever running it or writing its files
// out. Everything an archive claims is untrusted, so paths are only labels, anything but a plain
// file is skipped, nested archives aren't opened, and these limits apply to every read.
const (
	maxInspectArchive = 256 << 20 // larger archives are skipped, so they stay uninspected
	maxInspectEntries = 20000
	maxInspectTotal   = 512 << 20 // uncompressed bytes read from one archive, across all entries
	maxInspectFile    = 2 << 20   // bytes of each file that are scanned
	maxEntryName      = 4096      // a longer entry name makes the archive uninspectable
	maxSnippet        = 160
	inspectBatch      = 40
	inspectBudget     = 25 * time.Second // of each run, so the next one isn't left waiting
	// inspectUrgent sorts ahead of ordinary downloads. queued_at only ever orders the queue.
	inspectUrgent   = 365 * 24 * time.Hour
	inspectAttempts = 3
	inspectEvery    = 30 * time.Second
)

type finding struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"` // high or moderate
	Path     string `json:"path"`
	Line     int    `json:"line,omitempty"`
	Snippet  string `json:"snippet,omitempty"`
}

var inspectRuleText = map[string]string{
	"decode-exec":     "Runs code it decodes at runtime",
	"pipe-shell":      "Downloads code and pipes it to a shell",
	"exfil-host":      "Contacts a host used to collect stolen data",
	"python-autorun":  "Python .pth file runs code at every interpreter start",
	"install-network": "Install script runs a downloader or inline code",
	"env-harvest":     "Collects environment variables and has network access",
	"secret-files":    "Reads credential files",
	"obfuscated":      "Heavily obfuscated code",
	"encoded-blob":    "Very long encoded data",
	"native-binary":   "Contains a compiled executable",
	"setup-cmdclass":  "setup.py overrides install commands",
}

func inspectRuleLabel(rule string) string {
	if t, ok := inspectRuleText[rule]; ok {
		return t
	}
	return rule
}

// sharpRules count even when the previous release had them, but only for packages without a long
// history, so a young malicious package can't hide its second release behind its first. In an
// established package, code that's been there for a while is usually a feature: Monolog has a
// Telegram handler, for example. There, what matters is what a release changes, which still catches
// a hijacked release.
var sharpRules = map[string]bool{"decode-exec": true, "pipe-shell": true, "exfil-host": true, "python-autorun": true}

var inspectPatterns = []struct {
	rule, severity string
	re             *regexp.Regexp
	exts           map[string]bool // nil means every text file with code
}{
	{"decode-exec", "high", regexp.MustCompile(`\beval\s*\(\s*(atob|Buffer\.from|unescape|String\.fromCharCode|decodeURIComponent)\s*\(|\bnew Function\s*\(\s*(atob|Buffer\.from)\s*\(`), jsExts},
	{"decode-exec", "high", regexp.MustCompile(`\bexec\s*\(\s*(base64\.|zlib\.|marshal\.|codecs\.|bytes\.fromhex|__import__\(['"](base64|zlib|marshal))`), pyExts},
	{"decode-exec", "high", regexp.MustCompile(`\beval\s*\(\s*(base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13)\s*\(`), phpExts},
	{"pipe-shell", "high", regexp.MustCompile(`\b(curl|wget)\b[^|;&\n]{0,200}\|\s*(sudo\s+)?(ba|z|da)?sh\b|(?i:\b(iex|invoke-expression)\s*\(*\s*(iwr\b|irm\b|invoke-webrequest|invoke-restmethod|new-object\b[^)\n]{0,80}\)\s*\.\s*downloadstring)|\b(iwr|irm|invoke-webrequest|invoke-restmethod)\b[^|\n]{0,200}\|\s*(iex|invoke-expression)\b)`), nil},
	{"exfil-host", "high", regexp.MustCompile(`(?i)\b(webhook\.site|oastify\.com|burpcollaborator\.net|interact\.sh|pipedream\.net|requestbin\.(com|net)|oast\.(fun|me|live|pro|site|online)|discord(app)?\.com/api/webhooks|api\.telegram\.org/bot)\b`), nil},
	{"secret-files", "moderate", regexp.MustCompile(`\.aws/credentials|\.ssh/id_(rsa|ed25519|ecdsa)|\.git-credentials|\.docker/config\.json|\.kube/config|\.pypirc|['"/+]\.npmrc\b`), nil},
	{"setup-cmdclass", "moderate", regexp.MustCompile(`\bcmdclass\s*=\s*\{[^}]*['"](install|develop|egg_info)['"]`), map[string]bool{".py": true}},
}

var (
	jsExts  = map[string]bool{".js": true, ".cjs": true, ".mjs": true, ".ts": true, ".jsx": true, ".tsx": true}
	pyExts  = map[string]bool{".py": true, ".pyi": true}
	phpExts = map[string]bool{".php": true, ".phtml": true, ".inc": true}
	// Prose and data files mention these things without doing them.
	scannedExts = map[string]bool{
		".js": true, ".cjs": true, ".mjs": true, ".ts": true, ".jsx": true, ".tsx": true, ".py": true, ".pyi": true,
		".php": true, ".phtml": true, ".inc": true, ".sh": true, ".bash": true, ".zsh": true, ".ps1": true, ".bat": true, ".cmd": true,
	}
	obfuscatedID = regexp.MustCompile(`\b_0x[0-9a-fA-F]{4,6}\b`)
	// The whole environment, not one variable: passed as a value, spread, or looped over.
	envHarvest  = regexp.MustCompile(`\bprocess\.env\s*[,})\]]|:\s*process\.env\b\s*[,}]|\.\.\.\s*process\.env\b|Object\.(entries|keys|values)\(\s*process\.env\s*\)|\bdict\(\s*os\.environ\s*\)|os\.environ\.(items|copy)\(\)|\bjson\.dumps\(\s*(dict\()?os\.environ|\$_ENV\b.{0,40}(json_encode|serialize)|(json_encode|serialize)\(\s*\$_(ENV|SERVER)\b`)
	networkCall = regexp.MustCompile(`\bfetch\s*\(|\bhttps?\.(request|get)\s*\(|\brequests\.(post|put|get)\s*\(|\burllib\.request\b|\bhttp\.client\b|\bXMLHttpRequest\b`)
	installBad  = regexp.MustCompile(`\b(curl|wget|powershell|pwsh)\b|\bnode\s+-e\b|\bpython3?\s+-c\b|\bbash\s+-c\b|\bsh\s+-c\b`)
)

// walkArchive calls visit for each plain file. It reads from a local spool file, so zip's random
// access doesn't need a whole package in memory, and nothing inside the archive is written out.
func walkArchive(file, spool string, visit func(name string, size int64, r io.Reader) error) error {
	lower := strings.ToLower(file)
	budget := int64(maxInspectTotal)
	entries := 0
	check := func(name string) error {
		entries++
		if entries > maxInspectEntries {
			return fmt.Errorf("%w: too many files in the archive", errInspectSkipped)
		}
		// Names are kept for the whole walk, and a small archive can hold thousands of huge ones.
		if len(name) > maxEntryName {
			return fmt.Errorf("%w: an entry name is too long", errInspectOdd)
		}
		if budget <= 0 {
			return fmt.Errorf("%w: the archive is too large once uncompressed", errInspectSkipped)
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
				return fmt.Errorf("%w: the archive is too large once uncompressed", errInspectSkipped)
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
				return fmt.Errorf("%w: an entry can't be read", errInspectOdd)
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
	return errUnsupportedArchive
}

var errUnsupportedArchive = errors.New("unsupported archive format")

// stripTopFolder removes the wrapping folder most archives have (package/, owner-repo-hash/,
// name-1.0/), so paths line up between releases. It only strips when every file shares it.
func stripTopFolder(paths []string) string {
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

// cleanEntryName only tidies a label. Entry names are never used as filesystem paths.
func cleanEntryName(name string) string {
	name = strings.ToValidUTF8(strings.ReplaceAll(name, "\x00", ""), "?")
	return strings.TrimPrefix(path.Clean("/"+strings.ReplaceAll(name, "\\", "/")), "/")
}

func snippetOf(line []byte) string {
	s := strings.ToValidUTF8(string(bytes.TrimSpace(line)), "?")
	if len(s) > maxSnippet {
		s = strings.ToValidUTF8(s[:maxSnippet], "") + "..."
	}
	return s
}

func isExecutableMagic(head []byte) bool {
	for _, magic := range [][]byte{{0x7f, 'E', 'L', 'F'}, {'M', 'Z'}, {0xcf, 0xfa, 0xed, 0xfe}, {0xce, 0xfa, 0xed, 0xfe}, {0xca, 0xfe, 0xba, 0xbe}} {
		if bytes.HasPrefix(head, magic) {
			return true
		}
	}
	return false
}

// scanFile looks at one file's first maxInspectFile bytes. These are heuristics: a clean result
// doesn't mean a package is safe, and a hit means someone should look, not that it's malware.
func scanFile(name string, data []byte) []finding {
	var out []finding
	ext := strings.ToLower(path.Ext(name))
	base := path.Base(name)
	if isExecutableMagic(data) {
		out = append(out, finding{Rule: "native-binary", Severity: "moderate", Path: name})
	}
	if ext == ".pth" && bytes.Contains(data, []byte("import ")) {
		out = append(out, finding{Rule: "python-autorun", Severity: "high", Path: name, Snippet: snippetOf(data)})
	}
	if name == "package.json" {
		var m struct {
			Scripts map[string]string `json:"scripts"`
		}
		if json.Unmarshal(data, &m) == nil {
			for _, phase := range []string{"preinstall", "install", "postinstall"} {
				if c := m.Scripts[phase]; c != "" && installBad.MatchString(c) {
					out = append(out, finding{Rule: "install-network", Severity: "high", Path: name, Snippet: snippetOf([]byte(phase + ": " + c))})
				}
			}
		}
	}
	if !scannedExts[ext] || strings.HasSuffix(base, ".map") || bytes.IndexByte(data[:min(len(data), 8000)], 0) >= 0 {
		return out
	}
	seen := map[string]bool{}
	add := func(rule, severity string, line int, text []byte) {
		if !seen[rule] { // one per rule per file is enough to send someone to look
			seen[rule] = true
			out = append(out, finding{Rule: rule, Severity: severity, Path: name, Line: line, Snippet: snippetOf(text)})
		}
	}
	lineNo := 0
	for rest := data; len(rest) > 0; {
		lineNo++
		line := rest
		if i := bytes.IndexByte(rest, '\n'); i >= 0 {
			line, rest = rest[:i], rest[i+1:]
		} else {
			rest = nil
		}
		for _, p := range inspectPatterns {
			if p.exts != nil && !p.exts[ext] {
				continue
			}
			if loc := p.re.FindIndex(line); loc != nil {
				add(p.rule, p.severity, lineNo, around(line, loc))
			}
		}
		if at := encodedRun(line); at >= 0 && !bytes.Contains(line, []byte("sourceMappingURL")) {
			add("encoded-blob", "moderate", lineNo, line[at:at+60])
		}
	}
	if ids := obfuscatedID.FindAll(data, 31); len(ids) > 30 {
		add("obfuscated", "moderate", 0, ids[0])
	}
	if loc := envHarvest.FindIndex(data); loc != nil && networkCall.Match(data) {
		add("env-harvest", "moderate", 1+bytes.Count(data[:loc[0]], []byte("\n")), around(data, loc))
	}
	return out
}

// encodedRun finds an unbroken run of base64 characters long enough to be a hidden payload. It's a
// loop because Go's regular expressions can't count this high.
func encodedRun(line []byte) int {
	const minRun = 8000
	if len(line) < minRun {
		return -1
	}
	run := 0
	for i, c := range line {
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' {
			run++
			if run >= minRun {
				return i + 1 - run
			}
		} else {
			run = 0
		}
	}
	return -1
}

// around shows a match with a little context, even when it's in the middle of a minified line.
func around(line []byte, loc []int) []byte {
	start, end := max(loc[0]-40, 0), min(loc[1]+40, len(line))
	return line[start:end]
}

// scanArchiveRooted runs a first pass to find the wrapping folder, so package.json is recognized and
// paths are comparable between releases.
func scanArchiveRooted(file, spool string) ([]finding, error) {
	var names []string
	if err := walkArchive(file, spool, func(name string, _ int64, _ io.Reader) error {
		names = append(names, cleanEntryName(name))
		return nil
	}); err != nil {
		return nil, err
	}
	top := stripTopFolder(names)
	var out []finding
	buf := make([]byte, maxInspectFile)
	err := walkArchive(file, spool, func(name string, _ int64, r io.Reader) error {
		name = strings.TrimPrefix(cleanEntryName(name), top)
		n, err := io.ReadFull(r, buf)
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return err
		}
		if n > 0 {
			out = append(out, scanFile(name, buf[:n])...)
		}
		return nil
	})
	return out, err
}

// --- Queue

// isPrerelease is deliberately simple. Prereleases of busy packages arrive daily and are rarely
// installed, so they're only inspected when someone asks.
func isPrerelease(eco, version string) bool {
	if eco == "npm" {
		return semver.Prerelease("v"+version) != ""
	}
	return preVersion.MatchString(strings.ToLower(version))
}

var preVersion = regexp.MustCompile(`(a|b|rc|alpha|beta|dev|pre|preview)[._-]?[0-9]*(\+.*)?$|-(alpha|beta|rc|dev|pre)`)

// enqueueInspections asks for releases to be inspected. It's cheap enough for request paths, since
// a release already queued or inspected is left alone.
func (s *Server) enqueueInspections(ctx context.Context, eco, name string, versions []string) {
	s.enqueueAt(ctx, eco, name, versions, s.now())
}

// enqueueUrgent is for releases someone is waiting on: held ones, and those with a pending request.
// A busy day of ordinary downloads mustn't delay them. A release already queued moves up.
func (s *Server) enqueueUrgent(ctx context.Context, eco, name string, versions []string) {
	s.enqueueAt(ctx, eco, name, versions, s.now().Add(-inspectUrgent))
}

func (s *Server) enqueueAt(ctx context.Context, eco, name string, versions []string, at time.Time) {
	for _, v := range versions {
		_, err := s.db.ExecContext(ctx, `INSERT INTO inspections (eco, name, version, status, findings, new_findings, attempts, queued_at)
			VALUES (?,?,?,'queued','[]','[]',0,?)
			ON CONFLICT (eco, name, version) DO UPDATE SET queued_at=excluded.queued_at
			WHERE inspections.status='queued' AND inspections.queued_at>excluded.queued_at`, eco, name, v, at.Unix())
		if err != nil {
			slog.Warn("could not queue an inspection", "name", name, "version", v, "err", err)
		}
	}
}

// enqueueHeld queues the newest stable held releases, which is what makes quarantine useful: the
// time a release waits is spent looking at it.
func (s *Server) enqueueHeld(ctx context.Context, eco, name string, held map[string]time.Time) {
	var stable []string
	for v := range held {
		if !isPrerelease(eco, v) {
			stable = append(stable, v)
		}
	}
	sort.Slice(stable, func(i, j int) bool { return held[stable[i]].After(held[stable[j]]) })
	if len(stable) > 3 {
		stable = stable[:3]
	}
	s.enqueueUrgent(ctx, eco, name, stable)
}

// runInspections drains a batch of the queue. It goes around policy on purpose: inspecting a held
// release means downloading it, and it's never offered to a client because of that.
func (s *Server) runInspections(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `SELECT eco, name, version, attempts FROM inspections WHERE status='queued' ORDER BY queued_at LIMIT ?`, inspectBatch)
	if err != nil {
		return err
	}
	type item struct {
		eco, name, version string
		attempts           int
	}
	var batch []item
	for rows.Next() {
		var it item
		if err := rows.Scan(&it.eco, &it.name, &it.version, &it.attempts); err != nil {
			rows.Close()
			return err
		}
		batch = append(batch, it)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	deadline := time.Now().Add(inspectBudget)
	for _, it := range batch {
		if time.Now().After(deadline) {
			break
		}
		// Counted before the work, so a release that takes the whole process down can't do it forever.
		if it.attempts >= inspectAttempts {
			if _, err := s.db.ExecContext(ctx, `UPDATE inspections SET status='failed', error=? WHERE eco=? AND name=? AND version=?`,
				"the inspection never finished", it.eco, it.name, it.version); err != nil {
				return err
			}
			continue
		}
		if _, err := s.db.ExecContext(ctx, `UPDATE inspections SET attempts=attempts+1 WHERE eco=? AND name=? AND version=?`, it.eco, it.name, it.version); err != nil {
			return err
		}
		if err := s.inspectRelease(ctx, it.eco, it.name, it.version); err != nil {
			if ctx.Err() != nil {
				// A shutdown isn't this release's fault, so it doesn't use up an attempt.
				_, _ = s.db.ExecContext(context.WithoutCancel(ctx), `UPDATE inspections SET attempts=attempts-1 WHERE eco=? AND name=? AND version=?`, it.eco, it.name, it.version)
				return ctx.Err()
			}
			slog.Warn("inspection failed", "eco", it.eco, "name", it.name, "version", it.version, "err", err)
			_, dbErr := s.db.ExecContext(ctx, `UPDATE inspections SET status=CASE WHEN attempts>=? THEN 'failed' ELSE status END, error=? WHERE eco=? AND name=? AND version=?`,
				inspectAttempts, publicInspectError(err), it.eco, it.name, it.version)
			if dbErr != nil {
				return dbErr
			}
		}
	}
	return nil
}

func publicInspectError(err error) string {
	if errors.Is(err, errReportedMalware) {
		return "this release is reported as malware, so it wasn't downloaded"
	}
	if errors.Is(err, errInspectOdd) {
		return "the package has entries that can't be read here, so it wasn't inspected"
	}
	if errors.Is(err, errInspectSkipped) {
		return "the package is too large to inspect"
	}
	return "the package could not be read"
}

var (
	errInspectSkipped = errors.New("too large to inspect")
	errInspectOdd     = fmt.Errorf("%w: unusual archive", errInspectSkipped)
)

// errReportedMalware stops inspection fetching a version a threat feed has reported. Reading it could
// tell us nothing we don't already know, and known malware shouldn't be pulled onto this server.
var errReportedMalware = errors.New("reported as malware, so it isn't downloaded")

// reportedMalware returns the check every inspection download goes through. It covers OSV and custom
// feeds. When threat data is unavailable it returns an error, so nothing is fetched on a guess.
func (s *Server) reportedMalware(ctx context.Context, eco, name string) (func(string) string, error) {
	mal, err := s.malware(ctx, eco, name, false)
	if err != nil {
		return nil, err
	}
	custom, err := s.customFeedEntries(ctx, eco, name)
	if err != nil {
		return nil, err
	}
	all := append(slices.Clip(mal), custom...)
	return func(version string) string {
		for _, m := range all {
			if m.matches(version) {
				return m.ID
			}
		}
		return ""
	}, nil
}

// inspectRelease scans a release and compares it with the newest stable release published before
// it. Most heuristics only count when they're new, because what changed is what matters.
func (s *Server) inspectRelease(ctx context.Context, eco, name, version string) error {
	versions, err := s.packageVersions(ctx, eco, name)
	if err != nil {
		return err
	}
	target, ok := versions[version]
	if !ok {
		return fmt.Errorf("no such version")
	}
	reported, err := s.reportedMalware(ctx, eco, name)
	if err != nil {
		return err
	}
	current, file, err := s.scanVersion(ctx, eco, name, version, reported)
	if errors.Is(err, errInspectSkipped) || errors.Is(err, errUnsupportedArchive) || errors.Is(err, errReportedMalware) {
		_, dbErr := s.db.ExecContext(ctx, `UPDATE inspections SET status='skipped', error=?, scanned_at=? WHERE eco=? AND name=? AND version=?`,
			publicInspectError(err), s.now().Unix(), eco, name, version)
		return dbErr
	}
	if err != nil {
		return err
	}
	var previous []finding
	clean := make(map[string]versionInfo, len(versions))
	for v, info := range versions {
		if reported(v) == "" {
			clean[v] = info
		}
	}
	prevVersion := previousVersion(eco, clean, version, target.Published)
	if prevVersion != "" {
		previous, _, err = s.scanVersion(ctx, eco, name, prevVersion, reported)
		if err != nil {
			// Without a comparison everything looks new, which is noisy but errs on the safe side.
			slog.Warn("could not inspect the previous release", "name", name, "version", prevVersion, "err", err)
			prevVersion = ""
		}
	}
	had := map[string]bool{}
	for _, f := range previous {
		had[f.Rule+"\x00"+f.Path] = true
	}
	fresh := []finding{}
	for _, f := range current {
		if (sharpRules[f.Rule] && !target.Facts.Established) || !had[f.Rule+"\x00"+f.Path] {
			fresh = append(fresh, f)
		}
	}
	// A release being looked at again, after a change to the rules, shouldn't alert a second time.
	alerted := map[string]bool{}
	var before string
	if err := s.db.QueryRowContext(ctx, `SELECT new_findings FROM inspections WHERE eco=? AND name=? AND version=?`, eco, name, version).Scan(&before); err == nil {
		var old []finding
		if json.Unmarshal([]byte(before), &old) == nil {
			for _, f := range old {
				alerted[f.Rule+"\x00"+f.Path] = true
			}
		}
	}
	allJSON, err := json.Marshal(current)
	if err != nil {
		return err
	}
	freshJSON, err := json.Marshal(fresh)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `UPDATE inspections SET status='done', file=?, previous=?, findings=?, new_findings=?, scanned_at=?, error='' WHERE eco=? AND name=? AND version=?`,
		file, prevVersion, string(allJSON), string(freshJSON), s.now().Unix(), eco, name, version)
	if err != nil {
		return err
	}
	var high, labels []string
	for _, f := range fresh {
		if f.Severity == "high" && !alerted[f.Rule+"\x00"+f.Path] {
			high = append(high, inspectRuleLabel(f.Rule)+" in "+f.Path)
			if label := inspectRuleLabel(f.Rule); !slices.Contains(labels, label) {
				labels = append(labels, label)
			}
		}
	}
	if len(high) > 0 {
		detail := fmt.Sprintf("release inspection found: %s", strings.Join(high, "; "))
		s.logEvent(ctx, event{Actor: "system", Eco: eco, Name: name, Version: version, Action: "flagged", Rule: "suspicious-code", Detail: detail})
		// Only fixed words here: file names are chosen by the package's author.
		s.notify(fmt.Sprintf("Pratique flagged %s@%s", name, version), "release inspection found: "+strings.Join(labels, "; ")+"\n"+s.cfg.PublicURL+"/diff/"+eco+"/"+name+"?to="+version)
	}
	return nil
}

// previousVersion is what this release's users upgrade from: the highest lower version published
// before it, so a backport compares with its own line, and the next release with the one before.
func previousVersion(eco string, versions map[string]versionInfo, version string, at time.Time) string {
	best := ""
	for v, info := range versions {
		if v == version || v == "" || isPrerelease(eco, v) || !info.Published.Before(at) {
			continue
		}
		if c, ok := compareVersions(v, version); !ok || c >= 0 {
			continue
		}
		if best == "" {
			best = v
		} else if c, ok := compareVersions(v, best); ok && c > 0 {
			best = v
		}
	}
	return best
}

// fetchForInspection gets a release into the store, with the usual host checks, hash verification
// and pinning, but without policy, because inspection happens before a release is cleared.
func (s *Server) fetchForInspection(ctx context.Context, a artifactReq) (string, error) {
	if a.Declared == "" {
		return "", errors.New("the registry declares no hash")
	}
	if !s.upstreamAllowed(a.UpstreamURL) {
		return "", errors.New("the metadata points at an unexpected host")
	}
	var sum, pinned string
	var size int64
	err := s.db.QueryRowContext(ctx, `SELECT sha256, declared, size FROM artifacts WHERE eco=? AND name=? AND file=?`, a.Eco, a.Name, a.File).Scan(&sum, &pinned, &size)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		// A registry only sometimes states a size, so the limit is enforced on the download itself.
		a.MaxBytes = maxInspectArchive
		sum, err = s.download(ctx, a)
		if errors.Is(err, errHashMismatch) {
			s.openIncident(ctx, "hash-mismatch", a.Eco, a.Name, a.Version, a.File+": "+err.Error())
		}
		return sum, err
	case err != nil:
		return "", err
	case pinned != a.Declared:
		s.openIncident(ctx, "hash-changed", a.Eco, a.Name, a.Version, fmt.Sprintf("%s: pinned %s, registry now says %s", a.File, pinned, a.Declared))
		return "", errors.New("the registry changed the hash of a published file")
	case size > maxInspectArchive:
		return "", errInspectSkipped
	}
	return sum, nil
}

// spoolBlob copies a stored file to a local temp file, for formats that need random access.
func (s *Server) spoolBlob(ctx context.Context, sum string) (string, func(), error) {
	rc, _, err := s.store.Open(ctx, sum)
	if err != nil {
		return "", nil, err
	}
	defer rc.Close()
	tmp, err := os.CreateTemp(s.scratch, "incoming-*")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { os.Remove(tmp.Name()) }
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(tmp, h), rc)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil && hex.EncodeToString(h.Sum(nil)) != sum {
		err = errors.New("a stored file doesn't match its hash")
	}
	if err != nil {
		cleanup()
		return "", nil, err
	}
	return tmp.Name(), cleanup, nil
}

func (s *Server) scanVersion(ctx context.Context, eco, name, version string, reported func(string) string) ([]finding, string, error) {
	if reported(version) != "" {
		return nil, "", errReportedMalware
	}
	a, err := s.artifactFor(ctx, eco, name, version)
	if err != nil {
		return nil, "", err
	}
	if a.Size > maxInspectArchive {
		return nil, a.File, errInspectSkipped
	}
	sum, err := s.fetchForInspection(ctx, a)
	if err != nil {
		return nil, a.File, err
	}
	spool, cleanup, err := s.spoolBlob(ctx, sum)
	if err != nil {
		return nil, a.File, err
	}
	defer cleanup()
	out, err := scanArchiveRooted(a.File, spool)
	return out, a.File, err
}

// inspectionsFor returns each inspected version's new findings, for policy and the UI. A queued
// release counts too, because one being looked at again keeps its findings until the new result is in,
// so a blocking rule doesn't lapse meanwhile. It also returns the versions that couldn't be inspected,
// which a blocking rule withholds, so padding an archive past a limit can't get a release through.
func (s *Server) inspectionsFor(ctx context.Context, eco, name string) (map[string][]finding, map[string]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT version, status, new_findings FROM inspections WHERE eco=? AND name=?`, eco, name)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	out := map[string][]finding{}
	uninspected := map[string]bool{}
	for rows.Next() {
		var v, status, body string
		if err := rows.Scan(&v, &status, &body); err != nil {
			return nil, nil, err
		}
		if status == "skipped" || status == "failed" {
			uninspected[v] = true
			continue
		}
		var list []finding
		if json.Unmarshal([]byte(body), &list) == nil && len(list) > 0 {
			out[v] = list
		}
	}
	return out, uninspected, rows.Err()
}
