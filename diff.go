package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strings"
	"unicode/utf8"
)

const (
	maxDiffFileBytes = 256 << 10 // larger files show as changed, without their contents
	maxDiffTreeBytes = 64 << 20  // text held in memory per release
	maxDiffLines     = 6000      // lines rendered per page
	maxDiffLineWidth = 1000      // a minified line would otherwise fill the page
	maxDiffLCS       = 4_000_000 // cells in the comparison table, past which a file shows as rewritten
	diffContext      = 3
)

type treeEntry struct {
	Size int64
	SHA  string
	Data []byte // nil when it's too large or binary
	Text bool
}

// releaseTree reads a release's files into memory under the limits, without writing them anywhere.
func (s *Server) releaseTree(ctx context.Context, a artifactReq, sum string) (map[string]treeEntry, error) {
	spool, cleanup, err := s.spoolBlob(ctx, sum)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	var names []string
	if err := walkArchive(a.File, spool, func(name string, _ int64, _ io.Reader) error {
		names = append(names, cleanEntryName(name))
		return nil
	}); err != nil {
		return nil, err
	}
	top := stripTopFolder(names)
	tree := map[string]treeEntry{}
	budget := int64(maxDiffTreeBytes)
	err = walkArchive(a.File, spool, func(name string, _ int64, r io.Reader) error {
		name = strings.TrimPrefix(cleanEntryName(name), top)
		h := sha256.New()
		head := &strings.Builder{}
		// Keep what fits, while hashing the whole file so that a change past the limit still shows.
		n, err := io.Copy(io.MultiWriter(h, &cappedWriter{w: head, left: maxDiffFileBytes + 1}), r)
		if err != nil {
			return err
		}
		e := treeEntry{Size: n, SHA: hex.EncodeToString(h.Sum(nil))}
		if n <= maxDiffFileBytes && n <= budget && utf8.ValidString(head.String()) && !strings.Contains(head.String(), "\x00") {
			e.Data, e.Text = []byte(head.String()), true
			budget -= n
		}
		tree[name] = e
		return nil
	})
	return tree, err
}

type cappedWriter struct {
	w    io.Writer
	left int64
}

func (c *cappedWriter) Write(p []byte) (int, error) {
	if c.left > 0 {
		q := p
		if int64(len(q)) > c.left {
			q = q[:c.left]
		}
		c.w.Write(q)
		c.left -= int64(len(q))
	}
	return len(p), nil
}

type diffLine struct {
	Kind         string // add, del or ctx
	OldNo, NewNo int
	Text         string
}

type fileDiff struct {
	Path             string
	Status           string // added, removed or changed
	SizeFrom, SizeTo int64
	Note             string
	Lines            []diffLine
	Added, Removed   int
	Findings         []finding
}

type diffOp struct {
	kind byte // '=', '-' or '+'
	a, b int
}

// lineOps compares two files by their longest common sequence of lines, after trimming what they
// share at each end. It returns nil when the difference is too big to compare at a sensible cost.
func lineOps(a, b []string) []diffOp {
	start := 0
	for start < len(a) && start < len(b) && a[start] == b[start] {
		start++
	}
	endA, endB := len(a), len(b)
	for endA > start && endB > start && a[endA-1] == b[endB-1] {
		endA--
		endB--
	}
	n, m := endA-start, endB-start
	if n*m > maxDiffLCS {
		return nil
	}
	table := make([]int32, (n+1)*(m+1))
	at := func(i, j int) int { return i*(m+1) + j }
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[start+i] == b[start+j] {
				table[at(i, j)] = table[at(i+1, j+1)] + 1
			} else {
				table[at(i, j)] = max(table[at(i+1, j)], table[at(i, j+1)])
			}
		}
	}
	ops := make([]diffOp, 0, start+n+m+len(a)-endA)
	for i := range start {
		ops = append(ops, diffOp{'=', i, i})
	}
	i, j := 0, 0
	for i < n || j < m {
		switch {
		case i < n && j < m && a[start+i] == b[start+j]:
			ops = append(ops, diffOp{'=', start + i, start + j})
			i++
			j++
		case j < m && (i == n || table[at(i, j+1)] >= table[at(i+1, j)]):
			ops = append(ops, diffOp{'+', 0, start + j})
			j++
		default:
			ops = append(ops, diffOp{'-', start + i, 0})
			i++
		}
	}
	for k := 0; k < len(a)-endA; k++ {
		ops = append(ops, diffOp{'=', endA + k, endB + k})
	}
	return ops
}

func splitLines(data []byte) []string {
	text := strings.TrimSuffix(string(data), "\n")
	if text == "" {
		return nil
	}
	return strings.Split(text, "\n")
}

func clipLine(s string) string {
	if len(s) > maxDiffLineWidth {
		return strings.ToValidUTF8(s[:maxDiffLineWidth], "") + " ... (line shortened)"
	}
	return s
}

// renderOps keeps changed lines and a few lines around them.
func renderOps(ops []diffOp, a, b []string) ([]diffLine, int, int) {
	keep := make([]bool, len(ops))
	added, removed := 0, 0
	for i, op := range ops {
		if op.kind == '=' {
			continue
		}
		if op.kind == '+' {
			added++
		} else {
			removed++
		}
		for k := max(i-diffContext, 0); k <= min(i+diffContext, len(ops)-1); k++ {
			keep[k] = true
		}
	}
	var out []diffLine
	skipped := false
	for i, op := range ops {
		if !keep[i] {
			skipped = true
			continue
		}
		if skipped && len(out) > 0 {
			out = append(out, diffLine{Kind: "gap"})
		}
		skipped = false
		switch op.kind {
		case '=':
			out = append(out, diffLine{Kind: "ctx", OldNo: op.a + 1, NewNo: op.b + 1, Text: clipLine(a[op.a])})
		case '+':
			out = append(out, diffLine{Kind: "add", NewNo: op.b + 1, Text: clipLine(b[op.b])})
		default:
			out = append(out, diffLine{Kind: "del", OldNo: op.a + 1, Text: clipLine(a[op.a])})
		}
	}
	return out, added, removed
}

// reviewFirst puts the files that run during install at the top, because that's where to look first.
func reviewFirst(p string) int {
	switch p {
	case "package.json", "setup.py", "setup.cfg", "pyproject.toml", "composer.json", "binding.gyp", "__init__.py":
		return 0
	}
	if strings.HasSuffix(p, ".pth") {
		return 0
	}
	return 1
}

func diffTrees(from, to map[string]treeEntry, findings map[string][]finding) []fileDiff {
	seen := map[string]bool{}
	var paths []string
	for p := range from {
		seen[p] = true
		paths = append(paths, p)
	}
	for p := range to {
		if !seen[p] {
			paths = append(paths, p)
		}
	}
	sort.Slice(paths, func(i, j int) bool {
		fi, fj := len(findings[paths[i]]) > 0, len(findings[paths[j]]) > 0
		if fi != fj {
			return fi
		}
		if a, b := reviewFirst(paths[i]), reviewFirst(paths[j]); a != b {
			return a < b
		}
		return paths[i] < paths[j]
	})
	var out []fileDiff
	budget := maxDiffLines
	for _, p := range paths {
		old, hadOld := from[p]
		cur, hadCur := to[p]
		if hadOld && hadCur && old.SHA == cur.SHA {
			continue
		}
		d := fileDiff{Path: p, SizeFrom: old.Size, SizeTo: cur.Size, Findings: findings[p]}
		switch {
		case !hadOld:
			d.Status = "added"
		case !hadCur:
			d.Status = "removed"
		default:
			d.Status = "changed"
		}
		switch {
		case (hadOld && !old.Text) || (hadCur && !cur.Text):
			d.Note = "Binary or too large to show."
		case budget <= 0:
			d.Note = "Not shown, because this comparison is very large."
		default:
			a, b := splitLines(old.Data), splitLines(cur.Data)
			ops := lineOps(a, b)
			if ops == nil {
				d.Note = "Too different to compare line by line."
				break
			}
			d.Lines, d.Added, d.Removed = renderOps(ops, a, b)
			if len(d.Lines) > budget {
				d.Lines = d.Lines[:budget]
				d.Note = "Shortened, because this comparison is very large."
			}
			budget -= len(d.Lines)
		}
		out = append(out, d)
	}
	return out
}

type comparison struct {
	From, To  map[string]treeEntry
	Preparing bool   // waiting for files to be fetched in the background
	Blocked   string // why they won't be fetched
}

// compareReleases loads both releases if they're stored. Fetching is slow, so it happens in the
// background. A version reported as malware is never fetched.
func (s *Server) compareReleases(ctx context.Context, eco, name, from, to string) (comparison, error) {
	var out comparison
	reported, err := s.reportedMalware(ctx, eco, name)
	if err != nil {
		return out, err
	}
	var trees [2]map[string]treeEntry
	for i, v := range []string{from, to} {
		if v == "" {
			trees[i] = map[string]treeEntry{}
			continue
		}
		a, err := s.artifactFor(ctx, eco, name, v)
		if err != nil {
			return out, err
		}
		var sum string
		err = s.db.QueryRowContext(ctx, `SELECT sha256 FROM artifacts WHERE eco=? AND name=? AND file=?`, eco, name, a.File).Scan(&sum)
		if errors.Is(err, sql.ErrNoRows) {
			if id := reported(v); id != "" {
				out.Blocked = v + " is reported as malware (" + id + "), so Pratique won't download it to compare."
				return out, nil
			}
			s.enqueueUrgent(ctx, eco, name, []string{v}) // someone is waiting on this
			out.Preparing = true
			continue
		}
		if err != nil {
			return out, err
		}
		if trees[i], err = s.releaseTree(ctx, a, sum); err != nil {
			return out, err
		}
	}
	out.From, out.To = trees[0], trees[1]
	return out, nil
}

// findingsByPath returns a release's new findings per file.
func (s *Server) findingsByPath(ctx context.Context, eco, name, version string) (map[string][]finding, error) {
	byPath := map[string][]finding{}
	var body string
	err := s.db.QueryRowContext(ctx, `SELECT new_findings FROM inspections WHERE eco=? AND name=? AND version=?`, eco, name, version).Scan(&body)
	if errors.Is(err, sql.ErrNoRows) {
		return byPath, nil
	}
	if err != nil {
		return nil, err
	}
	var list []finding
	if json.Unmarshal([]byte(body), &list) == nil {
		for _, f := range list {
			byPath[f.Path] = append(byPath[f.Path], f)
		}
	}
	return byPath, nil
}

// diffSlots limits comparisons in progress, since each can hold a lot of memory and any signed-in
// viewer can start one.
var diffSlots = make(chan struct{}, 2)

func (s *Server) uiDiff(w http.ResponseWriter, r *http.Request) {
	select {
	case diffSlots <- struct{}{}:
		defer func() { <-diffSlots }()
	default:
		w.Header().Set("Retry-After", "10")
		s.message(w, r, http.StatusServiceUnavailable, "Pratique is busy comparing other releases", "Try again in a few seconds.")
		return
	}
	ctx := r.Context()
	eco, name := r.PathValue("eco"), normalizeForEco(r.PathValue("eco"), r.PathValue("name"))
	if !validName(eco, name) {
		s.message(w, r, http.StatusNotFound, "No such package", "The package name in this link isn't valid.")
		return
	}
	private, err := s.isPrivate(ctx, eco, name)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if private {
		s.message(w, r, http.StatusBadRequest, "Private packages can't be compared", "Comparison is for packages from public registries. Use your source control for private ones.")
		return
	}
	versions, err := s.packageVersions(ctx, eco, name)
	if errors.Is(err, errNotFound) {
		s.message(w, r, http.StatusNotFound, name+" not found", "The upstream "+ecoLabel(eco)+" registry has no package with this name.")
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	to := r.URL.Query().Get("to")
	target, ok := versions[to]
	if !ok {
		s.message(w, r, http.StatusNotFound, "No such version", name+" has no version called “"+to+"”.")
		return
	}
	from := r.URL.Query().Get("from")
	if from == "" {
		from = s.cleanPrevious(ctx, eco, name, versions, to, target.Published)
	}
	if _, ok := versions[from]; !ok && from != "" {
		s.message(w, r, http.StatusNotFound, "No such version", name+" has no version called “"+from+"”.")
		return
	}

	options := make([]string, 0, len(versions))
	for v := range versions {
		if v != "" && v != to {
			options = append(options, v)
		}
	}
	sort.Slice(options, func(i, j int) bool { return versions[options[i]].Published.After(versions[options[j]].Published) })
	if len(options) > 50 {
		options = options[:50]
	}

	page := map[string]any{"Eco": eco, "Name": name, "To": to, "From": from, "Options": options}

	cmp, err := s.compareReleases(ctx, eco, name, from, to)
	if err != nil {
		if errors.Is(err, errIntelUnavailable) {
			s.message(w, r, http.StatusServiceUnavailable, "Threat data is unavailable", "Pratique can't check whether these releases are safe to download, so it won't compare them right now. Try again once OSV is reachable.")
			return
		}
		page["Error"] = "This package's archive couldn't be read, so it can't be compared."
		s.render(w, r, http.StatusOK, "diff", name+" "+to, page)
		return
	}
	if cmp.Blocked != "" {
		page["Error"] = cmp.Blocked
		s.render(w, r, http.StatusOK, "diff", name+" "+to, page)
		return
	}
	if cmp.Preparing {
		page["Preparing"] = true
		s.render(w, r, http.StatusOK, "diff", name+" "+to, page)
		return
	}
	assessments, err := s.assessmentsFor(ctx, eco, name)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	page["Assessments"] = assessments[to]

	byPath := map[string][]finding{}
	var status, body, errText string
	err = s.db.QueryRowContext(ctx, `SELECT status, new_findings, error FROM inspections WHERE eco=? AND name=? AND version=?`, eco, name, to).Scan(&status, &body, &errText)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		s.serverError(w, r, err)
		return
	}
	if errors.Is(err, sql.ErrNoRows) {
		s.enqueueInspections(ctx, eco, name, []string{to})
		status = "queued"
	}
	var flat []finding
	if json.Unmarshal([]byte(body), &flat) == nil {
		for _, f := range flat {
			byPath[f.Path] = append(byPath[f.Path], f)
		}
	}
	files := diffTrees(cmp.From, cmp.To, byPath)
	added, removed, changed := 0, 0, 0
	for _, f := range files {
		switch f.Status {
		case "added":
			added++
		case "removed":
			removed++
		default:
			changed++
		}
	}
	page["Files"], page["Findings"], page["InspectStatus"] = files, flat, status
	page["Added"], page["Removed"], page["Changed"] = added, removed, changed
	s.render(w, r, http.StatusOK, "diff", name+" "+to, page)
}
