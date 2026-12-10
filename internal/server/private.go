package server

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/pratiquedev/pratique/internal/policy"

	"golang.org/x/mod/semver"
)

const maxPublishBytes = 1 << 30

// isPrivate reports whether a name is served only from this server. Published names stay private
// even if their reserved pattern is later removed, so they can never fall through to upstream.
func (s *Server) isPrivate(ctx context.Context, eco, name string) (bool, error) {
	if s.reserved(name) {
		return true, nil
	}
	// GOPRIVATE matches leading path elements, so a reserved acme.com/x/* also covers
	// acme.com/x/repo/v2 and acme.com/x/repo/sub. The go command probes those prefixes too.
	if eco == "go" {
		for p := name; strings.Contains(p, "/"); {
			p = p[:strings.LastIndex(p, "/")]
			if s.reserved(p) {
				return true, nil
			}
		}
	}
	// A reserved groupId covers its subgroups, so com.acme covers com.acme.billing:api. The groupId and
	// artifactId joined also name a group, whose plugin index Maven reads at the same path.
	if eco == "maven" {
		g, a, _ := strings.Cut(name, ":")
		for p := g + "." + a; p != ""; p = p[:max(strings.LastIndex(p, "."), 0)] {
			if s.reserved(p) {
				return true, nil
			}
		}
	}
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM private_files WHERE eco=? AND name=? LIMIT 1`, eco, name).Scan(&n)
	return n > 0, err
}

// publishAllowed rejects a publish unless the token may publish and the name is reserved. Requiring
// a reserved name is what stops a publish token from shadowing a public package like lodash.
func (s *Server) publishAllowed(w http.ResponseWriter, r *http.Request, name string) bool {
	if !s.mayPublish(w, r) {
		return false
	}
	if !s.reserved(name) {
		http.Error(w, "pratique: "+name+" doesn't match PRATIQUE_RESERVED. Only reserved names can be published, so a private package can't shadow a public one", http.StatusForbidden)
		return false
	}
	return true
}

func (s *Server) mayPublish(w http.ResponseWriter, r *http.Request) bool {
	if s.cfg.Firewall {
		http.Error(w, "pratique: this server runs in firewall mode and keeps no files, so it can't host private packages. Publish to your own registry", http.StatusForbidden)
		return false
	}
	if !principalOf(r).Publish {
		http.Error(w, "pratique: publishing needs a token with publish access. An admin can create one at "+s.cfg.PublicURL+"/tokens", http.StatusForbidden)
		return false
	}
	return true
}

// publishFailed answers an insertPrivate error.
func (s *Server) publishFailed(w http.ResponseWriter, r *http.Request, err error) {
	var owned ownerError
	var equivalent errEquivalentVersion
	switch {
	case errors.As(err, &owned):
		s.logRefusedWrite(r.Context(), principalOf(r), "private-package", owned)
		http.Error(w, "pratique: "+owned.Error(), http.StatusForbidden)
	case errors.As(err, &equivalent):
		http.Error(w, "pratique: "+equivalent.Error(), http.StatusConflict)
	default:
		s.unavailable(w, err)
	}
}

func (s *Server) recordPublish(ctx context.Context, r *http.Request, eco, name, version, file, sum string) {
	s.logEvent(ctx, event{Actor: actorOf(r), IP: s.clientIP(r), Eco: eco, Name: name, Version: version, File: file,
		Action: "published", Rule: "private", Detail: "published " + file + " (sha256:" + sum + ")"})
}

// errEquivalentVersion is a publish refused because clients would treat it as an existing version.
type errEquivalentVersion struct{ name, version, existing string }

func (e errEquivalentVersion) Error() string {
	return fmt.Sprintf("%s %s is the same version as the published %s to package managers, and published versions can't change", e.name, e.version, e.existing)
}

// insertPrivate returns false when the file already exists: published files are immutable. It
// returns an ownerError when another team or person owns the name, and errEquivalentVersion when
// the version is another spelling of a published one, such as 1.0 for 1.0.0 or v1.0.0.
// ponytail: two first publishes of one new name can race on Postgres; a unique owner table fixes that if it matters.
func (s *Server) insertPrivate(ctx context.Context, tx interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, p principal, eco, name, version, file, sum string, size int64, meta []byte) (bool, error) {
	var current string
	err := tx.QueryRowContext(ctx, `SELECT owner FROM private_files WHERE eco=? AND name=? ORDER BY published_at LIMIT 1`, eco, name).Scan(&current)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	owner, err := decideOwner(p, name, current, err == nil, s.conf().ClaimNeedsTeam)
	if err != nil {
		return false, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT version FROM private_files WHERE eco=? AND name=?`, eco, name)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	canonical := policy.CanonicalVersion(eco, version)
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return false, err
		}
		if v != version && policy.CanonicalVersion(eco, v) == canonical {
			return false, errEquivalentVersion{name, version, v}
		}
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	rows.Close() // before the insert, which may need the same connection
	res, err := tx.ExecContext(ctx,
		`INSERT INTO private_files (eco, name, version, file, sha256, size, meta, publisher, published_at, owner) VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING`,
		eco, name, version, file, sum, size, meta, p.Actor, s.now().Unix(), owner)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil || n == 0 {
		return false, err
	}
	if current == "" && owner != "" {
		// A freed name: the first publisher after the free owns every row, so the claim holds.
		// ponytail: not atomic with the insert outside a transaction; a crash between the two leaves the name free.
		if _, err := tx.ExecContext(ctx, `UPDATE private_files SET owner=? WHERE eco=? AND name=? AND owner=''`, owner, eco, name); err != nil {
			return false, err
		}
	}
	return true, nil
}

// --- npm

func (s *Server) npmPublish(w http.ResponseWriter, r *http.Request, name string) {
	if !s.publishAllowed(w, r, name) {
		return
	}
	ctx := r.Context()
	var doc struct {
		Name        string                     `json:"name"`
		Versions    map[string]json.RawMessage `json:"versions"`
		DistTags    map[string]string          `json:"dist-tags"`
		Attachments map[string]struct {
			Data string `json:"data"`
		} `json:"_attachments"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxPublishBytes)).Decode(&doc); err != nil {
		http.Error(w, "pratique: could not read the publish request", http.StatusBadRequest)
		return
	}
	if doc.Name != name || len(doc.Versions) != 1 || len(doc.Attachments) != 1 {
		// npm also uses PUT for deprecate and unpublish, which arrive without one tarball.
		http.Error(w, "pratique: expected one new version with one tarball. Deprecating and changing published versions isn't supported", http.StatusBadRequest)
		return
	}
	var version string
	var raw json.RawMessage
	for v, m := range doc.Versions {
		version, raw = v, m
	}
	if !semver.IsValid("v" + version) {
		http.Error(w, "pratique: "+version+" isn't a valid semantic version", http.StatusBadRequest)
		return
	}
	var encoded string
	for _, a := range doc.Attachments {
		encoded = a.Data
	}
	tarball, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(tarball) == 0 {
		http.Error(w, "pratique: the tarball isn't valid base64", http.StatusBadRequest)
		return
	}

	var meta map[string]json.RawMessage
	if err := json.Unmarshal(raw, &meta); err != nil {
		http.Error(w, "pratique: the version metadata isn't valid", http.StatusBadRequest)
		return
	}
	var dist map[string]json.RawMessage
	if d, ok := meta["dist"]; ok {
		if err := json.Unmarshal(d, &dist); err != nil {
			http.Error(w, "pratique: the dist metadata isn't valid", http.StatusBadRequest)
			return
		}
	}
	h512, h1 := sha512.Sum512(tarball), sha1.Sum(tarball)
	integrity := "sha512-" + base64.StdEncoding.EncodeToString(h512[:])
	if d, ok := dist["integrity"]; ok {
		var claimed string
		if json.Unmarshal(d, &claimed) != nil || claimed != integrity {
			http.Error(w, "pratique: the tarball doesn't match its declared integrity", http.StatusBadRequest)
			return
		}
	}
	base := name[strings.LastIndex(name, "/")+1:]
	file := base + "-" + version + ".tgz"
	// Hashes are recomputed so clients verify against what was stored, not what was claimed.
	distOut, err := json.Marshal(map[string]string{
		"integrity": integrity, "shasum": hex.EncodeToString(h1[:]), "tarball": "/" + file,
	})
	if err != nil {
		s.unavailable(w, err)
		return
	}
	meta["dist"] = distOut
	metaOut, err := json.Marshal(meta)
	if err != nil {
		s.unavailable(w, err)
		return
	}

	sum, size, err := s.storeBlob(ctx, bytes.NewReader(tarball), nil)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	defer tx.Rollback()
	inserted, err := s.insertPrivate(ctx, tx, principalOf(r), "npm", name, version, file, sum, size, metaOut)
	if err != nil {
		tx.Rollback() // publishFailed writes an audit event on another connection
		s.publishFailed(w, r, err)
		return
	}
	if !inserted {
		http.Error(w, "pratique: "+name+"@"+version+" is already published, and published versions can't change", http.StatusConflict)
		return
	}
	tags := doc.DistTags
	if len(tags) == 0 {
		tags = map[string]string{"latest": version}
	}
	for tag, v := range tags {
		if v != version {
			continue
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO private_tags (name, tag, version) VALUES (?,?,?) ON CONFLICT (name, tag) DO UPDATE SET version=excluded.version`, name, tag, version); err != nil {
			s.unavailable(w, err)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		s.unavailable(w, err)
		return
	}
	s.recordPublish(ctx, r, "npm", name, version, file, sum)
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "id": name, "rev": "1-" + sum[:32]})
}

type privateFile struct {
	Version, File, SHA256, Publisher string
	Size                             int64
	Meta                             []byte
	PublishedAt                      time.Time
}

func (s *Server) privateFiles(ctx context.Context, eco, name string) ([]privateFile, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT version, file, sha256, publisher, size, meta, published_at FROM private_files WHERE eco=? AND name=? ORDER BY published_at DESC, file DESC`, eco, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []privateFile
	for rows.Next() {
		var f privateFile
		var ts int64
		if err := rows.Scan(&f.Version, &f.File, &f.SHA256, &f.Publisher, &f.Size, &f.Meta, &ts); err != nil {
			return nil, err
		}
		f.PublishedAt = time.Unix(ts, 0)
		out = append(out, f)
	}
	return out, rows.Err()
}

func (s *Server) npmPrivateMetadata(w http.ResponseWriter, r *http.Request, name string) {
	ctx := r.Context()
	files, err := s.privateFiles(ctx, "npm", name)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	if len(files) == 0 {
		http.Error(w, "pratique: "+name+" is a reserved internal name with nothing published, and it's never fetched upstream", http.StatusNotFound)
		return
	}
	abbreviated := strings.Contains(r.Header.Get("Accept"), "application/vnd.npm.install-v1+json")
	versions := map[string]json.RawMessage{}
	times := map[string]string{}
	for _, f := range files {
		out, err := s.rewriteNPMVersion(f.Meta, name, abbreviated)
		if err != nil {
			s.unavailable(w, err)
			return
		}
		versions[f.Version] = out
		times[f.Version] = f.PublishedAt.UTC().Format(time.RFC3339)
	}
	tags := map[string]string{}
	rows, err := s.db.QueryContext(ctx, `SELECT tag, version FROM private_tags WHERE name=?`, name)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	defer rows.Close()
	for rows.Next() {
		var tag, v string
		if err := rows.Scan(&tag, &v); err != nil {
			s.unavailable(w, err)
			return
		}
		tags[tag] = v
	}
	serveBytes(w, r, map[string]any{"name": name, "dist-tags": tags, "versions": versions, "time": times}, "application/json")
}

// privateFile serves a published file. Quarantine and OSV don't apply: the team published it.
func (s *Server) privateFile(w http.ResponseWriter, r *http.Request, eco, name, file string) {
	ctx := r.Context()
	var version, sum string
	err := s.db.QueryRowContext(ctx, `SELECT version, sha256 FROM private_files WHERE eco=? AND name=? AND file=?`, eco, name, file).Scan(&version, &sum)
	if errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "pratique: "+name+" has no published file named "+file, http.StatusNotFound)
		return
	}
	if err != nil {
		s.unavailable(w, err)
		return
	}
	// Quarantine and OSV don't apply, but a person's block does, so a bad internal release can be stopped.
	overrides, err := s.overridesFor(ctx, eco, name)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	byVersion := map[string]policy.Override{}
	for _, o := range overrides {
		byVersion[o.Version] = o
	}
	for _, v := range []string{version, "*"} {
		if o, ok := byVersion[v]; ok && o.Action == "block" {
			s.refuse(w, r, event{Actor: actorOf(r), IP: s.clientIP(r), Eco: eco, Name: name, Version: version, File: file}, "override", "blocked by "+o.Actor+": "+o.Reason)
			return
		}
	}
	s.logEvent(ctx, event{Actor: actorOf(r), IP: s.clientIP(r), Eco: eco, Name: name, Version: version, File: file,
		Action: "cleared", Rule: "private", Detail: "sha256:" + sum})
	s.serveBlob(w, r, sum)
}

// --- Python

// pypiFileName reads the normalized project name from a distribution's filename.
func pypiFileName(file string) string {
	if strings.HasSuffix(file, ".whl") {
		return policy.NormalizePyPI(strings.SplitN(file, "-", 2)[0])
	}
	for _, ext := range []string{".tar.gz", ".zip"} {
		if base, ok := strings.CutSuffix(file, ext); ok {
			if i := strings.LastIndex(base, "-"); i > 0 {
				return policy.NormalizePyPI(base[:i])
			}
		}
	}
	return ""
}

// pypiUpload implements the legacy upload API that twine and uv publish use.
func (s *Server) pypiUpload(w http.ResponseWriter, r *http.Request) {
	// Before reading anything, or a read token could make the server spool a gigabyte per request.
	if !s.mayPublish(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxPublishBytes)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		http.Error(w, "pratique: could not read the upload", http.StatusBadRequest)
		return
	}
	defer r.MultipartForm.RemoveAll()
	if action := r.FormValue(":action"); action != "file_upload" {
		http.Error(w, "pratique: unsupported action", http.StatusBadRequest)
		return
	}
	rawName := r.FormValue("name")
	if !pypiNameRe.MatchString(rawName) {
		http.Error(w, "pratique: invalid package name", http.StatusBadRequest)
		return
	}
	name := policy.NormalizePyPI(rawName)
	if !s.publishAllowed(w, r, name) {
		return
	}
	f, hdr, err := r.FormFile("content")
	if err != nil {
		http.Error(w, "pratique: the upload has no file", http.StatusBadRequest)
		return
	}
	defer f.Close()
	file := path.Base(hdr.Filename)
	version := pypiVersion(file)
	if version == "" || pypiFileName(file) != name || version != strings.ToLower(r.FormValue("version")) {
		http.Error(w, "pratique: the filename "+file+" doesn't match "+name+" "+r.FormValue("version"), http.StatusBadRequest)
		return
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		s.unavailable(w, err)
		return
	}
	computed := hex.EncodeToString(h.Sum(nil))
	if want := r.FormValue("sha256_digest"); want != "" && want != computed {
		http.Error(w, "pratique: the file doesn't match its declared sha256", http.StatusBadRequest)
		return
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		s.unavailable(w, err)
		return
	}
	sum, size, err := s.storeBlob(r.Context(), f, nil)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	meta, err := json.Marshal(map[string]string{"requires_python": r.FormValue("requires_python")})
	if err != nil {
		s.unavailable(w, err)
		return
	}
	ctx := r.Context()
	inserted, err := s.insertPrivate(ctx, s.db, principalOf(r), "pypi", name, version, file, sum, size, meta)
	if err != nil {
		s.publishFailed(w, r, err)
		return
	}
	if !inserted {
		http.Error(w, fmt.Sprintf("pratique: %s is already published, and published files can't change", file), http.StatusConflict)
		return
	}
	s.recordPublish(ctx, r, "pypi", name, version, file, sum)
	fmt.Fprintln(w, "OK")
}

func (s *Server) pypiPrivateProject(w http.ResponseWriter, r *http.Request, name string) {
	files, err := s.privateFiles(r.Context(), "pypi", name)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	if len(files) == 0 {
		http.Error(w, "pratique: "+name+" is a reserved internal name with nothing published, and it's never fetched upstream", http.StatusNotFound)
		return
	}
	out := make([]pypiFile, 0, len(files))
	seen := map[string]bool{}
	versions := []string{}
	for _, f := range files {
		var meta struct {
			RequiresPython string `json:"requires_python"`
		}
		if err := json.Unmarshal(f.Meta, &meta); err != nil {
			s.unavailable(w, err)
			return
		}
		size := f.Size
		out = append(out, pypiFile{
			Filename: f.File, URL: s.cfg.PublicURL + "/pypi/files/" + name + "/" + f.File,
			Hashes: map[string]string{"sha256": f.SHA256}, RequiresPy: meta.RequiresPython,
			Size: &size, UploadTime: f.PublishedAt.UTC().Format(time.RFC3339),
		})
		if !seen[f.Version] {
			seen[f.Version] = true
			versions = append(versions, f.Version)
		}
	}
	s.pypiRespond(w, r, name, out, versions)
}
