package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pratiquedev/pratique/internal/policy"

	"github.com/pratiquedev/pratique/internal/lockfile"
)

// A build record links what a CI run made to what went into it. It answers two questions that come up
// together in an incident: this package is bad, which builds used it? And this artifact is running in
// production, which commit and which run made it? CI reports the record, so it's only as true as CI.

const (
	maxBuildBody   = 32 << 20
	maxBuildField  = 500
	maxBuildItems  = 100000
	buildsPageSize = 50
	buildPkgsPage  = 100
	buildRoleMade  = "produced"
	buildRoleUsed  = "consumed"
	buildLookback  = 90 * 24 * time.Hour // how far back a new malware report is checked against builds
)

var buildSHARe = regexp.MustCompile(`^[0-9a-f]{64}$`)

type buildItem struct {
	Registry string `json:"registry"`
	Name     string `json:"name"`
	Version  string `json:"version"`
	SHA256   string `json:"sha256,omitempty"`
}

type buildInput struct {
	Name     string           `json:"name"`
	Number   string           `json:"number"`
	Commit   string           `json:"commit"`
	Repo     string           `json:"repo"`
	Branch   string           `json:"branch"`
	URL      string           `json:"url"`
	Status   string           `json:"status"`
	Produced []buildItem      `json:"produced"`
	Consumed []projectPackage `json:"consumed"`
}

type buildResult struct {
	ID           int64          `json:"id"`
	Produced     int            `json:"produced"`
	Consumed     int            `json:"consumed"`
	Skipped      int            `json:"skipped"`
	KnownMalware []malwareInUse `json:"known_malware"`
	Mismatches   []string       `json:"mismatches"`
}

// safeWebURL keeps anything but a web address out of a link people will click.
func safeWebURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return ""
	}
	return u.String()
}

func (s *Server) saveBuild(ctx context.Context, p principal, in buildInput) (buildResult, error) {
	actor := p.Actor
	res := buildResult{KnownMalware: []malwareInUse{}, Mismatches: []string{}}
	in.Name, in.Number = strings.TrimSpace(in.Name), strings.TrimSpace(in.Number)
	if !validProjectName(in.Name) || in.Number == "" || len(in.Number) > 100 {
		return res, errors.New("a build needs a name and a number")
	}
	switch in.Status {
	case "", "success", "failure", "cancelled":
	default:
		return res, errors.New("status must be success, failure or cancelled")
	}
	type key struct{ role, eco, name, version, sha string }
	seen := map[key]bool{}
	add := func(role, registry, name, version, sha string) {
		eco, ok := registryToEco(registry)
		if !ok {
			res.Skipped++
			return
		}
		name = policy.NormalizeName(eco, name)
		sha = strings.ToLower(strings.TrimSpace(sha))
		if !validName(eco, name) || !versionRe.MatchString(version) || (sha != "" && !buildSHARe.MatchString(sha)) {
			res.Skipped++
			return
		}
		seen[key{role, eco, name, version, sha}] = true
	}
	for _, p := range in.Produced {
		add(buildRoleMade, p.Registry, p.Name, p.Version, p.SHA256)
	}
	for _, p := range in.Consumed {
		add(buildRoleUsed, p.Registry, p.Name, p.Version, "")
	}
	if len(seen) > maxBuildItems {
		return res, fmt.Errorf("a build can list up to %d packages", maxBuildItems)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer tx.Rollback()
	now := s.now().Unix()
	owner, err := claimName(ctx, tx, p, in.Name, s.conf().ClaimNeedsTeam)
	var refused ownerError
	if errors.As(err, &refused) {
		tx.Rollback()
		s.logRefusedWrite(ctx, p, "build", refused)
		return res, err
	}
	if err != nil {
		return res, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO builds (name, number, commit_sha, repo, branch, url, status, recorded_by, created_at, owner) VALUES (?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT (name, number) DO UPDATE SET commit_sha=excluded.commit_sha, repo=excluded.repo, branch=excluded.branch, url=excluded.url, status=excluded.status, recorded_by=excluded.recorded_by, created_at=excluded.created_at, owner=excluded.owner`,
		in.Name, in.Number, clampField(in.Commit), clampField(in.Repo), clampField(in.Branch), safeWebURL(in.URL), in.Status, actor, now, owner); err != nil {
		return res, err
	}
	if err := tx.QueryRowContext(ctx, `SELECT id FROM builds WHERE name=? AND number=?`, in.Name, in.Number).Scan(&res.ID); err != nil {
		return res, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM build_items WHERE build_id=?`, res.ID); err != nil {
		return res, err
	}
	for k := range seen {
		if _, err := tx.ExecContext(ctx, `INSERT INTO build_items (build_id, role, eco, name, version, sha256) VALUES (?,?,?,?,?,?)`, res.ID, k.role, k.eco, k.name, k.version, k.sha); err != nil {
			return res, err
		}
		if k.role == buildRoleMade {
			res.Produced++
		} else {
			res.Consumed++
		}
	}
	if err := tx.Commit(); err != nil {
		return res, err
	}
	s.logEvent(ctx, event{Actor: actor, Action: "build", Rule: "recorded", Detail: fmt.Sprintf("%s #%s made %s and used %s", in.Name, in.Number, plural(res.Produced, "artifact"), plural(res.Consumed, "package"))})
	if res.KnownMalware, err = s.buildMalware(ctx, res.ID); err != nil {
		return res, err
	}
	if res.Mismatches, err = s.buildMismatches(ctx, res.ID, in); err != nil {
		return res, err
	}
	return res, nil
}

func clampField(v string) string {
	v = strings.ToValidUTF8(strings.TrimSpace(v), "")
	if len(v) > maxBuildField {
		v = strings.ToValidUTF8(v[:maxBuildField], "")
	}
	return v
}

// buildMalware checks what a build used against threat data already held, like a project's report.
func (s *Server) buildMalware(ctx context.Context, id int64) ([]malwareInUse, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT b.eco, b.name, b.version FROM build_items b JOIN intel i ON i.eco=b.eco AND i.name=b.name
		WHERE b.build_id=? AND b.role=? ORDER BY b.eco, b.name`, id, buildRoleUsed)
	if err != nil {
		return nil, err
	}
	var held []projectPackage
	for rows.Next() {
		var p projectPackage
		if err := rows.Scan(&p.Registry, &p.Name, &p.Version); err != nil {
			rows.Close()
			return nil, err
		}
		held = append(held, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := []malwareInUse{}
	for _, p := range held {
		mal, err := s.malware(preferCached(ctx), p.Registry, p.Name, false)
		if err != nil {
			slog.Warn("could not check a build's package", "name", p.Name, "err", err)
			continue
		}
		for _, m := range mal {
			if m.Matches(p.Version) {
				s.openIncident(ctx, "malware-in-project", p.Registry, p.Name, p.Version, m.ID+": a project or build uses this version")
				out = append(out, malwareInUse{ecoYAML(p.Registry), p.Name, p.Version, m.ID})
				break
			}
		}
	}
	return out, nil
}

// buildMismatches compares a build's artifacts with what's stored under the same name and version.
// A published file its build didn't make is what a stolen publish token looks like.
func (s *Server) buildMismatches(ctx context.Context, id int64, in buildInput) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT eco, name, version, sha256 FROM build_items WHERE build_id=? AND role=? AND sha256<>''`, id, buildRoleMade)
	if err != nil {
		return nil, err
	}
	var items []buildItem
	for rows.Next() {
		var it buildItem
		if err := rows.Scan(&it.Registry, &it.Name, &it.Version, &it.SHA256); err != nil {
			rows.Close()
			return nil, err
		}
		items = append(items, it)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := []string{}
	for _, it := range items {
		stored, err := s.storedHashes(ctx, it.Registry, it.Name, it.Version)
		if err != nil {
			return nil, err
		}
		if len(stored) > 0 && !slices.Contains(stored, it.SHA256) {
			out = append(out, it.Name+" "+it.Version)
			s.openIncident(ctx, "build-mismatch", it.Registry, it.Name, it.Version, "the file stored under this version isn't the one "+in.Name+" #"+in.Number+" says it made")
		}
	}
	return out, nil
}

func (s *Server) storedHashes(ctx context.Context, eco, name, version string) ([]string, error) {
	q := `SELECT sha256 FROM private_files WHERE eco=? AND name=? AND version=? UNION SELECT sha256 FROM artifacts WHERE eco=? AND name=? AND version=?`
	if s.cfg.Firewall {
		// These records follow the latest download, so they say nothing about an earlier build's file.
		q += ` AND declared NOT LIKE 'ref-%'`
	}
	rows, err := s.db.QueryContext(ctx, q, eco, name, version, eco, name, version)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var sum string
		if err := rows.Scan(&sum); err != nil {
			return nil, err
		}
		out = append(out, sum)
	}
	return out, rows.Err()
}

// buildStoredHashes is storedHashes for everything a build produced, in one query, keyed by
// eco, name and version joined with NUL.
func (s *Server) buildStoredHashes(ctx context.Context, id int64) (map[string][]string, error) {
	ref := ""
	if s.cfg.Firewall {
		ref = ` AND f.declared NOT LIKE 'ref-%'` // as in storedHashes
	}
	rows, err := s.db.QueryContext(ctx, `SELECT f.eco, f.name, f.version, f.sha256 FROM build_items i
		JOIN private_files f ON f.eco=i.eco AND f.name=i.name AND f.version=i.version WHERE i.build_id=? AND i.role=?
		UNION SELECT f.eco, f.name, f.version, f.sha256 FROM build_items i
		JOIN artifacts f ON f.eco=i.eco AND f.name=i.name AND f.version=i.version WHERE i.build_id=? AND i.role=?`+ref,
		id, buildRoleMade, id, buildRoleMade)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var eco, name, version, sum string
		if err := rows.Scan(&eco, &name, &version, &sum); err != nil {
			return nil, err
		}
		k := eco + "\x00" + name + "\x00" + version
		out[k] = append(out[k], sum)
	}
	return out, rows.Err()
}

// handleBuildReport is where CI records a build.
func (s *Server) handleBuildReport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "pratique: POST a build here", http.StatusMethodNotAllowed)
		return
	}
	var in buildInput
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBuildBody)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "pratique: that isn't a valid build record"})
		return
	}
	res, err := s.saveBuild(r.Context(), principalOf(r), in)
	var refused ownerError
	if errors.As(err, &refused) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "pratique: the build wasn't saved: " + err.Error()})
		return
	}
	if err != nil {
		slog.Warn("a build record wasn't saved", "err", err)
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "pratique: the build wasn't saved: " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// --- Pages

type buildRow struct {
	ID                      int64
	Name, Number            string
	Commit, Repo, Branch    string
	URL, Status, RecordedBy string
	Created                 time.Time
	Produced, Consumed, Bad int
}

// CommitShort is the part of a commit people recognise.
func (b buildRow) CommitShort() string {
	if len(b.Commit) > 12 {
		return b.Commit[:12]
	}
	return b.Commit
}

const buildBadJoin = `JOIN incidents x ON x.eco=i.eco AND x.name=i.name AND x.version=i.version AND x.resolved_at IS NULL AND x.kind IN ('malware-after-pull','malware-in-project')`

const buildColumns = `b.id, b.name, b.number, b.commit_sha, b.repo, b.branch, b.url, b.status, b.recorded_by, b.created_at,
	(SELECT count(*) FROM build_items i WHERE i.build_id=b.id AND i.role='produced'),
	(SELECT count(*) FROM build_items i WHERE i.build_id=b.id AND i.role='consumed'),
	(SELECT count(*) FROM build_items i ` + buildBadJoin + ` WHERE i.build_id=b.id AND i.role='consumed')`

func scanBuild(row interface{ Scan(...any) error }) (buildRow, error) {
	var b buildRow
	var ts int64
	err := row.Scan(&b.ID, &b.Name, &b.Number, &b.Commit, &b.Repo, &b.Branch, &b.URL, &b.Status, &b.RecordedBy, &ts, &b.Produced, &b.Consumed, &b.Bad)
	b.Created = time.Unix(ts, 0)
	return b, err
}

// buildUse is one build that made or used a version.
type buildUse struct {
	ID            int64
	Build, Number string
	Role, Version string
	Created       time.Time
}

func (s *Server) buildsTouching(ctx context.Context, eco, name, version string) ([]buildUse, error) {
	q := `SELECT b.id, b.name, b.number, i.role, i.version, b.created_at FROM build_items i JOIN builds b ON b.id=i.build_id WHERE i.eco=? AND i.name=?`
	args := []any{eco, name}
	if version != "" {
		q += ` AND i.version=?`
		args = append(args, version)
	}
	rows, err := s.db.QueryContext(ctx, q+` ORDER BY b.created_at DESC, b.id DESC LIMIT 100`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []buildUse
	for rows.Next() {
		var u buildUse
		var ts int64
		if err := rows.Scan(&u.ID, &u.Build, &u.Number, &u.Role, &u.Version, &ts); err != nil {
			return nil, err
		}
		u.Created = time.Unix(ts, 0)
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Server) uiBuilds(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	where, args := "", []any{}
	data := map[string]any{"Q": q}
	if q != "" {
		// A hash, a commit, a package or a build's own name: whichever someone has in front of them.
		name, version := q, ""
		if at := strings.LastIndex(q, "@"); at > 0 {
			name, version = q[:at], q[at+1:]
		}
		where = ` WHERE lower(b.name) LIKE '%' || lower(?) || '%' OR b.commit_sha LIKE ? || '%' OR b.id IN (SELECT i.build_id FROM build_items i WHERE (i.name=? AND (?='' OR i.version=?)) OR i.sha256=?)`
		args = []any{q, q, name, version, version, strings.ToLower(q)}
	}
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM builds b`+where, args...).Scan(&total); err != nil {
		s.serverError(w, r, err)
		return
	}
	page := newPager(r, total, buildsPageSize)
	rows, err := s.db.QueryContext(ctx, `SELECT `+buildColumns+` FROM builds b`+where+` ORDER BY b.created_at DESC, b.id DESC LIMIT ? OFFSET ?`, append(args, page.Size, page.Offset())...)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	defer rows.Close()
	var list []buildRow
	for rows.Next() {
		b, err := scanBuild(rows)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		list = append(list, b)
	}
	if err := rows.Err(); err != nil {
		s.serverError(w, r, err)
		return
	}
	data["List"], data["Pager"], data["Total"], data["PublicURL"] = list, page, total, s.cfg.PublicURL
	s.render(w, r, http.StatusOK, "builds", "Builds", data)
}

type buildItemRow struct {
	Eco, Name, Version, SHA256 string
	Match                      string // for an artifact: "same", "different" or "" when nothing's stored
}

func (s *Server) uiBuild(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	b, err := scanBuild(s.db.QueryRowContext(ctx, `SELECT `+buildColumns+` FROM builds b WHERE b.id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	rows, err := s.db.QueryContext(ctx, `SELECT eco, name, version, sha256 FROM build_items WHERE build_id=? AND role=? ORDER BY name, version LIMIT 1000`, id, buildRoleMade)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var produced []buildItemRow
	for rows.Next() {
		var it buildItemRow
		if err := rows.Scan(&it.Eco, &it.Name, &it.Version, &it.SHA256); err != nil {
			rows.Close()
			s.serverError(w, r, err)
			return
		}
		produced = append(produced, it)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		s.serverError(w, r, err)
		return
	}
	hashes, err := s.buildStoredHashes(ctx, id)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	for i := range produced {
		if produced[i].SHA256 == "" {
			continue
		}
		stored := hashes[produced[i].Eco+"\x00"+produced[i].Name+"\x00"+produced[i].Version]
		switch {
		case slices.Contains(stored, produced[i].SHA256):
			produced[i].Match = "same"
		case len(stored) > 0:
			produced[i].Match = "different"
		}
	}
	type badItem struct{ Eco, Name, Version, Detail string }
	var bad []badItem
	rows, err = s.db.QueryContext(ctx, `SELECT DISTINCT i.eco, i.name, i.version, x.detail FROM build_items i `+buildBadJoin+` WHERE i.build_id=? AND i.role='consumed' ORDER BY i.name`, id)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	for rows.Next() {
		var it badItem
		if err := rows.Scan(&it.Eco, &it.Name, &it.Version, &it.Detail); err != nil {
			rows.Close()
			s.serverError(w, r, err)
			return
		}
		bad = append(bad, it)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		s.serverError(w, r, err)
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	where := ` WHERE build_id=? AND role='consumed' AND (?='' OR lower(name) LIKE '%' || lower(?) || '%')`
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM build_items`+where, id, q, q).Scan(&total); err != nil {
		s.serverError(w, r, err)
		return
	}
	page := newPager(r, total, buildPkgsPage)
	rows, err = s.db.QueryContext(ctx, `SELECT eco, name, version, sha256 FROM build_items`+where+` ORDER BY name, version LIMIT ? OFFSET ?`, id, q, q, page.Size, page.Offset())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	defer rows.Close()
	var consumed []buildItemRow
	for rows.Next() {
		var it buildItemRow
		if err := rows.Scan(&it.Eco, &it.Name, &it.Version, &it.SHA256); err != nil {
			s.serverError(w, r, err)
			return
		}
		consumed = append(consumed, it)
	}
	if err := rows.Err(); err != nil {
		s.serverError(w, r, err)
		return
	}
	own, err := s.ownershipOf(ctx, principalOf(r), b.Name)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "build", b.Name+" #"+b.Number, map[string]any{"Ownership": own, "Build": b, "Produced": produced, "Consumed": consumed, "Bad": bad, "Q": q, "Pager": page, "ConsumedTotal": total})
}

// --- The command CI runs

type stringList []string

func (l *stringList) String() string     { return strings.Join(*l, ",") }
func (l *stringList) Set(v string) error { *l = append(*l, v); return nil }

// ciDefaults reads what CI systems already provide, so a job doesn't have to repeat it.
func ciDefaults() buildInput {
	get := os.Getenv
	switch {
	case get("GITHUB_ACTIONS") == "true":
		u := ""
		if get("GITHUB_SERVER_URL") != "" && get("GITHUB_REPOSITORY") != "" && get("GITHUB_RUN_ID") != "" {
			u = get("GITHUB_SERVER_URL") + "/" + get("GITHUB_REPOSITORY") + "/actions/runs/" + get("GITHUB_RUN_ID")
		}
		repo := ""
		if get("GITHUB_SERVER_URL") != "" && get("GITHUB_REPOSITORY") != "" {
			repo = get("GITHUB_SERVER_URL") + "/" + get("GITHUB_REPOSITORY")
		}
		return buildInput{Name: get("GITHUB_REPOSITORY"), Number: get("GITHUB_RUN_NUMBER"), Commit: get("GITHUB_SHA"), Repo: repo, Branch: get("GITHUB_REF_NAME"), URL: u}
	case get("GITLAB_CI") == "true":
		return buildInput{Name: get("CI_PROJECT_PATH"), Number: get("CI_PIPELINE_IID"), Commit: get("CI_COMMIT_SHA"), Repo: get("CI_PROJECT_URL"), Branch: get("CI_COMMIT_REF_NAME"), URL: get("CI_PIPELINE_URL")}
	}
	return buildInput{}
}

// parseProduced reads registry:name@version, with =path to record the file's hash.
func parseProduced(spec string) (buildItem, error) {
	head, file, hasFile := strings.Cut(spec, "=")
	registry, rest, ok := strings.Cut(head, ":")
	at := strings.LastIndex(rest, "@")
	if !ok || at <= 0 {
		return buildItem{}, fmt.Errorf("--produces %q should look like npm:acme-api@1.2.3, or npm:acme-api@1.2.3=dist/acme-api.tgz", spec)
	}
	it := buildItem{Registry: registry, Name: rest[:at], Version: rest[at+1:]}
	if hasFile {
		f, err := os.Open(file)
		if err != nil {
			return it, err
		}
		defer f.Close()
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			return it, err
		}
		it.SHA256 = hex.EncodeToString(h.Sum(nil))
	}
	return it, nil
}

// runBuild reports a build, and fails if it used known malware or its artifact doesn't match what's stored.
func runBuild(args []string) error {
	if len(args) == 0 || args[0] != "record" {
		return errors.New("usage: pratique build record --registry URL [--name NAME --number N] [--produces npm:name@1.2.3=file] [path...]")
	}
	in := ciDefaults()
	fl := flag.NewFlagSet("build record", flag.ContinueOnError)
	registry := fl.String("registry", os.Getenv("PRATIQUE_PUBLIC_URL"), "Pratique's public URL")
	token := fl.String("token", os.Getenv("PRATIQUE_TOKEN"), "an access token, or set PRATIQUE_TOKEN")
	var produces stringList
	fl.Var(&produces, "produces", "what the build made, as npm:name@1.2.3, or npm:name@1.2.3=path/to/file. Repeat as needed")
	fl.StringVar(&in.Name, "name", in.Name, "the build's name, such as acme/api")
	fl.StringVar(&in.Number, "number", in.Number, "this run's number")
	fl.StringVar(&in.Commit, "commit", in.Commit, "the commit built")
	fl.StringVar(&in.Repo, "repo", in.Repo, "the repository's address")
	fl.StringVar(&in.Branch, "branch", in.Branch, "the branch built")
	fl.StringVar(&in.URL, "url", in.URL, "a link to this run")
	fl.StringVar(&in.Status, "status", "", "success, failure or cancelled")
	if err := fl.Parse(args[1:]); err != nil {
		return err
	}
	u, err := url.Parse(*registry)
	if err != nil || u.Host == "" {
		return errors.New("--registry must be Pratique's URL, such as https://pratique.example.com")
	}
	if in.Name == "" || in.Number == "" {
		return errors.New("--name and --number are needed outside GitHub Actions and GitLab CI")
	}
	for _, spec := range produces {
		it, err := parseProduced(spec)
		if err != nil {
			return err
		}
		in.Produced = append(in.Produced, it)
	}
	for _, root := range fl.Args() {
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
			data, err := readLockfile(p)
			if err != nil || data == nil {
				return err
			}
			list, known, err := parseLockfile(p, data)
			if !known {
				return nil
			}
			if err != nil {
				return fmt.Errorf("%s: %w", p, err)
			}
			in.Consumed = append(in.Consumed, list...)
			return nil
		})
		if err != nil {
			return err
		}
	}
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, strings.TrimRight(*registry, "/")+"/api/builds", strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if *token != "" {
		req.Header.Set("Authorization", "Bearer "+*token)
	}
	resp, err := (&http.Client{Timeout: 5 * time.Minute}).Do(req)
	if err != nil {
		return fmt.Errorf("reaching Pratique: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("Pratique answered %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var res buildResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return err
	}
	fmt.Printf("%s #%s: recorded %s made and %s used.\n", in.Name, in.Number, plural(res.Produced, "artifact"), plural(res.Consumed, "package"))
	for _, m := range res.Mismatches {
		fmt.Printf("  %s: the stored file isn't the one this build made\n", m)
	}
	for _, m := range res.KnownMalware {
		fmt.Printf("  %s %s %s is reported as malware (%s)\n", m.Registry, m.Name, m.Version, m.Report)
	}
	if n := len(res.KnownMalware) + len(res.Mismatches); n > 0 {
		return fmt.Errorf("%s need attention", plural(n, "package"))
	}
	return nil
}
