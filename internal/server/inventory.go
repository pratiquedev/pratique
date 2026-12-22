package server

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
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
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pratiquedev/pratique/internal/policy"

	"github.com/pratiquedev/pratique/internal/lockfile"
	"gopkg.in/yaml.v3"
)

// The inventory records what each project's lockfiles say it uses, so that when a package is reported
// as malware the question "who has this?" has an answer, including for what was installed before
// Pratique saw it. It's only names and versions: nothing here fetches or reads a package.

const (
	maxInventoryBody    = 32 << 20
	maxProjectPackages  = 100000
	maxProjectName      = 200
	projectsPageSize    = 50
	projectPkgsPageSize = 100
	projectStaleAfter   = 30 * 24 * time.Hour
)

type projectPackage struct {
	Registry string `json:"registry"`
	Name     string `json:"name"`
	Version  string `json:"version"`
}

// --- Reading lockfiles

// parseLockfile lists what a lockfile pins. A file it doesn't recognise returns false.
func parseLockfile(file string, data []byte) ([]projectPackage, bool, error) {
	base := path.Base(filepath.ToSlash(file))
	switch base {
	case "package-lock.json", "npm-shrinkwrap.json":
		list, err := parseNPMLock(data)
		return list, true, err
	case "yarn.lock":
		return parseYarnLock(data), true, nil
	case "pnpm-lock.yaml":
		list, err := parsePnpmLock(data)
		return list, true, err
	case "composer.lock":
		list, err := parseComposerLock(data)
		return list, true, err
	case "uv.lock", "poetry.lock":
		return parseTomlLock(data), true, nil
	}
	if lockfile.IsRequirements(base) {
		return parseRequirements(data), true, nil
	}
	if base == "go.sum" {
		return parseGoSum(data), true, nil
	}
	if base == "gradle.lockfile" {
		return parseGradleLock(data), true, nil
	}
	if base == "packages.lock.json" {
		list, err := parseNuGetLock(data)
		return list, true, err
	}
	if base == ".terraform.lock.hcl" {
		return parseTerraformLock(data), true, nil
	}
	if base == "modules.json" {
		list, err := parseTerraformModules(data)
		return list, true, err
	}
	return nil, false, nil
}

var terraformLockRe = regexp.MustCompile(`(?m)^provider "([^"]+)" \{\s*version\s*=\s*"([^"]+)"`)

// parseTerraformModules reads the registry modules in .terraform/modules/modules.json, which
// "terraform init" writes. A module from a git repository or another registry isn't one Pratique serves.
func parseTerraformModules(data []byte) ([]projectPackage, error) {
	var doc struct {
		Modules []struct{ Source, Version string }
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("modules.json isn't valid JSON: %w", err)
	}
	var out []projectPackage
	for _, m := range doc.Modules {
		eco, name, ok := lockfile.TerraformSource(m.Source)
		name, _, _ = strings.Cut(name, "//") // a module inside another one
		if ok && m.Version != "" && strings.Count(name, "/") == 2 {
			out = append(out, projectPackage{eco, strings.ToLower(name), m.Version})
		}
	}
	return out, nil
}

// parseTerraformLock reads the providers of the Terraform and OpenTofu registries in
// .terraform.lock.hcl. A provider from another registry is someone's own, and its name has no reason
// to be looked up outside. Modules
// aren't in the file: Terraform keeps no lock file for them.
func parseTerraformLock(data []byte) []projectPackage {
	var out []projectPackage
	for _, m := range terraformLockRe.FindAllSubmatch(data, -1) {
		if eco, name, ok := lockfile.TerraformSource(string(m[1])); ok && strings.Count(name, "/") == 1 {
			out = append(out, projectPackage{eco, strings.ToLower(name), string(m[2])})
		}
	}
	return out
}

func parseNPMLock(data []byte) ([]projectPackage, error) {
	var doc struct {
		Packages map[string]struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Link    bool   `json:"link"`
		} `json:"packages"`
		Dependencies json.RawMessage `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("reading the lockfile: %w", err)
	}
	var out []projectPackage
	for key, p := range doc.Packages {
		at := strings.LastIndex(key, "node_modules/")
		if at < 0 || p.Link || p.Version == "" {
			continue // the project itself, or a workspace link
		}
		name := key[at+len("node_modules/"):]
		if p.Name != "" {
			name = p.Name // an alias installs one package under another's name
		}
		out = append(out, projectPackage{"npm", name, p.Version})
	}
	if len(doc.Packages) == 0 && len(doc.Dependencies) > 0 {
		// One decode builds the whole tree, so a deep file isn't copied once per level. An entry of
		// the wrong type is skipped.
		var deps map[string]npmV1Dep
		var wrongType *json.UnmarshalTypeError
		if err := json.Unmarshal(doc.Dependencies, &deps); err != nil && !errors.As(err, &wrongType) {
			return nil, fmt.Errorf("reading the lockfile: %w", err)
		}
		out = walkNPMv1(deps, out)
	}
	return out, nil
}

type npmV1Dep struct {
	Version      string              `json:"version"`
	Dependencies map[string]npmV1Dep `json:"dependencies"`
}

// walkNPMv1 reads the older nested format, which lockfile version 1 uses.
func walkNPMv1(deps map[string]npmV1Dep, out []projectPackage) []projectPackage {
	for name, d := range deps {
		if d.Version != "" && !strings.Contains(d.Version, ":") {
			out = append(out, projectPackage{"npm", name, d.Version})
		}
		out = walkNPMv1(d.Dependencies, out)
	}
	return out
}

var (
	yarnHeader  = regexp.MustCompile(`^"?(@?[^@"\s]+)@`)
	yarnVersion = regexp.MustCompile(`^\s+version:?\s+"?([^"\s]+)"?`)
	pnpmKey     = regexp.MustCompile(`^/?(@?[^@/]+(?:/[^@/]+)?)[@/]([^@/()_]+)`)
	tomlValue   = regexp.MustCompile(`^(name|version)\s*=\s*"([^"]+)"`)
	reqPinned   = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*===?\s*([^\s;#,]+)`)
)

func parseYarnLock(data []byte) []projectPackage {
	var out []projectPackage
	current := ""
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if line[0] != ' ' {
			current = ""
			if m := yarnHeader.FindStringSubmatch(line); m != nil && !strings.Contains(line, "@workspace:") && !strings.HasPrefix(line, "__metadata") {
				current = m[1]
			}
			continue
		}
		if m := yarnVersion.FindStringSubmatch(line); m != nil && current != "" {
			out = append(out, projectPackage{"npm", current, m[1]})
			current = ""
		}
	}
	return out
}

func parsePnpmLock(data []byte) ([]projectPackage, error) {
	var doc struct {
		Packages map[string]yaml.Node `yaml:"packages"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("reading the lockfile: %w", err)
	}
	var out []projectPackage
	for key := range doc.Packages {
		if m := pnpmKey.FindStringSubmatch(key); m != nil {
			out = append(out, projectPackage{"npm", m[1], m[2]})
		}
	}
	return out, nil
}

func parseComposerLock(data []byte) ([]projectPackage, error) {
	var doc struct {
		Packages []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"packages"`
		Dev []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"packages-dev"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("reading the lockfile: %w", err)
	}
	var out []projectPackage
	for _, p := range append(doc.Packages, doc.Dev...) {
		out = append(out, projectPackage{"composer", p.Name, strings.TrimPrefix(p.Version, "v")})
	}
	return out, nil
}

// parseTomlLock reads uv.lock and poetry.lock, which both list [[package]] tables with a name and
// version on their own lines. A local project has a source of virtual or editable, and isn't a package.
func parseTomlLock(data []byte) []projectPackage {
	var out []projectPackage
	var name, version string
	local := false
	flush := func() {
		if name != "" && version != "" && !local {
			out = append(out, projectPackage{"python", name, version})
		}
		name, version, local = "", "", false
	}
	inPackage := false
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "[") {
			if line == "[[package]]" {
				flush()
				inPackage = true
			} else if !strings.HasPrefix(line, "[package.") {
				flush()
				inPackage = false
			}
			continue
		}
		if !inPackage {
			continue
		}
		if m := tomlValue.FindStringSubmatch(line); m != nil {
			if m[1] == "name" && name == "" {
				name = m[2]
			} else if m[1] == "version" && version == "" {
				version = m[2]
			}
		}
		if strings.HasPrefix(line, "source") && (strings.Contains(line, "virtual") || strings.Contains(line, "editable")) {
			local = true
		}
	}
	flush()
	return out
}

func parseRequirements(data []byte) []projectPackage {
	var out []projectPackage
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		if m := reqPinned.FindStringSubmatch(strings.TrimSpace(sc.Text())); m != nil {
			out = append(out, projectPackage{"python", m[1], m[2]})
		}
	}
	return out
}

// parseGoSum lists what go.sum holds source for. A "/go.mod" line only means go read that version's
// requirements while choosing versions, so it wasn't necessarily built.
func parseGoSum(data []byte) []projectPackage {
	var out []projectPackage
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 3 && !strings.HasSuffix(f[1], "/go.mod") {
			out = append(out, projectPackage{"go", f[0], f[1]})
		}
	}
	return out
}

// parseGradleLock reads Gradle's dependency lock, one group:artifact:version=configurations per line.
func parseGradleLock(data []byte) []projectPackage {
	var out []projectPackage
	for _, line := range strings.Split(string(data), "\n") {
		coords, _, _ := strings.Cut(strings.TrimSpace(line), "=")
		if f := strings.Split(coords, ":"); len(f) == 3 && !strings.HasPrefix(coords, "#") {
			out = append(out, projectPackage{"maven", f[0] + ":" + f[1], f[2]})
		}
	}
	return out
}

// parseNuGetLock reads NuGet's packages.lock.json, which lists packages per target framework. A
// project in the same solution isn't a package.
func parseNuGetLock(data []byte) ([]projectPackage, error) {
	var doc struct {
		Dependencies map[string]map[string]struct {
			Type     string `json:"type"`
			Resolved string `json:"resolved"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	seen := map[projectPackage]bool{}
	var out []projectPackage
	for _, deps := range doc.Dependencies {
		for name, d := range deps {
			p := projectPackage{"nuget", strings.ToLower(name), policy.CanonicalVersion("nuget", d.Resolved)}
			if d.Type != "Project" && d.Resolved != "" && !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name+"@"+out[i].Version < out[j].Name+"@"+out[j].Version })
	return out, nil
}

// --- Saving

type inventoryResult struct {
	Project      string         `json:"project"`
	Packages     int            `json:"packages"`
	Skipped      int            `json:"skipped"`
	KnownMalware []malwareInUse `json:"known_malware"`
}

type malwareInUse struct {
	Registry string `json:"registry"`
	Name     string `json:"name"`
	Version  string `json:"version"`
	Report   string `json:"report"`
}

func validProjectName(name string) bool {
	if name == "" || len(name) > maxProjectName {
		return false
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// saveInventory replaces what a project uses, so a package it dropped stops counting against it.
func (s *Server) saveInventory(ctx context.Context, p principal, project, source string, list []projectPackage) (inventoryResult, error) {
	actor := p.Actor
	res := inventoryResult{Project: project, KnownMalware: []malwareInUse{}}
	type key struct{ eco, name, version string }
	seen := map[key]bool{}
	for _, p := range list {
		eco, ok := registryToEco(p.Registry)
		if !ok {
			res.Skipped++
			continue
		}
		name := policy.NormalizeName(eco, p.Name)
		if !validName(eco, name) || !versionRe.MatchString(p.Version) {
			res.Skipped++
			continue
		}
		seen[key{eco, name, p.Version}] = true
	}
	if len(seen) > maxProjectPackages {
		return res, fmt.Errorf("a project can list up to %d packages", maxProjectPackages)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return res, err
	}
	defer tx.Rollback()
	now := s.now().Unix()
	owner, err := claimName(ctx, tx, p, project, s.conf().ClaimNeedsTeam)
	var refused ownerError
	if errors.As(err, &refused) {
		tx.Rollback()
		s.logRefusedWrite(ctx, p, "project", refused)
		return res, err
	}
	if err != nil {
		return res, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO projects (name, source, updated_by, updated_at, owner) VALUES (?,?,?,?,?)
		ON CONFLICT (name) DO UPDATE SET source=excluded.source, updated_by=excluded.updated_by, updated_at=excluded.updated_at, owner=excluded.owner`, project, source, actor, now, owner); err != nil {
		return res, err
	}
	var id int64
	if err := tx.QueryRowContext(ctx, `SELECT id FROM projects WHERE name=?`, project).Scan(&id); err != nil {
		return res, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM project_packages WHERE project_id=?`, id); err != nil {
		return res, err
	}
	for k := range seen {
		if _, err := tx.ExecContext(ctx, `INSERT INTO project_packages (project_id, eco, name, version) VALUES (?,?,?,?)`, id, k.eco, k.name, k.version); err != nil {
			return res, err
		}
	}
	if err := tx.Commit(); err != nil {
		return res, err
	}
	res.Packages = len(seen)
	s.logEvent(ctx, event{Actor: actor, Action: "inventory", Rule: "updated", Detail: fmt.Sprintf("%s now lists %s", project, plural(len(seen), "package"))})
	res.KnownMalware, err = s.projectMalware(ctx, id)
	return res, err
}

// projectMalware checks a project against the threat data already held, and opens an incident for
// each hit. What isn't held yet is checked by the hourly recheck, so a big upload doesn't have to wait
// on thousands of lookups.
func (s *Server) projectMalware(ctx context.Context, id int64) ([]malwareInUse, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT p.eco, p.name, p.version FROM project_packages p
		JOIN intel i ON i.eco=p.eco AND i.name=p.name WHERE p.project_id=? ORDER BY p.eco, p.name`, id)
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
	cached := preferCached(ctx)
	out := []malwareInUse{}
	for _, p := range held {
		mal, err := s.malware(cached, p.Registry, p.Name, false)
		if err != nil {
			slog.Warn("could not check an inventoried package", "name", p.Name, "err", err)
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

// handleInventory is where CI reports what a project uses.
func (s *Server) handleInventory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "pratique: POST a project's packages here", http.StatusMethodNotAllowed)
		return
	}
	var in struct {
		Project  string           `json:"project"`
		Source   string           `json:"source"`
		Packages []projectPackage `json:"packages"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxInventoryBody)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "pratique: that isn't a valid inventory"})
		return
	}
	in.Project = strings.TrimSpace(in.Project)
	if !validProjectName(in.Project) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("pratique: name the project, in up to %d characters", maxProjectName)})
		return
	}
	res, err := s.saveInventory(r.Context(), principalOf(r), in.Project, policy.ClampText(in.Source), in.Packages)
	var refused ownerError
	if errors.As(err, &refused) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "pratique: the inventory wasn't saved: " + err.Error()})
		return
	}
	if err != nil {
		slog.Error("saving an inventory", "project", in.Project, "err", err)
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "pratique: the inventory wasn't saved: " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// --- Pages

type projectRow struct {
	ID                 int64
	Name, Source, By   string
	Updated            time.Time
	Packages, Affected int
	Stale              bool
}

const affectedJoin = `JOIN incidents x ON x.eco=p.eco AND x.name=p.name AND x.version=p.version AND x.resolved_at IS NULL AND x.kind IN ('malware-after-pull','malware-in-project')`

type projectUse struct {
	ProjectID        int64
	Project, Version string
	Eco, Name        string
	Updated          time.Time
}

func (s *Server) uiProjects(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	data := map[string]any{"Q": q, "Notice": ""}
	if q != "" {
		name, version, _ := strings.Cut(q, "@")
		if strings.HasPrefix(q, "@") { // a scoped npm package
			at := strings.Index(q[1:], "@")
			name, version = q, ""
			if at >= 0 {
				name, version = q[:at+1], q[at+2:]
			}
		}
		uses, err := s.projectsUsing(ctx, name, version)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		data["Uses"], data["QName"], data["QVersion"] = uses, name, version
	}
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM projects`).Scan(&total); err != nil {
		s.serverError(w, r, err)
		return
	}
	page := newPager(r, total, projectsPageSize)
	// Projects with a problem come first, however the name sorts.
	rows, err := s.db.QueryContext(ctx, `SELECT pr.id, pr.name, pr.source, pr.updated_by, pr.updated_at,
		  (SELECT count(*) FROM project_packages c WHERE c.project_id=pr.id) AS packages,
		  (SELECT count(*) FROM project_packages p `+affectedJoin+` WHERE p.project_id=pr.id) AS affected
		FROM projects pr ORDER BY affected DESC, pr.name LIMIT ? OFFSET ?`, page.Size, page.Offset())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	defer rows.Close()
	var list []projectRow
	for rows.Next() {
		var p projectRow
		var ts int64
		if err := rows.Scan(&p.ID, &p.Name, &p.Source, &p.By, &ts, &p.Packages, &p.Affected); err != nil {
			s.serverError(w, r, err)
			return
		}
		p.Updated = time.Unix(ts, 0)
		p.Stale = s.now().Sub(p.Updated) > projectStaleAfter
		list = append(list, p)
	}
	if err := rows.Err(); err != nil {
		s.serverError(w, r, err)
		return
	}
	data["List"], data["Pager"], data["Total"], data["PublicURL"] = list, page, total, s.cfg.PublicURL
	s.render(w, r, http.StatusOK, "projects", "Projects", data)
}

// projectsUsing answers "who has this?". Names are matched as each registry would normalize them.
func (s *Server) projectsUsing(ctx context.Context, name, version string) ([]projectUse, error) {
	q := `SELECT pr.id, pr.name, p.version, p.eco, p.name, pr.updated_at FROM project_packages p
		JOIN projects pr ON pr.id=p.project_id WHERE (p.name=? OR p.name=?)`
	args := []any{name, policy.NormalizeName("pypi", name)}
	if version != "" {
		q += ` AND p.version=?`
		args = append(args, version)
	}
	rows, err := s.db.QueryContext(ctx, q+` ORDER BY pr.name, p.version LIMIT 500`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []projectUse
	for rows.Next() {
		var u projectUse
		var ts int64
		if err := rows.Scan(&u.ProjectID, &u.Project, &u.Version, &u.Eco, &u.Name, &ts); err != nil {
			return nil, err
		}
		u.Updated = time.Unix(ts, 0)
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Server) uiProject(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	var p projectRow
	var ts int64
	err = s.db.QueryRowContext(ctx, `SELECT id, name, source, updated_by, updated_at FROM projects WHERE id=?`, id).Scan(&p.ID, &p.Name, &p.Source, &p.By, &ts)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	p.Updated = time.Unix(ts, 0)
	p.Stale = s.now().Sub(p.Updated) > projectStaleAfter

	type affected struct {
		Eco, Name, Version, Detail string
	}
	var bad []affected
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT p.eco, p.name, p.version, x.detail FROM project_packages p `+affectedJoin+` WHERE p.project_id=? ORDER BY p.name`, id)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	for rows.Next() {
		var a affected
		if err := rows.Scan(&a.Eco, &a.Name, &a.Version, &a.Detail); err != nil {
			rows.Close()
			s.serverError(w, r, err)
			return
		}
		bad = append(bad, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		s.serverError(w, r, err)
		return
	}

	q := strings.TrimSpace(r.URL.Query().Get("q"))
	where := ` WHERE project_id=? AND (?='' OR lower(name) LIKE '%' || lower(?) || '%')`
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM project_packages`+where, id, q, q).Scan(&total); err != nil {
		s.serverError(w, r, err)
		return
	}
	page := newPager(r, total, projectPkgsPageSize)
	rows, err = s.db.QueryContext(ctx, `SELECT eco, name, version FROM project_packages`+where+` ORDER BY name, version LIMIT ? OFFSET ?`, id, q, q, page.Size, page.Offset())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	defer rows.Close()
	var pkgs []projectPackage
	for rows.Next() {
		var pk projectPackage
		if err := rows.Scan(&pk.Registry, &pk.Name, &pk.Version); err != nil {
			s.serverError(w, r, err)
			return
		}
		pkgs = append(pkgs, pk)
	}
	if err := rows.Err(); err != nil {
		s.serverError(w, r, err)
		return
	}
	own, err := s.ownershipOf(ctx, principalOf(r), p.Name)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "project", p.Name, map[string]any{"Ownership": own, "Project": p, "Affected": bad, "Packages": pkgs, "Q": q, "Pager": page, "Total": total})
}

// uiUploadLockfile adds a project from the browser, for trying this out without touching CI.
func (s *Server) uiUploadLockfile(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxInventoryBody)
	project := strings.TrimSpace(r.FormValue("project"))
	file, header, err := r.FormFile("lockfile")
	if err != nil {
		s.message(w, r, http.StatusBadRequest, "That lockfile wasn't added", "Choose a lockfile of up to 32 MB.")
		return
	}
	defer file.Close()
	if !validProjectName(project) {
		s.message(w, r, http.StatusBadRequest, "That lockfile wasn't added", fmt.Sprintf("Name the project, in up to %d characters.", maxProjectName))
		return
	}
	data, err := io.ReadAll(file)
	if err != nil {
		s.message(w, r, http.StatusBadRequest, "That lockfile wasn't added", "It couldn't be read. Try again.")
		return
	}
	list, known, err := parseLockfile(header.Filename, data)
	if !known {
		s.message(w, r, http.StatusBadRequest, "That lockfile wasn't added", "Pratique reads package-lock.json, npm-shrinkwrap.json, yarn.lock, pnpm-lock.yaml, composer.lock, uv.lock, poetry.lock, requirements.txt, go.sum, gradle.lockfile, packages.lock.json, .terraform.lock.hcl and Terraform's modules.json. Upload one with its usual name.")
		return
	}
	if err != nil {
		s.message(w, r, http.StatusBadRequest, "That lockfile wasn't added", "It couldn't be read, so check that it's a complete "+path.Base(header.Filename)+".")
		return
	}
	p := principalOf(r)
	if !p.Admin {
		if p.Team, err = s.personalTeam(r.Context(), p.Email, p.Team); err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	_, err = s.saveInventory(r.Context(), p, project, "Uploaded "+path.Base(filepath.ToSlash(header.Filename)), list)
	var refused ownerError
	if errors.As(err, &refused) {
		s.message(w, r, http.StatusForbidden, "That lockfile wasn't added", err.Error()+".")
		return
	}
	if err != nil {
		s.message(w, r, http.StatusBadRequest, "That lockfile wasn't added", err.Error())
		return
	}
	var id int64
	if err := s.db.QueryRowContext(r.Context(), `SELECT id FROM projects WHERE name=?`, project).Scan(&id); err != nil {
		s.serverError(w, r, err)
		return
	}
	noticeRedirect(w, r, "/projects/"+strconv.FormatInt(id, 10), "project-saved")
}

func (s *Server) uiDeleteProject(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	var name string
	if err := s.db.QueryRowContext(ctx, `SELECT name FROM projects WHERE id=?`, id).Scan(&name); errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	for _, q := range []string{`DELETE FROM project_packages WHERE project_id=?`, `DELETE FROM projects WHERE id=?`} {
		if _, err := s.db.ExecContext(ctx, q, id); err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	s.logEvent(ctx, event{Actor: actorOf(r), IP: s.clientIP(r), Action: "inventory", Rule: "removed", Detail: name + " was removed"})
	noticeRedirect(w, r, "/projects", "project-removed")
}

// --- The command CI runs

// runInventory reports a project's lockfiles to Pratique, and fails if any uses known malware.
func runInventory(args []string) error {
	fl := flag.NewFlagSet("inventory", flag.ContinueOnError)
	registry := fl.String("registry", os.Getenv("PRATIQUE_PUBLIC_URL"), "Pratique's public URL")
	project := fl.String("project", "", "the project's name, such as acme/api")
	token := fl.String("token", os.Getenv("PRATIQUE_TOKEN"), "an access token, or set PRATIQUE_TOKEN")
	if err := fl.Parse(args); err != nil {
		return err
	}
	u, err := url.Parse(*registry)
	if err != nil || u.Host == "" {
		return errors.New("--registry must be Pratique's URL, such as https://pratique.example.com")
	}
	if !validProjectName(strings.TrimSpace(*project)) {
		return errors.New("--project must name the project, such as acme/api")
	}
	roots := fl.Args()
	if len(roots) == 0 {
		roots = []string{"."}
	}
	var all []projectPackage
	var files []string
	add := func(p string, data []byte) error {
		list, known, err := parseLockfile(p, data)
		if !known {
			return nil
		}
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		all = append(all, list...)
		files = append(files, p)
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
				if d.Name() == ".terraform" {
					// Only the list of installed modules. The modules' own files aren't this project's lockfiles.
					mods := filepath.Join(p, lockfile.TerraformModules)
					if data, err := os.ReadFile(mods); err == nil {
						if err := add(mods, data); err != nil {
							return err
						}
					}
					return filepath.SkipDir
				}
				return nil
			}
			data, err := readLockfile(p)
			if err != nil || data == nil {
				return err
			}
			return add(p, data)
		})
		if err != nil {
			return err
		}
	}
	if len(files) == 0 {
		return errors.New("no lockfile found, so nothing was reported")
	}
	body, err := json.Marshal(map[string]any{"project": strings.TrimSpace(*project), "source": strings.Join(files, ", "), "packages": all})
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, strings.TrimRight(*registry, "/")+"/api/inventory", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if *token != "" {
		req.Header.Set("Authorization", "Bearer "+*token)
	}
	client := &http.Client{Timeout: 5 * time.Minute}
	resp, err := client.Do(req)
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
	var res inventoryResult
	if err := json.Unmarshal(raw, &res); err != nil {
		return err
	}
	fmt.Printf("%s: reported %s from %s.\n", res.Project, plural(res.Packages, "package"), plural(len(files), "lockfile"))
	if len(res.KnownMalware) > 0 {
		for _, m := range res.KnownMalware {
			fmt.Printf("  %s %s %s is reported as malware (%s)\n", m.Registry, m.Name, m.Version, m.Report)
		}
		return fmt.Errorf("%s reported as malware", plural(len(res.KnownMalware), "package"))
	}
	return nil
}

// readLockfile reads a file if its name is one a lockfile could have.
func readLockfile(p string) ([]byte, error) {
	base := filepath.Base(p)
	if _, known := lockfile.Sources[base]; !known && !lockfile.IsRequirements(base) && base != "go.sum" && base != "gradle.lockfile" && base != "packages.lock.json" && base != ".terraform.lock.hcl" {
		return nil, nil
	}
	return os.ReadFile(p)
}
