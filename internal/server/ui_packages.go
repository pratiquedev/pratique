package server

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pratiquedev/pratique/internal/policy"

	"golang.org/x/mod/module"
)

type seenPackage struct {
	Eco, Name string
	Private   bool
	SeenAt    time.Time
	Cleared   int
	Blocked   int
}

const (
	packagesPageSize  = 50
	incidentsPageSize = 25
	requestsPageSize  = 25
	tokensPageSize    = 50
)

func (s *Server) uiPackages(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	eco := r.URL.Query().Get("eco")
	chosen := ecoLabel(eco) != ""
	if !chosen {
		eco = "npm"
	}
	ctx := r.Context()
	const seen = `WITH seen AS (
		  SELECT CASE eco WHEN 'maven-plugins' THEN 'maven' ELSE eco END AS eco, name, 0 AS private, fetched_at AS seen_at FROM meta m WHERE eco NOT IN ('pypi-json', 'terraform-platforms')
		    AND NOT (eco='maven-plugins' AND EXISTS (SELECT 1 FROM meta c WHERE c.eco='maven' AND c.name=m.name))
		  UNION ALL
		  SELECT eco, name, 1, max(published_at) FROM private_files GROUP BY eco, name)`
	// ?private=1 lists only what was published here.
	private := 0
	if r.URL.Query().Get("private") == "1" {
		private = 1
	}
	const matching = ` FROM seen WHERE (?='' OR lower(name) LIKE '%' || lower(?) || '%') AND private>=?`
	var total, privateTotal int
	if err := s.db.QueryRowContext(ctx, seen+` SELECT count(*)`+matching, q, q, private).Scan(&total); err != nil {
		s.serverError(w, r, err)
		return
	}
	if err := s.db.QueryRowContext(ctx, seen+` SELECT count(*)`+matching, q, q, 1).Scan(&privateTotal); err != nil {
		s.serverError(w, r, err)
		return
	}
	lookupName := policy.NormalizeName(eco, q)
	// Asked separately, because the exact match can be on any page of a search.
	var exactMatches int
	if err := s.db.QueryRowContext(ctx, seen+` SELECT count(*) FROM seen WHERE eco=? AND name=?`, eco, lookupName).Scan(&exactMatches); err != nil {
		s.serverError(w, r, err)
		return
	}
	exact := exactMatches > 0
	// One search box leads everywhere, so an exact name opens its package, in whichever registry it's in.
	if q != "" && r.URL.Query().Get("page") == "" {
		var hits []string
		rows, err := s.db.QueryContext(ctx, seen+` SELECT DISTINCT eco || '/' || name FROM seen WHERE lower(name)=lower(?) AND (?='' OR eco=?)`, q, r.URL.Query().Get("eco"), r.URL.Query().Get("eco"))
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		for rows.Next() {
			var h string
			if err := rows.Scan(&h); err != nil {
				rows.Close()
				s.serverError(w, r, err)
				return
			}
			hits = append(hits, h)
		}
		rows.Close()
		if len(hits) == 1 {
			http.Redirect(w, r, "/packages/"+hits[0], http.StatusSeeOther)
			return
		}
	}
	page := newPager(r, total, packagesPageSize)
	// The counts are only worked out for the page being shown. The exact name comes first in a search.
	rows, err := s.db.QueryContext(ctx, seen+`, shown AS (
		  SELECT eco, name, private, seen_at`+matching+`
		  ORDER BY lower(name)=lower(?) DESC, seen_at DESC, eco, name LIMIT ? OFFSET ?)
		SELECT eco, name, private, seen_at,
		  (SELECT count(*) FROM events e WHERE e.eco=shown.eco AND e.name=shown.name AND e.action='cleared'),
		  (SELECT count(*) FROM events e WHERE e.eco=shown.eco AND e.name=shown.name AND e.action IN ('held','refused'))
		FROM shown ORDER BY lower(name)=lower(?) DESC, seen_at DESC, eco, name`, q, q, private, q, page.Size, page.Offset(), q)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	defer rows.Close()
	var list []seenPackage
	for rows.Next() {
		var p seenPackage
		var ts int64
		if err := rows.Scan(&p.Eco, &p.Name, &p.Private, &ts, &p.Cleared, &p.Blocked); err != nil {
			s.serverError(w, r, err)
			return
		}
		p.SeenAt = time.Unix(ts, 0)
		list = append(list, p)
	}
	if err := rows.Err(); err != nil {
		s.serverError(w, r, err)
		return
	}
	canLookup := q != "" && !exact && validName(eco, lookupName)
	// A package nobody has requested yet is looked up upstream by its own page, when the registry is known.
	if chosen && canLookup && len(list) == 0 {
		http.Redirect(w, r, "/packages/"+eco+"/"+lookupName, http.StatusSeeOther)
		return
	}
	// Otherwise offer it in every registry where the name is valid.
	type lookup struct{ Eco, Name string }
	var lookups []lookup
	if q != "" {
		for _, e := range []string{"npm", "pypi", "composer", "go", "maven", "nuget", "terraform", "opentofu", "helm"} {
			if n := policy.NormalizeName(e, q); validName(e, n) {
				var seenThere int
				s.db.QueryRowContext(ctx, seen+` SELECT count(*) FROM seen WHERE eco=? AND name=?`, e, n).Scan(&seenThere)
				if seenThere == 0 {
					lookups = append(lookups, lookup{e, n})
				}
			}
		}
	}
	data := map[string]any{"Q": q, "Eco": eco, "List": list, "CanLookup": canLookup, "LookupName": lookupName, "Pager": page, "Lookups": lookups, "Private": private == 1, "PrivateTotal": privateTotal}
	if q == "" && page.Page == 1 {
		rules, managed, err := s.packageQuarantines(r.Context())
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		data["Rules"], data["ManagedRules"] = rules, managed
	}
	tree, err := s.packageTree(ctx, r.URL.Query().Get("eco"), "", q, nil)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	data["Tree"] = tree
	s.render(w, r, http.StatusOK, "packages", "Packages", data)
}

func validName(eco, name string) bool {
	switch eco {
	case "npm":
		return npmName.MatchString(name)
	case "composer":
		return composerNameRe.MatchString(name)
	case "go":
		return module.CheckPath(name) == nil
	case "maven":
		return mavenNameRe.MatchString(name)
	case "nuget":
		return len(name) <= maxNuGetID && nugetIDRe.MatchString(name)
	case "terraform", "opentofu":
		return terraformName(name)
	case "helm":
		return helmName(name)
	}
	return eco == "pypi" && pypiNameRe.MatchString(name)
}

// release is one version as the UI shows it, with the same verdict clients get.
type release struct {
	Version     string
	Published   time.Time
	Verdict     policy.Verdict
	Status      string
	PulledBy    []string
	Pending     bool
	Assessments []assessment
	Provenance  *policy.Provenance
	Unique      []policy.Signal   // warnings explained on this row
	Repeated    []policy.Signal   // warnings explained once, above the table
	Vulns       []policy.Advisory // the reports behind this version's vulnerability warning
	Pinned      string            // sha256 of the stored file, if one was downloaded
	Pulls30     int               // downloads in the last 30 days
	Requests    int               // file requests held or refused
	Clients     int               // distinct clients behind those requests
}

// vulnSummary is one report and how many of a package's versions it affects.
type vulnSummary struct {
	policy.Advisory
	Affected int
}

// groupVulns lists each report once, worst and widest first, with how many versions have any.
func groupVulns(rels []release) ([]vulnSummary, int) {
	byID := map[string]*vulnSummary{}
	versions := 0
	for _, r := range rels {
		if len(r.Vulns) > 0 {
			versions++
		}
		for _, v := range r.Vulns {
			if byID[v.ID] == nil {
				byID[v.ID] = &vulnSummary{Advisory: v}
			}
			byID[v.ID].Affected++
		}
	}
	out := make([]vulnSummary, 0, len(byID))
	for _, v := range byID {
		out = append(out, *v)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if ra, rb := policy.SeverityRank[a.Sev()], policy.SeverityRank[b.Sev()]; ra != rb {
			return ra > rb
		}
		if a.Affected != b.Affected {
			return a.Affected > b.Affected
		}
		return a.ID < b.ID
	})
	return out, versions
}

// repeatedSignal is a warning several versions share, word for word.
type repeatedSignal struct {
	policy.Signal
	Versions int
}

// groupRepeatedSignals finds the warnings shared by several versions, so the same sentence isn't
// repeated down the table, and leaves anything that differs between versions on its own row.
// Vulnerabilities are left to groupVulns, because their one-line text hides most of the reports.
func groupRepeatedSignals(rels []release) []repeatedSignal {
	counts := map[policy.Signal]int{}
	var order []policy.Signal
	for _, r := range rels {
		for _, sig := range r.Verdict.Signals {
			if sig.Code == "cve" {
				continue
			}
			if counts[sig] == 0 {
				order = append(order, sig)
			}
			counts[sig]++
		}
	}
	for i := range rels {
		for _, sig := range rels[i].Verdict.Signals {
			if sig.Code == "cve" {
				continue
			}
			if counts[sig] > 1 {
				rels[i].Repeated = append(rels[i].Repeated, sig)
			} else {
				rels[i].Unique = append(rels[i].Unique, sig)
			}
		}
	}
	var out []repeatedSignal
	for _, sig := range order {
		if counts[sig] > 1 {
			out = append(out, repeatedSignal{sig, counts[sig]})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Versions > out[j].Versions })
	return out
}

// releases evaluates every version of a package using the same check as the proxy paths. A
// Python version is judged by its newest file, the one most recently able to change.
func (s *Server) releases(ctx context.Context, eco, name string) ([]release, error) {
	rels, _, _, err := s.releasesWithPolicy(ctx, eco, name)
	return rels, err
}

// releasesWithPolicy also returns the policy and inputs it used, so a page can explain one decision.
func (s *Server) releasesWithPolicy(ctx context.Context, eco, name string) ([]release, *policy.Policy, map[string]versionInfo, error) {
	pol, err := s.policyFor(ctx, eco, name)
	if err != nil {
		return nil, nil, nil, err
	}
	versions, err := s.packageVersions(ctx, eco, name)
	if err != nil {
		return nil, nil, nil, err
	}
	out := make([]release, 0, len(versions))
	for v, info := range versions {
		vd := pol.Check(v, info.Published, info.Facts)
		rel := release{Version: v, Published: info.Published, Verdict: vd, Status: vd.Status()}
		if slices.ContainsFunc(vd.Signals, func(sig policy.Signal) bool { return sig.Code == "cve" }) {
			rel.Vulns = pol.VulnHits(v)
		}
		out = append(out, rel)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Published.Equal(out[j].Published) {
			return out[i].Published.After(out[j].Published)
		}
		return out[i].Version > out[j].Version
	})
	return out, pol, versions, nil
}

func (s *Server) privateReleases(ctx context.Context, eco, name string) ([]release, error) {
	files, err := s.privateFiles(ctx, eco, name)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []release
	for _, f := range files {
		if seen[f.Version] {
			continue
		}
		seen[f.Version] = true
		out = append(out, release{Version: f.Version, Published: f.PublishedAt, Status: "cleared",
			Verdict: policy.Verdict{OK: true, Rule: "private", Reason: "Private package published by " + f.Publisher}})
	}
	return out, nil
}

func (s *Server) uiPackage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	teams, err := s.allTeams(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	viewTeam := r.URL.Query().Get("team")
	if slices.ContainsFunc(teams, func(t team) bool { return t.Name == viewTeam }) {
		ctx = withTeam(ctx, viewTeam)
	} else {
		viewTeam = ""
	}
	eco, name := r.PathValue("eco"), policy.NormalizeName(r.PathValue("eco"), r.PathValue("name"))
	if !validName(eco, name) {
		s.message(w, r, http.StatusNotFound, "No such package", "Package names may use letters, numbers, dots, dashes and underscores. npm scopes are also allowed.")
		return
	}
	private, err := s.isPrivate(ctx, eco, name)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var own *ownership
	if private {
		o, err := s.packageOwnership(ctx, principalOf(r), eco, name)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		own = &o
	}
	var rels []release
	var pol *policy.Policy
	var infos map[string]versionInfo
	if private {
		rels, err = s.privateReleases(ctx, eco, name)
		if err == nil && len(rels) == 0 {
			s.message(w, r, http.StatusOK, name+" is reserved", "This name matches PRATIQUE_RESERVED, so it's never looked up upstream, and nothing has been published under it yet. Keeping it local is what stops dependency confusion.")
			return
		}
	} else {
		rels, pol, infos, err = s.releasesWithPolicy(ctx, eco, name)
	}
	switch {
	case errors.Is(err, errNotFound):
		s.message(w, r, http.StatusNotFound, name+" not found", "The upstream "+ecoLabel(eco)+" registry has no package with this name.")
		return
	case errors.Is(err, errIntelUnavailable):
		s.message(w, r, http.StatusServiceUnavailable, "Threat data is unavailable", "Pratique can't reach OSV and has no earlier report for "+name+", so it won't serve this package. Try again once OSV is reachable.")
		return
	case err != nil:
		s.serverError(w, r, err)
		return
	}

	repeated := groupRepeatedSignals(rels)
	vulns, vulnVersions := groupVulns(rels)

	pullers := map[string][]string{}
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT version, actor FROM events WHERE eco=? AND name=? AND action='cleared'`, eco, name)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	defer rows.Close()
	for rows.Next() {
		var v, a string
		if err := rows.Scan(&v, &a); err != nil {
			s.serverError(w, r, err)
			return
		}
		pullers[v] = append(pullers[v], a)
	}
	pending := map[string]bool{}
	pr, err := s.db.QueryContext(ctx, `SELECT version FROM requests WHERE eco=? AND name=? AND status='pending'`, eco, name)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	defer pr.Close()
	for pr.Next() {
		var v string
		if err := pr.Scan(&v); err != nil {
			s.serverError(w, r, err)
			return
		}
		pending[v] = true
	}
	assessments, err := s.assessmentsFor(ctx, eco, name)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	counts := map[string]int{}
	total := len(rels)
	for i := range rels {
		rels[i].PulledBy = pullers[rels[i].Version]
		rels[i].Pending = pending[rels[i].Version]
		rels[i].Assessments = assessments[rels[i].Version]
		counts[rels[i].Status]++
	}
	q0 := r.URL.Query()
	tab := q0.Get("tab")
	if !slices.Contains([]string{"overview", "versions", "policy", "provenance", "dependents", "builds", "audit"}, tab) {
		tab = "versions"
	}
	selected := q0.Get("version")
	stats, err := s.versionStats(ctx, eco, name)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var why *whyCard
	for i := range rels {
		st := stats[rels[i].Version]
		rels[i].Pinned, rels[i].Pulls30, rels[i].Requests, rels[i].Clients = st.Pinned, st.Pulls30, st.Requests, st.Clients
		if selected != "" && rels[i].Version == selected {
			why = s.explainRelease(rels[i], pol, infos, st)
			why.Request = s.latestRequest(ctx, eco, name, selected)
		}
	}
	// Tightening policy doesn't reach a copy someone already has, so say when that's the case.
	var exposedVersions, exposedClients int
	exposedBy := map[string]bool{}
	for _, rel := range rels {
		if rel.Status != "cleared" && len(rel.PulledBy) > 0 {
			exposedVersions++
			for _, a := range rel.PulledBy {
				exposedBy[a] = true
			}
		}
	}
	exposedClients = len(exposedBy)
	redatedHeld, redatedAt := redated(eco, name, rels)
	allRels := rels
	facets := versionFacets(rels, q0)
	rels = facets.apply(rels)
	matched := len(rels)
	pr2 := r
	if q0.Get("page") == "" && selected != "" {
		// Open on the page that holds the selected version.
		if i := slices.IndexFunc(rels, func(x release) bool { return x.Version == selected }); i >= versionsPerPage {
			u := *r.URL
			qq := u.Query()
			qq.Set("page", strconv.Itoa(i/versionsPerPage+1))
			u.RawQuery = qq.Encode()
			pr2 = r.Clone(ctx)
			pr2.URL = &u
		}
	}
	vpage := newPager(pr2, matched, versionsPerPage)
	rels = pageOf(rels, vpage)
	today := installedToday(eco, allRels)
	cols := versionColumns(rels)
	ovs, err := s.overridesFor(ctx, eco, name)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	events, err := s.recentEvents(ctx, `eco=? AND name=?`, 10, eco, name)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	q, source, err := s.quarantineFor(ctx, eco, name)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	prov, err := s.provenanceFor(ctx, eco, name)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var latestVerified *policy.Provenance
	for i := range rels {
		if p, ok := prov[rels[i].Version]; ok {
			rels[i].Provenance = &p
		}
	}
	for _, p := range prov {
		if p.Status == "verified" && (latestVerified == nil || p.Published.After(latestVerified.Published)) {
			c := p
			latestVerified = &c
		}
	}
	var requiredRepo string
	if err := s.db.QueryRowContext(ctx, `SELECT repo FROM package_repos WHERE eco=? AND name=?`, eco, name).Scan(&requiredRepo); err != nil && !errors.Is(err, sql.ErrNoRows) {
		s.serverError(w, r, err)
		return
	}
	qValue, qHours := windowInputs(q)
	var usedBy []projectUse
	if all, err := s.projectsUsing(ctx, name, ""); err == nil {
		for _, u := range all {
			if u.Eco == eco && u.Name == name {
				usedBy = append(usedBy, u)
			}
		}
	}
	builds, err := s.buildsTouching(ctx, eco, name, "")
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if tab == "audit" {
		if events, err = s.recentEvents(ctx, `eco=? AND name=?`, 100, eco, name); err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	s.render(w, r, http.StatusOK, "package", name, map[string]any{
		"Redated": len(redatedHeld), "RedatedAt": redatedAt,
		"Removable": removableExceptions(ovs), "ExposedVersions": exposedVersions, "ExposedClients": exposedClients, "Tab": tab, "Selected": selected, "VPager": vpage, "Matched": matched, "Why": why, "Facets": facets, "PkgPath": pkgPath(eco, name),
		"UsedBy": usedBy, "Builds": builds, "RepeatedSignals": repeated, "Vulns": vulns, "VulnVersions": vulnVersions,
		"Teams": teams, "ViewTeam": viewTeam,
		"LatestVerified": latestVerified, "RequiredRepo": requiredRepo, "CanRequireRepo": eco == "npm" || eco == "pypi",
		"Eco": eco, "Name": name, "Private": private, "Ownership": own, "Releases": rels, "Total": total, "Shown": len(rels),
		"Cleared": counts["cleared"], "Held": counts["held"], "Refused": counts["refused"],
		"Overrides": ovs, "Events": events, "Quarantine": q, "QuarantineSource": source, "QuarantineValue": qValue, "QuarantineHours": qHours, "QuarantineManaged": s.managedQuarantine(eco, name),
		"Expiries": expiryOptions, "Today": today, "Cols": cols,
	})
}

// today is what a plain install resolves to now, and whether the newest release is being kept back.
type today struct{ Cleared, Newest release }

// installedToday finds the newest stable version that's cleared, which is what a plain install gets, and
// the newest stable release overall. Clients follow the registry's own "latest" tag, which is nearly always
// the highest version, so this is the answer in practice.
func installedToday(eco string, rels []release) today {
	var t today
	newer := func(a, b string) bool { c, ok := policy.CompareVersions(a, b); return ok && c > 0 }
	for _, r := range rels {
		if r.Version == "" || isPrerelease(eco, r.Version) {
			continue
		}
		if t.Newest.Version == "" || newer(r.Version, t.Newest.Version) {
			t.Newest = r
		}
		if r.Status == "cleared" && (t.Cleared.Version == "" || newer(r.Version, t.Cleared.Version)) {
			t.Cleared = r
		}
	}
	return t
}

// versionColumns says which optional columns have anything to show on this page of versions.
type columns struct{ Pinned, Provenance, Pulls bool }

func versionColumns(rels []release) columns {
	var c columns
	for _, r := range rels {
		c.Pinned = c.Pinned || r.Pinned != ""
		c.Provenance = c.Provenance || (r.Provenance != nil && r.Provenance.Status != "none")
		c.Pulls = c.Pulls || r.Pulls30 > 0
	}
	return c
}

// removableExceptions are the versions with an exception someone can remove here, which excludes ones
// set in the config file.
func removableExceptions(ovs []policy.Override) map[string]bool {
	out := map[string]bool{}
	for _, o := range ovs {
		if !o.Managed {
			out[o.Version] = true
		}
	}
	return out
}
