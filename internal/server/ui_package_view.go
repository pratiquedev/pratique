package server

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/pratiquedev/pratique/internal/policy"
)

func pkgPath(eco, name string) string { return "/packages/" + eco + "/" + name }

// --- Per-version figures for the versions table

type versionStat struct {
	Pinned                     string
	FirstSeen                  time.Time
	Pulls30, Requests, Clients int
}

func (s *Server) versionStats(ctx context.Context, eco, name string) (map[string]versionStat, error) {
	out := map[string]versionStat{}
	rows, err := s.db.QueryContext(ctx, `SELECT version, min(sha256), min(first_seen) FROM artifacts WHERE eco=? AND name=? GROUP BY version`, eco, name)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var v, sum string
		var first int64
		if err := rows.Scan(&v, &sum, &first); err != nil {
			rows.Close()
			return nil, err
		}
		st := out[v]
		st.Pinned, st.FirstSeen = sum, time.Unix(first, 0)
		out[v] = st
	}
	rows.Close()
	rows, err = s.db.QueryContext(ctx, `SELECT version, count(*) FROM events WHERE eco=? AND name=? AND action='cleared' AND ts>? GROUP BY version`,
		eco, name, s.now().Add(-30*24*time.Hour).Unix())
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var v string
		var n int
		if err := rows.Scan(&v, &n); err != nil {
			rows.Close()
			return nil, err
		}
		st := out[v]
		st.Pulls30 = n
		out[v] = st
	}
	rows.Close()
	rows, err = s.db.QueryContext(ctx, `SELECT version, count(*), count(DISTINCT actor) FROM events WHERE eco=? AND name=? AND action IN ('held','refused') AND file<>'' GROUP BY version`, eco, name)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var v string
		var n, c int
		if err := rows.Scan(&v, &n, &c); err != nil {
			rows.Close()
			return nil, err
		}
		st := out[v]
		st.Requests, st.Clients = n, c
		out[v] = st
	}
	rows.Close()
	return out, rows.Err()
}

// --- Why a version got its decision

type evidence struct {
	Label, Value string
	Mono         bool
	Class        string
}

type whyCard struct {
	Version, Status, Summary string
	Pending                  bool
	Request                  *exceptionRequest // the latest request for this version, so whoever asked sees the outcome
	Verdict                  policy.Verdict
	Steps                    []policy.Step
	Evidence                 []evidence
}

func shortHash(h string) string {
	if len(h) <= 14 {
		return h
	}
	return h[:6] + "…" + h[len(h)-4:]
}

func (s *Server) explainRelease(rel release, pol *policy.Policy, infos map[string]versionInfo, st versionStat) *whyCard {
	w := &whyCard{Version: rel.Version, Status: rel.Status, Verdict: rel.Verdict, Summary: titleCase(rel.Verdict.Reason), Pending: rel.Pending}
	if pol != nil {
		if info, ok := infos[rel.Version]; ok {
			w.Verdict, w.Steps = pol.Explain(rel.Version, info.Published, info.Facts)
		}
	}
	add := func(label, value string, mono bool, class string) {
		w.Evidence = append(w.Evidence, evidence{label, value, mono, class})
	}
	if rel.Published.IsZero() {
		add("Published", "Unknown", false, "")
	} else {
		add("Published", rel.Published.UTC().Format("2 Jan 2006 15:04 UTC"), true, "")
	}
	if pol != nil {
		q := "None"
		if pol.Quarantine > 0 {
			q = quarantineLabel(pol.Quarantine)
		}
		if !w.Verdict.Until.IsZero() {
			q += ", clears in " + timeLeft(w.Verdict.Until.Sub(s.now()))
		}
		add("Quarantine", q, false, "")
	}
	if st.Pinned != "" {
		add("Pinned sha256", shortHash(st.Pinned)+", first seen "+st.FirstSeen.UTC().Format("2 Jan 15:04"), true, "")
	} else {
		add("Pinned sha256", "Not downloaded yet", false, "muted")
	}
	if p := rel.Provenance; p != nil {
		switch p.Status {
		case "verified":
			add("Signed by", p.RepoName(), true, "")
		case "invalid":
			add("Provenance", "Doesn't verify: "+p.Detail, false, "bad")
		}
		if p.ChangedFrom != "" {
			add("Built before from", p.ChangedFrom, true, "")
		}
	}
	malware := "No reports"
	if pol != nil {
		for _, m := range pol.Malware {
			if m.Matches(rel.Version) {
				malware = m.ID
				if m.Summary != "" {
					malware += ": " + m.Summary
				}
				break
			}
		}
	}
	add("Malware in OSV", malware, false, map[bool]string{true: "bad"}[malware != "No reports"])
	if len(rel.Vulns) > 0 {
		ids := make([]string, 0, len(rel.Vulns))
		for _, v := range rel.Vulns {
			ids = append(ids, v.ID)
		}
		add("Vulnerabilities", strings.Join(ids, ", "), true, "")
	}
	for _, sig := range rel.Verdict.Signals {
		add(policy.RuleLabel(sig.Code), sig.Detail, false, "")
	}
	if rel.Status != "cleared" && len(rel.PulledBy) > 0 {
		add("Already pulled by", strings.Join(rel.PulledBy, ", "), false, "bad")
	}
	switch {
	case st.Requests > 0:
		add("Requests", fmt.Sprintf("%s from %s, refused or held", plural(st.Requests, "request"), plural(st.Clients, "client")), false, "")
	case st.Pulls30 > 0:
		add("Downloads", plural(st.Pulls30, "download")+" in the last 30 days", false, "")
	default:
		add("Requests", "None yet", false, "muted")
	}
	return w
}

// --- Facets for the versions table

type facetOpt struct {
	Value, Label string
	Count        int
	Checked      bool
}

type facets struct {
	Decisions, Rules []facetOpt
	VQ               string
	Active           bool
	Total            int
}

func versionFacets(rels []release, q url.Values) facets {
	f := facets{VQ: strings.TrimSpace(q.Get("vq")), Total: len(rels)}
	want := func(key, v string) bool { return slices.Contains(q[key], v) }
	counts, rules := map[string]int{}, map[string]int{}
	for _, r := range rels {
		counts[r.Status]++
		rules[r.Verdict.Rule]++
	}
	for _, d := range []string{"cleared", "held", "refused"} {
		f.Decisions = append(f.Decisions, facetOpt{d, titleCase(d), counts[d], want("d", d)})
	}
	keys := make([]string, 0, len(rules))
	for k := range rules {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		f.Rules = append(f.Rules, facetOpt{k, ruleName(k), rules[k], want("rule", k)})
	}
	f.Active = f.VQ != "" || len(q["d"]) > 0 || len(q["rule"]) > 0
	return f
}

func (f facets) apply(rels []release) []release {
	var ds, rs []string
	for _, o := range f.Decisions {
		if o.Checked {
			ds = append(ds, o.Value)
		}
	}
	for _, o := range f.Rules {
		if o.Checked {
			rs = append(rs, o.Value)
		}
	}
	out := rels[:0:0]
	for _, r := range rels {
		if len(ds) > 0 && !slices.Contains(ds, r.Status) || len(rs) > 0 && !slices.Contains(rs, r.Verdict.Rule) ||
			f.VQ != "" && !strings.Contains(r.Version, f.VQ) {
			continue
		}
		out = append(out, r)
	}
	return out
}

// ruleName is the short name a decision's rule goes by in the versions table.
func ruleName(rule string) string {
	switch rule {
	case "age":
		return "Nothing reported"
	case "override":
		return "Set by a person"
	case policy.FastTrackRule:
		return "Fast-tracked fix"
	case "private":
		return "Private"
	}
	return refusalLabel(rule)
}

// --- The package tree beside the package view

type treeVer struct {
	Version, Status string
	Current         bool
}

type treePkg struct {
	Name     string
	Current  bool
	Versions []treeVer
}

type treeEco struct {
	Eco, Label string
	Count      int
	Open       bool
	Packages   []treePkg
	More       int
}

type pkgTree struct {
	Ecos   []treeEco
	Total  int
	Filter string
	Eco    string
}

const treeLimit = 40

func (s *Server) packageTree(ctx context.Context, eco, name, filter string, rels []release) (pkgTree, error) {
	t := pkgTree{Filter: strings.TrimSpace(filter), Eco: eco}
	counts := map[string]int{}
	rows, err := s.db.QueryContext(ctx, `SELECT eco, count(*) FROM meta WHERE eco IN ('npm','pypi','composer','go','maven','nuget','terraform','opentofu') GROUP BY eco`)
	if err != nil {
		return t, err
	}
	for rows.Next() {
		var e string
		var n int
		if err := rows.Scan(&e, &n); err != nil {
			rows.Close()
			return t, err
		}
		counts[e] = n
	}
	rows.Close()
	for _, e := range []string{"npm", "pypi", "composer", "go", "maven", "nuget", "terraform", "opentofu", "helm"} {
		te := treeEco{Eco: e, Label: ecoLabel(e), Count: counts[e], Open: e == eco || t.Filter != ""}
		// While searching, only registries with a match open.
		t.Total += te.Count
		if te.Open {
			like := "%" + strings.NewReplacer("%", "", "_", "").Replace(t.Filter) + "%"
			rows, err := s.db.QueryContext(ctx, `SELECT name FROM meta WHERE eco=? AND name LIKE ? ORDER BY name LIMIT ?`, e, like, treeLimit+1)
			if err != nil {
				return t, err
			}
			found := false
			for rows.Next() {
				var n string
				if err := rows.Scan(&n); err != nil {
					rows.Close()
					return t, err
				}
				if len(te.Packages) == treeLimit {
					te.More = 1
					break
				}
				tp := treePkg{Name: n, Current: e == eco && n == name}
				found = found || tp.Current
				te.Packages = append(te.Packages, tp)
			}
			rows.Close()
			if e == eco && name != "" && !found {
				te.Packages = append([]treePkg{{Name: name, Current: true}}, te.Packages...)
			}
			for i := range te.Packages {
				if te.Packages[i].Current {
					for j, r := range rels {
						if j == 30 {
							break
						}
						te.Packages[i].Versions = append(te.Packages[i].Versions, treeVer{r.Version, r.Status, false})
					}
				}
			}
		}
		t.Ecos = append(t.Ecos, te)
	}
	return t, nil
}

func (s *Server) latestRequest(ctx context.Context, eco, name, version string) *exceptionRequest {
	var e exceptionRequest
	var decided int64
	err := s.db.QueryRowContext(ctx, `SELECT id, requester, status, decided_by, note, coalesce(decided_at,0) FROM requests
		WHERE eco=? AND name=? AND version=? ORDER BY id DESC LIMIT 1`, eco, name, version).Scan(&e.ID, &e.Requester, &e.Status, &e.DecidedBy, &e.Note, &decided)
	if err != nil {
		return nil
	}
	if decided > 0 {
		e.DecidedAt = time.Unix(decided, 0)
	}
	return &e
}

// decisionRule names the rule behind one decision. A person's exception reads as what it did.
func decisionRule(rule string, ok bool) string {
	if rule == "age" {
		return "" // no rule applied: the release is simply old enough
	}
	if rule == "override" {
		if ok {
			return "Allowed by a person"
		}
		return "Blocked by a person"
	}
	return ruleName(rule)
}
