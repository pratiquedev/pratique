package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/pratiquedev/pratique/internal/policy"
)

const (
	simulateWindow      = 30 * 24 * time.Hour
	simulateMaxPackages = 150
)

// versionInfo is what a registry says about one version.
type versionInfo struct {
	Published time.Time
	Facts     policy.Facts
}

// packageVersions gives one view of a package's versions for every registry.
func (s *Server) packageVersions(ctx context.Context, eco, name string) (map[string]versionInfo, error) {
	out := map[string]versionInfo{}
	switch eco {
	case "composer":
		versions, err := s.composerLoad(ctx, name)
		if err != nil {
			return nil, err
		}
		for _, v := range versions {
			out[v.Version] = versionInfo{v.Published, v.Facts}
		}
	case "go":
		return s.goLoad(ctx, name)
	case "maven":
		return s.mavenVersions(ctx, name)
	case "nuget":
		return s.nugetVersions(ctx, name)
	case "terraform", "opentofu":
		return s.terraformVersions(ctx, eco, name)
	case "helm":
		return s.helmVersions(ctx, name)
	case "npm":
		doc, err := s.npmLoad(ctx, name)
		if err != nil {
			return nil, err
		}
		facts := doc.factsFor(s.now())
		for v := range doc.versions {
			out[v] = versionInfo{doc.published(v), facts[v]}
		}
	case "pypi":
		doc, err := s.pypiLoadDoc(ctx, name)
		if err != nil {
			return nil, err
		}
		rules, err := s.rules(ctx)
		if err != nil {
			return nil, err
		}
		facts := pypiFacts(doc, s.pypiLicense(ctx, name, rules["license"].Param), s.now())
		for _, f := range doc.Files {
			if !pypiInstallable(f.Filename) {
				continue
			}
			v := pypiVersion(f.Filename)
			info := out[v]
			if t := f.uploaded(); t.After(info.Published) {
				info.Published = t
			}
			info.Facts = facts[v]
			out[v] = info
		}
	default:
		return nil, errNotFound
	}
	return out, nil
}

// artifactFor resolves the file to inspect for a version. A Python release can have dozens of
// files, so this picks what most installs get: a universal wheel, or else the source archive.
func (s *Server) artifactFor(ctx context.Context, eco, name, version string) (artifactReq, error) {
	switch eco {
	case "npm":
		doc, err := s.npmLoad(ctx, name)
		if err != nil {
			return artifactReq{}, err
		}
		raw, ok := doc.versions[version]
		if !ok {
			return artifactReq{}, errors.New("no such version")
		}
		var v struct {
			Dist struct {
				Tarball   string `json:"tarball"`
				Integrity string `json:"integrity"`
				Shasum    string `json:"shasum"`
			} `json:"dist"`
		}
		if err := json.Unmarshal(raw, &v); err != nil {
			return artifactReq{}, err
		}
		declared := ""
		switch {
		case strings.HasPrefix(v.Dist.Integrity, "sha512-"):
			declared = v.Dist.Integrity
		case v.Dist.Shasum != "":
			declared = "sha1-" + v.Dist.Shasum
		}
		return artifactReq{Eco: eco, Name: name, Version: version, File: npmFile(v.Dist.Tarball),
			UpstreamURL: v.Dist.Tarball, Declared: declared, Published: doc.published(version)}, nil
	case "pypi":
		doc, err := s.pypiLoadDoc(ctx, name)
		if err != nil {
			return artifactReq{}, err
		}
		var best *pypiFile
		bestRank := 99
		for i := range doc.Files {
			f := &doc.Files[i]
			if pypiVersion(f.Filename) != version {
				continue
			}
			rank := 4
			switch {
			case strings.HasSuffix(f.Filename, "-none-any.whl"):
				rank = 0
			case strings.HasSuffix(f.Filename, ".tar.gz"):
				rank = 1
			case strings.HasSuffix(f.Filename, ".zip"):
				rank = 2
			case strings.HasSuffix(f.Filename, ".whl"):
				rank = 3
			}
			if rank < bestRank {
				best, bestRank = f, rank
			}
		}
		if best == nil {
			return artifactReq{}, errors.New("no such version")
		}
		a := artifactReq{Eco: eco, Name: name, Version: version, File: best.Filename, UpstreamURL: best.URL, Published: best.uploaded()}
		if h := best.Hashes["sha256"]; h != "" {
			a.Declared = "sha256-" + h
		}
		if best.Size != nil {
			a.Size = *best.Size
		}
		return a, nil
	case "composer":
		versions, err := s.composerLoad(ctx, name)
		if err != nil {
			return artifactReq{}, err
		}
		for _, v := range versions {
			if v.Version == version {
				if v.DistURL == "" {
					return artifactReq{}, errors.New("this release has no downloadable archive")
				}
				return artifactReq{Eco: eco, Name: name, Version: version, File: version + ".zip",
					UpstreamURL: composerFetchURL(v.DistURL), Declared: composerDeclared(v), Published: v.Published}, nil
			}
		}
	}
	if eco == "go" {
		return s.goArtifact(ctx, name, version, ".zip")
	}
	if eco == "nuget" {
		return s.nugetArtifact(ctx, name, version)
	}
	if tfEco(eco) {
		// A provider has one archive a platform. The one most builds run on stands for the version.
		a, _, err := s.terraformArtifact(ctx, eco, name, version, "linux", "amd64")
		return a, err
	}
	if g, a, ok := strings.Cut(name, ":"); ok && eco == "maven" {
		return s.mavenArtifact(ctx, mavenPath{Group: g, Artifact: a, Version: version, File: a + "-" + version + ".jar"})
	}
	return artifactReq{}, errors.New("no such version")
}

type simRow struct {
	Eco, Name, Version string
	Reason             string
	Downloads          int
	Actors             []string
	Last               time.Time
}

type pulledVersion struct {
	eco, name, version string
	downloads          int
	actors             map[string]bool
	first, last        int64
}

// recentPulls returns what clients actually downloaded from upstream registries lately.
func (s *Server) recentPulls(ctx context.Context) ([]*pulledVersion, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT eco, name, version, actor, count(*), min(ts), max(ts) FROM events
		WHERE action='cleared' AND rule<>'private' AND ts>? GROUP BY eco, name, version, actor`, s.now().Add(-simulateWindow).Unix())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byKey := map[string]*pulledVersion{}
	var out []*pulledVersion
	for rows.Next() {
		var eco, name, version, actor string
		var n int
		var first, last int64
		if err := rows.Scan(&eco, &name, &version, &actor, &n, &first, &last); err != nil {
			return nil, err
		}
		key := eco + "\x00" + name + "\x00" + version
		p := byKey[key]
		if p == nil {
			p = &pulledVersion{eco: eco, name: name, version: version, actors: map[string]bool{}, first: first, last: last}
			byKey[key] = p
			out = append(out, p)
		}
		p.downloads += n
		p.actors[actor] = true
		p.first = min(p.first, first)
		p.last = max(p.last, last)
	}
	return out, rows.Err()
}

// uiSimulate shows what a proposed setting would have done to the last 30 days of real downloads.
// It changes nothing. Rules are judged with today's data, and quarantine with each file's age when
// it was pulled, because a window's effect depends on when the download happened.
func (s *Server) uiSimulate(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	pulls, err := s.recentPulls(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	code := q.Get("code")
	page := map[string]any{"Pulled": len(pulls)}
	var proposed policy.Rule
	var window time.Duration
	scopeEco := ""
	if code != "" {
		rules, err := s.rules(ctx)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		var ok bool
		if proposed, ok = rules[code]; !ok {
			s.message(w, r, http.StatusBadRequest, "No such rule", "Go back to Settings and choose a rule to preview.")
			return
		}
		mode := q.Get("mode")
		if !proposed.ValidMode(mode) {
			modes := proposed.ModeList()
			mode = modes[len(modes)-1] // its strictest, or for fast-tracking, turned on
		}
		proposed.Mode = mode
		if proposed.ParamLabel != "" && q.Has("param") {
			proposed.Param = strings.TrimSpace(q.Get("param"))
		}
		page["RuleLabel"], page["Mode"], page["Param"] = proposed.Label, mode, proposed.Param
	} else {
		scopeEco = q.Get("eco")
		var ok bool
		window, ok = formWindow(q.Get("value"), q.Get("unit"), maxQuarantine)
		if ecoLabel(scopeEco) == "" || !ok {
			s.message(w, r, http.StatusBadRequest, "That preview isn't valid", "Go back to Settings, and enter a whole number from 0 up to 365 days.")
			return
		}
		page["Window"], page["RegistryLabel"] = window, ecoLabel(scopeEco)
	}

	// A preview looks back at the last 30 days, so it can use what's cached rather than wait on upstream
	// for each package in turn.
	result := s.runSimulation(preferCached(ctx), pulls, code, proposed, window, scopeEco)
	shown := result.Rows
	if len(shown) > 200 {
		shown = shown[:200]
	}
	actorList := result.Actors
	rows, downloads, truncated, unreadable, caughtMalware := result.Rows, result.Downloads, result.Truncated, result.Unreadable, result.Caught
	page["Rows"], page["Total"], page["Downloads"], page["Actors"] = shown, len(rows), downloads, actorList
	page["Truncated"], page["Unreadable"], page["CaughtMalware"] = truncated, unreadable, caughtMalware
	page["Limit"] = simulateMaxPackages
	s.render(w, r, http.StatusOK, "simulate", "Preview", page)
}

type simOutcome struct {
	Rows       []simRow
	Actors     []string
	Downloads  int
	Unreadable int
	Caught     int
	Truncated  bool
}

// simSlots limits previews in progress. Each one reads the metadata of up to many packages, and any
// signed-in viewer or AI agent can start one.
var simSlots = make(chan struct{}, 2)

// runSimulation judges recent downloads under a proposed rule, or a proposed quarantine window. It
// changes nothing, and the UI and AI tools both use it, so they can't disagree.
func (s *Server) runSimulation(ctx context.Context, pulls []*pulledVersion, code string, proposed policy.Rule, window time.Duration, scopeEco string) simOutcome {
	select {
	case simSlots <- struct{}{}:
		defer func() { <-simSlots }()
	case <-ctx.Done():
		return simOutcome{}
	}
	byPackage := map[string][]*pulledVersion{}
	var order []string
	for _, p := range pulls {
		if scopeEco != "" && p.eco != scopeEco {
			continue
		}
		key := p.eco + "\x00" + p.name
		if byPackage[key] == nil {
			order = append(order, key)
		}
		byPackage[key] = append(byPackage[key], p)
	}
	sort.Slice(order, func(i, j int) bool { return len(byPackage[order[i]]) > len(byPackage[order[j]]) })
	truncated := len(order) > simulateMaxPackages
	if truncated {
		order = order[:simulateMaxPackages]
	}

	var rows []simRow
	unreadable, caughtMalware := 0, 0
	actors := map[string]bool{}
	downloads := 0
	for _, key := range order {
		list := byPackage[key]
		eco, name := list[0].eco, list[0].name
		versions, err := s.packageVersions(ctx, eco, name)
		if err != nil {
			unreadable++
			continue
		}
		pol, err := s.policyFor(ctx, eco, name)
		if err != nil {
			unreadable++
			continue
		}
		// Quarantine isn't what's being compared in a rule preview, so it's taken out of both sides.
		pol.Quarantine = 0
		current := pol.Rules
		next := make(map[string]policy.Rule, len(current))
		for k, v := range current {
			next[k] = v
		}
		if code != "" {
			next[code] = proposed
		}
		for _, p := range list {
			info, known := versions[p.version]
			if !known {
				continue // no longer published, so there's nothing to judge
			}
			reason := ""
			if code != "" {
				pol.Rules = current
				before := pol.Check(p.version, info.Published, info.Facts)
				pol.Rules = next
				if code == "typosquat" && pol.TyposquatOf == "" {
					pol.TyposquatOf = policy.TyposquatTarget(eco, name)
				}
				after := pol.Check(p.version, info.Published, info.Facts)
				if before.OK && !after.OK {
					reason = after.Reason
				}
			} else if !info.Published.IsZero() {
				if until := info.Published.Add(window); time.Unix(p.first, 0).Before(until) {
					reason = fmt.Sprintf("pulled %s after release", span(time.Unix(p.first, 0).Sub(info.Published)))
					for _, m := range pol.Malware {
						if m.Matches(p.version) {
							caughtMalware++
							reason += ", and later reported as malware (" + m.ID + ")"
							break
						}
					}
				}
			}
			if reason == "" {
				continue
			}
			names := make([]string, 0, len(p.actors))
			for a := range p.actors {
				names = append(names, a)
				actors[a] = true
			}
			sort.Strings(names)
			downloads += p.downloads
			rows = append(rows, simRow{eco, name, p.version, titleCase(reason), p.downloads, names, time.Unix(p.last, 0)})
		}
		if code != "" {
			pol.Rules = current
		}
	}
	if unreadable > 0 {
		slog.Info("policy preview skipped packages it couldn't read", "count", unreadable)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Downloads > rows[j].Downloads })
	actorList := make([]string, 0, len(actors))
	for a := range actors {
		actorList = append(actorList, a)
	}
	sort.Strings(actorList)
	return simOutcome{Rows: rows, Actors: actorList, Downloads: downloads, Unreadable: unreadable, Caught: caughtMalware, Truncated: truncated}
}
