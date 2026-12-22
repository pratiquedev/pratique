package server

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pratiquedev/pratique/internal/policy"
)

// The registry dates a module's versions when it reads the repository, and it reads it again from
// time to time. Every version then has a new date, although nothing was published. So Pratique keeps
// its own record of which commit each version is, and since when:
//
//   - A version that is still the commit Pratique first saw keeps the date of that first sight.
//   - GitHub says when a commit was merged into the default branch, and a repository's owner can't
//     set that date. A version at such a commit is as old as the merge.
//   - A version that now names another commit starts its wait again, whatever the registry says.

const (
	// How long a version list waits for the record of a module's commits. The rest is done behind it.
	terraformWatchWait    = 4 * time.Second
	terraformWatchWorkers = 4
	terraformWatchMax     = 5 * time.Minute
	githubLimitPause      = 15 * time.Minute
)

var errGitHubLimit = errors.New("GitHub's rate limit is used up")

type moduleCommit struct {
	Repo, Commit   string
	Seen, Merged   int64
	Checked, Moved bool
}

func (s *Server) moduleCommits(ctx context.Context, eco, name string) (map[string]moduleCommit, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT version, repo, commit_sha, seen_at, merged_at, checked, moved FROM module_commits WHERE eco=? AND name=?`, eco, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]moduleCommit{}
	for rows.Next() {
		var v string
		var c moduleCommit
		var checked, moved int
		if err := rows.Scan(&v, &c.Repo, &c.Commit, &c.Seen, &c.Merged, &checked, &moved); err != nil {
			return nil, err
		}
		c.Checked, c.Moved = checked != 0, moved != 0
		out[v] = c
	}
	return out, rows.Err()
}

// recordModuleCommit keeps which commit a module version is. It reports true when the version named
// another commit before: a moved tag. An exception granted for the old commit doesn't cover the new one.
func (s *Server) recordModuleCommit(ctx context.Context, eco, name, version, repo, commit string) (bool, error) {
	now := s.now().Unix()
	if _, err := s.db.ExecContext(ctx, `INSERT INTO module_commits (eco, name, version, repo, commit_sha, seen_at) VALUES (?,?,?,?,?,?) ON CONFLICT (eco, name, version) DO NOTHING`,
		eco, name, version, repo, commit, now); err != nil {
		return false, err
	}
	res, err := s.db.ExecContext(ctx, `UPDATE module_commits SET repo=?, commit_sha=?, seen_at=?, merged_at=0, checked=0, moved=1 WHERE eco=? AND name=? AND version=? AND commit_sha<>?`,
		repo, commit, now, eco, name, version, commit)
	if err != nil {
		return false, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return false, nil
	}
	slog.Warn("a module version now names another commit, so it waits out quarantine again", "name", name, "version", version, "commit", commit)
	if _, err := s.db.ExecContext(ctx, `DELETE FROM overrides WHERE eco=? AND name=? AND version=? AND action='allow'`, eco, name, version); err != nil {
		return true, err
	}
	s.forgetBlocked()
	return true, nil
}

// githubMerged asks GitHub when a commit was merged into its repository's default branch. Zero means
// it wasn't merged through a pull request, so there is no date an owner couldn't have chosen.
func (s *Server) githubMerged(ctx context.Context, repo, commit string) (int64, error) {
	u := s.githubAPI + "/repos/" + repo + "/commits/" + commit + "/pulls?per_page=100"
	if !s.upstreamAllowed(u) {
		return 0, fmt.Errorf("unexpected host: %s", u)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", "pratique/0.1")
	req.Header.Set("Accept", "application/vnd.github+json")
	if token := s.conf().GitHubToken; token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := s.http.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound, http.StatusUnprocessableEntity:
		return 0, nil
	case http.StatusForbidden, http.StatusTooManyRequests:
		return 0, errGitHubLimit
	default:
		return 0, fmt.Errorf("GitHub returned %d", resp.StatusCode)
	}
	var prs []struct {
		MergedAt    time.Time `json:"merged_at"`
		MergeCommit string    `json:"merge_commit_sha"`
		Base        struct {
			Ref  string `json:"ref"`
			Repo struct {
				Default string `json:"default_branch"`
			} `json:"repo"`
		} `json:"base"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxTerraformSmall)).Decode(&prs); err != nil {
		return 0, fmt.Errorf("reading GitHub's pull requests of %s: %w", repo, err)
	}
	for _, pr := range prs {
		if !pr.MergedAt.IsZero() && pr.MergeCommit == commit && pr.Base.Ref != "" && pr.Base.Ref == pr.Base.Repo.Default {
			return pr.MergedAt.Unix(), nil
		}
	}
	return 0, nil
}

// moduleDates gives each version of a module the oldest date Pratique can stand behind. A version
// list waits a few seconds for the records it needs, and the rest are made behind it.
func (s *Server) moduleDates(ctx context.Context, eco, name string, dates map[string]time.Time, source moduleSource) error {
	recs, err := s.moduleCommits(ctx, eco, name)
	if err != nil {
		return err
	}
	pol, err := s.policyFor(ctx, eco, name)
	if err != nil {
		return err
	}
	if todo := s.moduleTodo(dates, recs, pol.Quarantine); len(todo) > 0 && !cachedIsEnough(ctx) {
		done := s.watchModule(eco, name, todo, recs, source)
		// Only an answer from GitHub can change what this list offers, so only that is waited for.
		if slices.ContainsFunc(todo, func(t moduleTask) bool { return t.Prove }) {
			select {
			case <-done:
			case <-time.After(terraformWatchWait):
			case <-ctx.Done():
				return ctx.Err()
			}
			if recs, err = s.moduleCommits(ctx, eco, name); err != nil {
				return err
			}
		}
	}
	for v, rec := range recs {
		at, ok := dates[v]
		if !ok {
			continue
		}
		seen := time.Unix(rec.Seen, 0)
		switch {
		case rec.Moved:
			if seen.After(at) {
				dates[v] = seen
			}
		case rec.Merged > 0 && rec.Merged < rec.Seen:
			seen = time.Unix(rec.Merged, 0)
			fallthrough
		default:
			if seen.Before(at) {
				dates[v] = seen
			}
		}
	}
	return nil
}

type moduleTask struct {
	Version string
	Prove   bool // ask GitHub when its commit was merged
}

// moduleTodo lists the versions with no record yet, and those still in quarantine that GitHub hasn't
// been asked about. The newest come first, because those are the ones a client wants.
func (s *Server) moduleTodo(dates map[string]time.Time, recs map[string]moduleCommit, quarantine time.Duration) []moduleTask {
	cutoff := s.now().Add(-quarantine)
	ask := s.conf().ModuleCommitAge && s.now().Unix() > s.githubLimited.Load()
	var todo []moduleTask
	for v, at := range dates {
		rec, ok := recs[v]
		if ok && !rec.Moved && time.Unix(rec.Seen, 0).Before(at) {
			at = time.Unix(rec.Seen, 0)
		}
		prove := ask && at.After(cutoff) && !rec.Checked && !rec.Moved
		if !ok || prove {
			todo = append(todo, moduleTask{v, prove})
		}
	}
	sort.Slice(todo, func(i, j int) bool {
		if c, ok := policy.CompareVersions(todo[i].Version, todo[j].Version); ok {
			return c > 0
		}
		return todo[i].Version > todo[j].Version
	})
	return todo
}

// moduleSource asks a registry which repository and commit a module version is.
type moduleSource func(ctx context.Context, name, version string) (repo, commit string, err error)

// watchModule records the commits of a module's versions, one run at a time for each module.
func (s *Server) watchModule(eco, name string, todo []moduleTask, recs map[string]moduleCommit, source moduleSource) <-chan struct{} {
	done := make(chan struct{})
	if running, loaded := s.watching.LoadOrStore(eco+"/"+name, done); loaded {
		return running.(chan struct{})
	}
	go func() {
		defer close(done)
		defer s.watching.Delete(eco + "/" + name)
		ctx, cancel := context.WithTimeout(context.Background(), terraformWatchMax)
		defer cancel()
		slots := make(chan struct{}, terraformWatchWorkers)
		var wg sync.WaitGroup
		for _, task := range todo {
			v := task.Version
			slots <- struct{}{}
			wg.Add(1)
			go func() {
				defer func() { <-slots; wg.Done() }()
				rec, known := recs[v]
				if !known {
					repo, commit, err := source(ctx, name, v) // which also records it
					if err != nil {
						slog.Debug("could not read a module version's commit", "name", name, "version", v, "err", err)
						return
					}
					rec = moduleCommit{Repo: repo, Commit: commit}
				}
				if !task.Prove || s.now().Unix() <= s.githubLimited.Load() {
					return
				}
				merged, err := s.githubMerged(ctx, rec.Repo, rec.Commit)
				if errors.Is(err, errGitHubLimit) {
					if s.githubLimited.Swap(s.now().Add(githubLimitPause).Unix()) < s.now().Unix() {
						slog.Warn("GitHub refuses more questions for now, so some module versions keep the registry's date: set PRATIQUE_GITHUB_TOKEN for a higher limit")
					}
					return
				}
				if err != nil {
					slog.Debug("could not ask GitHub about a commit", "repo", rec.Repo, "err", err)
					return
				}
				if _, err := s.db.ExecContext(ctx, `UPDATE module_commits SET merged_at=?, checked=1 WHERE eco=? AND name=? AND version=? AND commit_sha=?`, merged, eco, name, v, rec.Commit); err != nil {
					slog.Debug("could not keep a commit's merge date", "err", err)
				}
			}()
		}
		wg.Wait()
	}()
	return done
}

// loadLinkKey returns the key that signs download links. It lives in the database, so every replica
// signs with the same one and nobody has to configure it.
func (s *Server) loadLinkKey(ctx context.Context) ([]byte, error) {
	fresh := make([]byte, 32)
	if _, err := rand.Read(fresh); err != nil {
		return nil, err
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO server_keys (name, value) VALUES ('download-links', ?) ON CONFLICT (name) DO NOTHING`, hex.EncodeToString(fresh)); err != nil {
		return nil, err
	}
	var value string
	if err := s.db.QueryRowContext(ctx, `SELECT value FROM server_keys WHERE name='download-links'`).Scan(&value); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	return hex.DecodeString(value)
}

// redated finds the versions of a module that the registry dated together and that are held for it.
// One release has one date. Three or more versions dated within the same hour is the registry reading
// the repository again, and those dates say nothing about how old the versions are.
func redated(eco, name string, rels []release) (held []release, at time.Time) {
	if !tfEco(eco) || !terraformIsModule(name) {
		return nil, time.Time{}
	}
	groups := map[time.Time][]release{}
	for _, rel := range rels {
		if rel.Verdict.Rule == "quarantine" && !rel.Verdict.Until.IsZero() {
			hour := rel.Published.Truncate(time.Hour)
			groups[hour] = append(groups[hour], rel)
		}
	}
	for hour, g := range groups {
		if len(g) >= 3 && len(g) > len(held) {
			held, at = g, hour
		}
	}
	return held, at
}

// uiAcceptRedated allows the versions a registry dated again, at the commits they are now, until
// their quarantine would have ended. Versions published later still wait.
func (s *Server) uiAcceptRedated(w http.ResponseWriter, r *http.Request) {
	defer s.forgetBlocked()
	ctx := r.Context()
	eco, name := r.PostFormValue("eco"), policy.NormalizeName(r.PostFormValue("eco"), r.PostFormValue("name"))
	reason := strings.TrimSpace(r.PostFormValue("reason"))
	if !validName(eco, name) {
		s.message(w, r, http.StatusBadRequest, "Those versions weren't accepted", "The package name isn't valid.")
		return
	}
	if reason == "" || len(reason) > 400 {
		s.message(w, r, http.StatusBadRequest, "Add a reason", "Say in up to 400 characters why you trust these versions, so the audit log explains it.")
		return
	}
	rels, err := s.releases(ctx, eco, name)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	held, at := redated(eco, name, rels)
	if len(held) == 0 {
		s.message(w, r, http.StatusConflict, "Nothing to accept", "No versions of this module are held for a date the registry gave them together.")
		return
	}
	reason = "The registry dated these versions again on " + at.UTC().Format("2006-01-02") + ". " + reason
	for _, rel := range held {
		if s.managedException(eco, name, rel.Version) {
			continue
		}
		if err := s.saveOverride(ctx, s.db, eco, name, rel.Version, "allow", reason, actorOf(r), actorOf(r), rel.Verdict.Until.Unix()); err != nil {
			s.serverError(w, r, err)
			return
		}
		s.logEvent(ctx, event{Actor: actorOf(r), IP: s.clientIP(r), Eco: eco, Name: name, Version: rel.Version, Action: "override", Rule: "allow", Detail: reason})
	}
	noticeRedirect(w, r, pkgPath(eco, name), "versions-accepted")
}
