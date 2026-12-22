package server

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/pratiquedev/pratique/internal/policy"

	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/tuf"
	"github.com/sigstore/sigstore-go/pkg/verify"
)

// Build provenance is a signed statement of where a release was built. A stolen publish token can
// upload anything, but it can't produce a signature from the project's own CI. So this checks the
// signature itself, against Sigstore's public trust root and transparency log, and that it covers the
// exact file the registry lists. Only that signed metadata is fetched, never the package, so it's safe
// for a release still in quarantine.

const (
	provenanceEvery   = time.Minute
	provenanceBatch   = 20
	provenanceBudget  = 30 * time.Second
	provenanceTries   = 5
	maxAttestation    = 16 << 20
	maxProvenanceKept = 3 // the newest releases of a package, which is what anyone is about to install
	// maxProvenanceQueued bounds a package that ships many prereleases, such as nightly builds.
	maxProvenanceQueued = 20
)

var repoPinRe = regexp.MustCompile(`^https://[A-Za-z0-9.-]+(/[A-Za-z0-9._~-]+)+$`)

// buildIdentity is what a verified signature says about the build.
type buildIdentity struct {
	Repo, Workflow, Commit string
}

// --- Queueing

// queueProvenance asks for a package's newest releases to be checked. It's on the metadata path, so
// a release already asked about is skipped from memory, without touching the database.
func (s *Server) queueProvenance(ctx context.Context, eco, name string, published map[string]time.Time) {
	// The newest stable releases, and any prerelease published among them: a stolen token can publish
	// an -rc as easily as a release, and a required repository must cover both.
	all := make([]string, 0, len(published))
	for v := range published {
		all = append(all, v)
	}
	sort.Slice(all, func(i, j int) bool { return published[all[i]].After(published[all[j]]) })
	var versions []string
	stable := 0
	for _, v := range all {
		if stable == maxProvenanceKept || len(versions) == maxProvenanceQueued {
			break
		}
		if !isPrerelease(eco, v) {
			stable++
		}
		versions = append(versions, v)
	}
	for _, v := range versions {
		key := eco + "\x00" + name + "\x00" + v
		if _, seen := s.provenanceQueued.LoadOrStore(key, true); seen {
			continue
		}
		if _, err := s.db.ExecContext(ctx, `INSERT INTO provenance (eco, name, version, status, repo, workflow, commit_sha, detail, attempts, published, checked_at)
			VALUES (?,?,?,'pending','','','','',0,?,0) ON CONFLICT DO NOTHING`, eco, name, v, published[v].Unix()); err != nil {
			slog.Warn("could not queue a provenance check", "name", name, "err", err)
			s.provenanceQueued.Delete(key)
		}
	}
}

// --- Checking

func (s *Server) runProvenanceChecks(ctx context.Context) error {
	rules, err := s.rules(ctx)
	if err != nil {
		return err
	}
	if rules[policy.ProvenanceInvalid].Mode == policy.ModeOff && rules[policy.ProvenanceRepo].Mode == policy.ModeOff {
		return nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT eco, name, version, attempts FROM provenance WHERE status='pending' ORDER BY attempts, published DESC LIMIT ?`, provenanceBatch)
	if err != nil {
		return err
	}
	type item struct {
		eco, name, version string
		attempts           int
	}
	var todo []item
	for rows.Next() {
		var it item
		if err := rows.Scan(&it.eco, &it.name, &it.version, &it.attempts); err != nil {
			rows.Close()
			return err
		}
		todo = append(todo, it)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	deadline := time.Now().Add(provenanceBudget)
	for _, it := range todo {
		if time.Now().After(deadline) {
			return nil
		}
		// An internal name never leaves, whichever way it got queued.
		if private, err := s.isPrivate(ctx, it.eco, it.name); err != nil {
			return err
		} else if private {
			if _, err := s.db.ExecContext(ctx, `DELETE FROM provenance WHERE eco=? AND name=? AND version=?`, it.eco, it.name, it.version); err != nil {
				return err
			}
			continue
		}
		status, id, detail, err := s.checkProvenance(ctx, it.eco, it.name, it.version)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			// Couldn't find out, which says nothing about the release.
			slog.Info("provenance check will be retried", "name", it.name, "version", it.version, "err", err)
			next, tries := "pending", it.attempts+1
			if tries >= provenanceTries {
				next = "unknown"
			}
			if _, err := s.db.ExecContext(ctx, `UPDATE provenance SET status=?, attempts=?, detail=?, checked_at=? WHERE eco=? AND name=? AND version=?`,
				next, tries, "the check couldn't finish", s.now().Unix(), it.eco, it.name, it.version); err != nil {
				return err
			}
			continue
		}
		if _, err := s.db.ExecContext(ctx, `UPDATE provenance SET status=?, repo=?, workflow=?, commit_sha=?, detail=?, checked_at=? WHERE eco=? AND name=? AND version=?`,
			status, id.Repo, id.Workflow, id.Commit, detail, s.now().Unix(), it.eco, it.name, it.version); err != nil {
			return err
		}
		if status == "invalid" && s.reachedUs(ctx, it.eco, it.name, it.version) {
			s.openIncident(ctx, policy.ProvenanceInvalid, it.eco, it.name, it.version, provenanceIncidentDetail[policy.ProvenanceInvalid])
		}
		if status == "verified" {
			if err := s.flagRepoChange(ctx, it.eco, it.name, it.version); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Server) flagRepoChange(ctx context.Context, eco, name, version string) error {
	rows, err := s.provenanceFor(ctx, eco, name)
	if err != nil {
		return err
	}
	if r, ok := rows[version]; ok && (r.ChangedFrom != "" || r.PinMismatch) && s.reachedUs(ctx, eco, name, version) {
		s.openIncident(ctx, policy.ProvenanceRepo, eco, name, version, provenanceIncidentDetail[policy.ProvenanceRepo])
	}
	return nil
}

// A provenance warning is an incident only once the release has reached us: downloaded, or listed by a
// project or build. Before that it's a signal on the package's page and in the policy, which holds the
// release when the rule blocks; serveArtifact opens the incident if a warned release is downloaded later.
var provenanceIncidentDetail = map[string]string{
	policy.ProvenanceInvalid: "its build provenance doesn't verify",
	policy.ProvenanceRepo:    "it was built from a different repository than expected",
}

func (s *Server) reachedUs(ctx context.Context, eco, name, version string) bool {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM (
		SELECT 1 AS x FROM events WHERE eco=? AND name=? AND version=? AND action='cleared'
		UNION ALL SELECT 1 FROM project_packages WHERE eco=? AND name=? AND version=?
		UNION ALL SELECT 1 FROM build_items WHERE eco=? AND name=? AND version=?) AS uses`,
		eco, name, version, eco, name, version, eco, name, version).Scan(&n)
	if err != nil {
		slog.Error("provenance incident check failed", "err", err, "name", name)
		return true // can't tell: flag it rather than miss it
	}
	return n > 0
}

// checkProvenance returns a release's status. An error means the answer isn't known yet.
func (s *Server) checkProvenance(ctx context.Context, eco, name, version string) (string, buildIdentity, string, error) {
	cached := preferCached(ctx)
	switch eco {
	case "npm":
		doc, err := s.npmLoad(cached, name)
		if err != nil {
			return "", buildIdentity{}, "", err
		}
		raw, ok := doc.versions[version]
		if !ok {
			return "none", buildIdentity{}, "the registry no longer lists this version", nil
		}
		var v struct {
			Dist struct {
				Integrity    string          `json:"integrity"`
				Attestations json.RawMessage `json:"attestations"`
			} `json:"dist"`
		}
		if json.Unmarshal(raw, &v) != nil || len(v.Dist.Attestations) == 0 || string(v.Dist.Attestations) == "null" {
			return "none", buildIdentity{}, "", nil
		}
		digest, ok := sriSHA512(v.Dist.Integrity)
		if !ok {
			return "none", buildIdentity{}, "the registry lists no sha512 for its file", nil
		}
		// Built from the configured registry, so a listing can't point this at another host.
		u := strings.TrimRight(s.conf().NPMUpstream, "/") + "/-/npm/v1/attestations/" + url.PathEscape(name) + "@" + url.PathEscape(version)
		body, found, err := s.fetchAttestation(ctx, u)
		if err != nil {
			return "", buildIdentity{}, "", err
		}
		if !found {
			return "invalid", buildIdentity{}, "the registry lists provenance, but has none to show", nil
		}
		bundles, err := npmSLSABundles(body)
		if err != nil {
			return "invalid", buildIdentity{}, "the provenance can't be read", nil
		}
		if len(bundles) == 0 {
			return "none", buildIdentity{}, "", nil
		}
		return s.verifyBundles(bundles, "sha512", digest)
	case "pypi":
		doc, err := s.pypiLoadDoc(cached, name)
		if err != nil {
			return "", buildIdentity{}, "", err
		}
		var file *pypiFile
		for i := range doc.Files {
			f := &doc.Files[i]
			if pypiInstallable(f.Filename) && pypiVersion(f.Filename) == version && f.Provenance != nil {
				file = f
				break
			}
		}
		if file == nil {
			return "none", buildIdentity{}, "", nil
		}
		digest, err := hex.DecodeString(file.Hashes["sha256"])
		if err != nil || len(digest) != 32 {
			return "none", buildIdentity{}, "the registry lists no sha256 for its file", nil
		}
		u := strings.TrimRight(s.conf().PyPIUpstream, "/") + "/integrity/" + url.PathEscape(name) + "/" + url.PathEscape(version) + "/" + url.PathEscape(file.Filename) + "/provenance"
		body, found, err := s.fetchAttestation(ctx, u)
		if err != nil {
			return "", buildIdentity{}, "", err
		}
		if !found {
			return "invalid", buildIdentity{}, "the registry lists provenance, but has none to show", nil
		}
		bundles, err := pep740Bundles(body)
		if err != nil {
			return "invalid", buildIdentity{}, "the provenance can't be read", nil
		}
		if len(bundles) == 0 {
			return "none", buildIdentity{}, "", nil
		}
		return s.verifyBundles(bundles, "sha256", digest)
	}
	return "none", buildIdentity{}, "", nil
}

// verifyBundles passes if any bundle verifies: a release can carry several, such as from a rebuild.
func (s *Server) verifyBundles(bundles [][]byte, algorithm string, digest []byte) (string, buildIdentity, string, error) {
	verifyOne := s.verifyAttestation
	if verifyOne == nil {
		verifyOne = s.verifySigstore
	}
	for _, b := range bundles {
		id, err := verifyOne(b, algorithm, digest)
		if errors.Is(err, errTrustRootUnavailable) {
			return "", buildIdentity{}, "", err
		}
		if err == nil {
			return "verified", id, "", nil
		}
		slog.Warn("build provenance didn't verify", "err", err)
	}
	return "invalid", buildIdentity{}, "the signature doesn't verify, or doesn't cover this file", nil
}

func (s *Server) fetchAttestation(ctx context.Context, u string) ([]byte, bool, error) {
	if !s.upstreamAllowed(u) {
		return nil, false, errors.New("that host isn't an upstream")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("User-Agent", "pratique/0.1")
	req.Header.Set("Accept", "application/json")
	resp, err := s.http.Do(req)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("upstream returned %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAttestation+1))
	if err != nil {
		return nil, false, err
	}
	if len(body) > maxAttestation {
		return nil, false, errors.New("the provenance is too large")
	}
	return body, true, nil
}

func sriSHA512(integrity string) ([]byte, bool) {
	for _, part := range strings.Fields(integrity) {
		if b64, ok := strings.CutPrefix(part, "sha512-"); ok {
			if d, err := base64.StdEncoding.DecodeString(b64); err == nil && len(d) == 64 {
				return d, true
			}
		}
	}
	return nil, false
}

// npmSLSABundles picks the build provenance out of npm's attestations. npm's own publish attestation
// is signed with npm's key, and says nothing about where the code was built.
func npmSLSABundles(body []byte) ([][]byte, error) {
	var doc struct {
		Attestations []struct {
			PredicateType string          `json:"predicateType"`
			Bundle        json.RawMessage `json:"bundle"`
		} `json:"attestations"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	var out [][]byte
	for _, a := range doc.Attestations {
		if strings.HasPrefix(a.PredicateType, "https://slsa.dev/provenance/") && len(a.Bundle) > 0 {
			out = append(out, a.Bundle)
		}
	}
	return out, nil
}

// pep740Bundles rewrites PyPI's attestation format as Sigstore bundles. They hold the same material,
// the certificate, log entries and signed envelope, under different names.
func pep740Bundles(body []byte) ([][]byte, error) {
	var doc struct {
		Bundles []struct {
			Attestations []struct {
				Material struct {
					Certificate string            `json:"certificate"`
					Entries     []json.RawMessage `json:"transparency_entries"`
				} `json:"verification_material"`
				Envelope struct {
					Statement string `json:"statement"`
					Signature string `json:"signature"`
				} `json:"envelope"`
			} `json:"attestations"`
		} `json:"attestation_bundles"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	var out [][]byte
	for _, group := range doc.Bundles {
		for _, a := range group.Attestations {
			b, err := json.Marshal(map[string]any{
				"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
				"verificationMaterial": map[string]any{
					"certificate": map[string]string{"rawBytes": a.Material.Certificate},
					"tlogEntries": a.Material.Entries,
				},
				"dsseEnvelope": map[string]any{
					"payload":     a.Envelope.Statement,
					"payloadType": "application/vnd.in-toto+json",
					"signatures":  []map[string]string{{"sig": a.Envelope.Signature}},
				},
			})
			if err != nil {
				return nil, err
			}
			out = append(out, b)
		}
	}
	return out, nil
}

var errTrustRootUnavailable = errors.New("sigstore's trust root is unavailable")

// sigstoreVerifier is built once, and refreshes its trust root by itself.
type sigstoreVerifier struct {
	mu sync.Mutex
	v  *verify.Verifier
}

func (s *Server) verifierInstance() (*verify.Verifier, error) {
	s.sigstore.mu.Lock()
	defer s.sigstore.mu.Unlock()
	if s.sigstore.v != nil {
		return s.sigstore.v, nil
	}
	opts := tuf.DefaultOptions()
	opts.CachePath = filepath.Join(s.cfg.DataDir, "sigstore-tuf")
	trust, err := root.NewLiveTrustedRoot(opts)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errTrustRootUnavailable, err)
	}
	v, err := verify.NewVerifier(trust, verify.WithSignedCertificateTimestamps(1), verify.WithTransparencyLog(1), verify.WithObserverTimestamps(1))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errTrustRootUnavailable, err)
	}
	s.sigstore.v = v
	return v, nil
}

func (s *Server) verifySigstore(raw []byte, algorithm string, digest []byte) (buildIdentity, error) {
	v, err := s.verifierInstance()
	if err != nil {
		return buildIdentity{}, err
	}
	b := &bundle.Bundle{Bundle: new(protobundle.Bundle)}
	if err := b.UnmarshalJSON(raw); err != nil {
		return buildIdentity{}, fmt.Errorf("reading the bundle: %w", err)
	}
	// Any signer is accepted here on purpose. A valid signature says who built it, and the repository it
	// names is what gets compared with the last release and any repository you've required.
	identity, err := verify.NewShortCertificateIdentity("", ".+", "", ".+")
	if err != nil {
		return buildIdentity{}, err
	}
	res, err := v.Verify(b, verify.NewPolicy(verify.WithArtifactDigest(algorithm, digest), verify.WithCertificateIdentity(identity)))
	if err != nil {
		return buildIdentity{}, err
	}
	if res.Signature == nil || res.Signature.Certificate == nil {
		return buildIdentity{}, errors.New("the signature has no signing certificate")
	}
	c := res.Signature.Certificate
	return buildIdentity{Repo: c.SourceRepositoryURI, Workflow: c.BuildConfigURI, Commit: c.SourceRepositoryDigest}, nil
}

// --- What's known

// provenanceFor returns a package's checked releases, and works out where a release's repository
// differs from the verified release before it, or from a repository someone has required.
func (s *Server) provenanceFor(ctx context.Context, eco, name string) (map[string]policy.Provenance, error) {
	var pin string
	var pinnedAt int64
	if err := s.db.QueryRowContext(ctx, `SELECT repo, created_at FROM package_repos WHERE eco=? AND name=?`, eco, name).Scan(&pin, &pinnedAt); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, `SELECT version, status, repo, workflow, commit_sha, detail, published FROM provenance WHERE eco=? AND name=? ORDER BY published`, eco, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]policy.Provenance{}
	last := ""
	for rows.Next() {
		var p policy.Provenance
		var published int64
		if err := rows.Scan(&p.Version, &p.Status, &p.Repo, &p.Workflow, &p.Commit, &p.Detail, &published); err != nil {
			return nil, err
		}
		p.Published = time.Unix(published, 0)
		if p.Status == "verified" {
			if last != "" && !strings.EqualFold(last, p.Repo) {
				p.ChangedFrom = last
			}
			last = p.Repo
		}
		// A required repository applies to what's published after it was set.
		if pin != "" && published >= pinnedAt && (p.Status == "verified" || p.Status == "none" || p.Status == "unknown") && !strings.EqualFold(pin, p.Repo) {
			p.PinMismatch = true
		}
		out[p.Version] = p
	}
	return out, rows.Err()
}

// uiPinRepo requires a package's new releases to be built from one repository.
func (s *Server) uiPinRepo(w http.ResponseWriter, r *http.Request) {
	eco, name := r.PostFormValue("eco"), policy.NormalizeName(r.PostFormValue("eco"), r.PostFormValue("name"))
	repo := strings.TrimRight(strings.TrimSpace(r.PostFormValue("repo")), "/")
	if !validName(eco, name) || (eco != "npm" && eco != "pypi") {
		s.message(w, r, http.StatusBadRequest, "That wasn't saved", "npm and Python packages can have a required repository.")
		return
	}
	back := "/packages/" + eco + "/" + name
	ctx := r.Context()
	if repo == "" {
		if _, err := s.db.ExecContext(ctx, `DELETE FROM package_repos WHERE eco=? AND name=?`, eco, name); err != nil {
			s.serverError(w, r, err)
			return
		}
		s.logEvent(ctx, event{Actor: actorOf(r), IP: s.clientIP(r), Eco: eco, Name: name, Action: "setting", Rule: "required-repo", Detail: "required repository removed"})
		noticeRedirect(w, r, back, "repo-removed")
		return
	}
	if !repoPinRe.MatchString(repo) {
		s.message(w, r, http.StatusBadRequest, "That wasn't saved", "Enter the repository's full address, such as https://github.com/acme/widget.")
		return
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO package_repos (eco, name, repo, actor, created_at) VALUES (?,?,?,?,?)
		ON CONFLICT (eco, name) DO UPDATE SET repo=excluded.repo, actor=excluded.actor, created_at=excluded.created_at`, eco, name, repo, actorOf(r), s.now().Unix())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.logEvent(ctx, event{Actor: actorOf(r), IP: s.clientIP(r), Eco: eco, Name: name, Action: "setting", Rule: "required-repo", Detail: "required repository set to " + repo})
	noticeRedirect(w, r, back, "repo-saved")
}
