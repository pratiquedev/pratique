package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/pratiquedev/pratique/internal/policy"
)

func TestProvenanceIsVerifiedWithoutFetchingThePackage(t *testing.T) {
	w := provenanceWorld(t, "signed", "https://github.com/acme/signed")
	w.packument("signed")
	before := w.upstream.Load()
	if err := w.s.runProvenanceChecks(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := w.upstream.Load() - before; got != 2 {
		t.Fatalf("expected one attestation request per release, got %d", got)
	}
	var stored int
	w.s.db.QueryRow(`SELECT count(*) FROM artifacts WHERE name='signed'`).Scan(&stored)
	if stored != 0 {
		t.Fatal("checking provenance must not download the package")
	}
	if got := provenanceStatus(w, "signed", "1.0.1"); got != "verified" {
		t.Fatalf("status %q", got)
	}
	_, page := w.page(w.adminBrowser(), "/packages/npm/signed?tab=provenance")
	for _, want := range []string{"Verified build", "github.com/acme/signed", "abcdef012345"} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %q", want)
		}
	}
	// Only once per release.
	before = w.upstream.Load()
	w.checkProvenanceNow("signed")
	if got := w.upstream.Load() - before; got > 1 {
		t.Fatalf("checked again: %d", got)
	}
}

func TestForgedProvenanceIsFlagged(t *testing.T) {
	w := provenanceWorld(t, "forged", "")
	w.checkProvenanceNow("forged")
	if got := provenanceStatus(w, "forged", "1.0.0"); got != "invalid" {
		t.Fatalf("status %q", got)
	}
	if w.incidents(policy.ProvenanceInvalid) != 0 {
		t.Fatal("nothing downloaded it yet, so it's a warning, not an incident")
	}
	if code, _ := w.get("/npm/forged/-/forged-1.0.0.tgz"); code != 200 {
		t.Fatalf("warn mode lets it through: %d", code)
	}
	if w.incidents(policy.ProvenanceInvalid) != 1 {
		t.Fatal("downloading a release whose signature fails should open an incident")
	}
	v := w.verdictFor("npm", "forged", "1.0.0")
	if !v.OK || !strings.Contains(signalCodes(v), policy.ProvenanceInvalid) {
		t.Fatalf("it should warn first: %+v", v)
	}
	w.setRule(policy.ProvenanceInvalid, policy.ModeBlock, "")
	if v := w.verdictFor("npm", "forged", "1.0.0"); v.OK || v.Rule != policy.ProvenanceInvalid {
		t.Fatalf("block mode: %+v", v)
	}
	// A listing that claims provenance with nothing to show for it fails the same way.
	w = provenanceWorld(t, "empty", "https://github.com/acme/x")
	delete(w.docs, "/-/npm/v1/attestations/empty@1.0.1")
	w.checkProvenanceNow("empty")
	if got := provenanceStatus(w, "empty", "1.0.1"); got != "invalid" {
		t.Fatalf("status %q", got)
	}
}

// Not being able to check says nothing about a release.
func TestProvenanceOutagesDontFlagAnything(t *testing.T) {
	w := provenanceWorld(t, "later", "https://github.com/acme/later")
	w.s.verifyAttestation = func([]byte, string, []byte) (buildIdentity, error) {
		return buildIdentity{}, errTrustRootUnavailable
	}
	w.checkProvenanceNow("later")
	if got := provenanceStatus(w, "later", "1.0.1"); got != "pending" {
		t.Fatalf("status %q", got)
	}
	if got := signalCodes(w.verdictFor("npm", "later", "1.0.0")); strings.Contains(got, "provenance-") {
		t.Fatalf("signals: %q", got)
	}
	for range provenanceTries {
		if err := w.s.runProvenanceChecks(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if got := provenanceStatus(w, "later", "1.0.1"); got != "unknown" {
		t.Fatalf("it should stop trying: %q", got)
	}
	if w.incidents(policy.ProvenanceInvalid) != 0 {
		t.Fatal("an outage isn't an incident")
	}
}

func TestRepositoryChangesAreFlagged(t *testing.T) {
	w := provenanceWorld(t, "moved", "https://github.com/acme/moved")
	w.checkProvenanceNow("moved")
	if got := signalCodes(w.verdictFor("npm", "moved", "1.0.1")); strings.Contains(got, policy.ProvenanceRepo) {
		t.Fatalf("same repository: %q", got)
	}
	w.addNPMSpec("moved", []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a", Attested: true}, {Version: "1.0.1", Time: days(1), Publisher: "a", Attested: true}, {Version: "1.0.2", Time: days(0), Publisher: "a", Attested: true}})
	w.docs["/-/npm/v1/attestations/moved@1.0.2"] = slsaAttestations
	w.advance(metaTTL + time.Second)
	w.verifyAs("https://github.com/attacker/moved")
	w.checkProvenanceNow("moved")
	v := w.verdictFor("npm", "moved", "1.0.2")
	if !strings.Contains(signalCodes(v), policy.ProvenanceRepo) {
		t.Fatalf("a new repository should be flagged: %q", signalCodes(v))
	}
	if w.incidents(policy.ProvenanceRepo) != 0 {
		t.Fatal("nothing downloaded or uses 1.0.2, so it's a warning, not an incident")
	}
	// Downloaded before the check finished: now it's an incident.
	w.s.logEvent(t.Context(), event{Actor: "dev", Eco: "npm", Name: "moved", Version: "1.0.2", Action: "cleared"})
	if err := w.s.flagRepoChange(t.Context(), "npm", "moved", "1.0.2"); err != nil {
		t.Fatal(err)
	}
	if w.incidents(policy.ProvenanceRepo) != 1 {
		t.Fatal("a downloaded release from a new repository should open an incident")
	}
}

func TestRequiredRepository(t *testing.T) {
	w := provenanceWorld(t, "pinned", "https://github.com/acme/pinned")
	w.checkProvenanceNow("pinned")
	admin := w.adminBrowser()
	pin := func(repo string) int {
		code, _, _ := w.form(admin, "/packages/required-repo", url.Values{"eco": {"npm"}, "name": {"pinned"}, "repo": {repo}})
		return code
	}
	for _, bad := range []string{"not a url", "http://github.com/a/b", "https://github.com", "javascript:alert(1)", "https://github.com/a/b?x=1"} {
		if code := pin(bad); code != http.StatusBadRequest {
			t.Errorf("%q: %d", bad, code)
		}
	}
	if code, _, _ := w.form(admin, "/packages/required-repo", url.Values{"eco": {"composer"}, "name": {"acme/x"}, "repo": {"https://github.com/a/b"}}); code != http.StatusBadRequest {
		t.Fatalf("Composer has no provenance: %d", code)
	}
	w.advance(-time.Hour) // the pin is set before the release it should catch
	admin = w.adminBrowser()
	if code := pin("https://github.com/acme/other"); code >= 400 {
		t.Fatalf("pin: %d", code)
	}
	w.advance(0)
	// What was published before the requirement isn't judged by it, and 1.0.1 was: it's 1 day old.
	if got := signalCodes(w.verdictFor("npm", "pinned", "1.0.1")); strings.Contains(got, policy.ProvenanceRepo) {
		t.Fatalf("published before the requirement: %q", got)
	}
	w.s.db.Exec(`UPDATE package_repos SET created_at=?`, clock.Add(-10*24*time.Hour).Unix())
	if got := signalCodes(w.verdictFor("npm", "pinned", "1.0.1")); !strings.Contains(got, policy.ProvenanceRepo) {
		t.Fatalf("the wrong repository should be flagged: %q", got)
	}
	if got := signalCodes(w.verdictFor("npm", "pinned", "1.0.0")); strings.Contains(got, policy.ProvenanceRepo) {
		t.Fatalf("older than the requirement: %q", got)
	}
	// A release with no verifiable build can't satisfy a requirement.
	w.s.db.Exec(`UPDATE provenance SET status='none', repo='' WHERE name='pinned' AND version='1.0.1'`)
	v := w.verdictFor("npm", "pinned", "1.0.1")
	if !strings.Contains(signalCodes(v), policy.ProvenanceRepo) {
		t.Fatalf("no provenance under a requirement: %q", signalCodes(v))
	}
	w.setRule(policy.ProvenanceRepo, policy.ModeBlock, "")
	if v := w.verdictFor("npm", "pinned", "1.0.1"); v.OK {
		t.Fatalf("block mode: %+v", v)
	}
	admin = w.adminBrowser()
	if code := pin(""); code >= 400 {
		t.Fatalf("removing: %d", code)
	}
	if v := w.verdictFor("npm", "pinned", "1.0.1"); strings.Contains(signalCodes(v), policy.ProvenanceRepo) {
		t.Fatal("the requirement should be gone")
	}
}

func TestProvenanceHonoursItsSettings(t *testing.T) {
	w := provenanceWorld(t, "offsw", "https://github.com/acme/x")
	w.setRule(policy.ProvenanceInvalid, policy.ModeOff, "")
	w.setRule(policy.ProvenanceRepo, policy.ModeOff, "")
	w.packument("offsw")
	before := w.upstream.Load()
	if err := w.s.runProvenanceChecks(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := w.upstream.Load(); got != before {
		t.Fatal("with both rules off, nothing should be fetched")
	}
	// A private name never reaches the registry, even if it's queued somehow.
	w = provenanceWorld(t, "pubname", "https://github.com/acme/x")
	if _, err := w.s.db.Exec(`INSERT INTO provenance (eco, name, version, status, repo, workflow, commit_sha, detail, attempts, published, checked_at) VALUES ('npm','acme-secret','1.0.0','pending','','','','',0,1,0)`); err != nil {
		t.Fatal(err)
	}
	before = w.upstream.Load()
	if err := w.s.runProvenanceChecks(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := w.upstream.Load(); got != before {
		t.Fatal("a private name went upstream")
	}
}

func TestPythonProvenanceFormat(t *testing.T) {
	bundles, err := pep740Bundles([]byte(`{"version":1,"attestation_bundles":[{"publisher":{"kind":"GitHub"},"attestations":[{"version":1,"verification_material":{"certificate":"Q0VSVA==","transparency_entries":[{"logIndex":"1"}]},"envelope":{"statement":"U1RBVEU=","signature":"U0lH"}}]}]}`))
	if err != nil || len(bundles) != 1 {
		t.Fatalf("%v %d", err, len(bundles))
	}
	var b struct {
		MediaType string `json:"mediaType"`
		Material  struct {
			Certificate struct {
				RawBytes string `json:"rawBytes"`
			} `json:"certificate"`
			Entries []map[string]string `json:"tlogEntries"`
		} `json:"verificationMaterial"`
		Envelope struct {
			Payload    string `json:"payload"`
			Signatures []struct {
				Sig string `json:"sig"`
			} `json:"signatures"`
		} `json:"dsseEnvelope"`
	}
	if err := json.Unmarshal(bundles[0], &b); err != nil {
		t.Fatal(err)
	}
	if b.Material.Certificate.RawBytes != "Q0VSVA==" || b.Envelope.Payload != "U1RBVEU=" || b.Envelope.Signatures[0].Sig != "U0lH" || b.Material.Entries[0]["logIndex"] != "1" {
		t.Fatalf("%+v", b)
	}
	if _, err := pep740Bundles([]byte("{broken")); err == nil {
		t.Fatal("broken JSON should say so")
	}
	if d, ok := sriSHA512("sha1-abc sha512-" + base64.StdEncoding.EncodeToString(make([]byte, 64))); !ok || len(d) != 64 {
		t.Fatal("it should find the sha512")
	}
	if _, ok := sriSHA512("sha1-abc"); ok {
		t.Fatal("there's no sha512 here")
	}
}

// TestLiveProvenance checks real signatures against Sigstore and the real registries. It fetches
// signed metadata for well-known packages, never a package itself. Run it by hand with
// PRATIQUE_LIVE_PROVENANCE=1, because it needs the network.
func TestLiveProvenance(t *testing.T) {
	if os.Getenv("PRATIQUE_LIVE_PROVENANCE") == "" {
		t.Skip("set PRATIQUE_LIVE_PROVENANCE=1 to check real signatures")
	}
	w := newWorld(t)
	w.s.cfg.NPMUpstream = "https://registry.npmjs.org"
	w.s.cfg.PyPIUpstream = "https://pypi.org"
	w.s.cfg.DataDir = t.TempDir()
	w.s.now = time.Now
	w.s.verifyAttestation = nil
	newest := func(eco, name string) string {
		t.Helper()
		versions, err := w.s.packageVersions(t.Context(), eco, name)
		if err != nil {
			t.Fatal(err)
		}
		best, at := "", time.Time{}
		for v, info := range versions {
			if !isPrerelease(eco, v) && info.Published.After(at) {
				best, at = v, info.Published
			}
		}
		return best
	}
	for _, c := range []struct{ eco, name, version, wantRepo string }{
		{"npm", "sigstore", newest("npm", "sigstore"), "sigstore/sigstore-js"},
		{"pypi", "sampleproject", newest("pypi", "sampleproject"), "pypa/sampleproject"},
	} {
		status, id, detail, err := w.s.checkProvenance(t.Context(), c.eco, c.name, c.version)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		t.Logf("%s %s: %s %+v %s", c.name, c.version, status, id, detail)
		if status != "verified" || !strings.Contains(id.Repo, c.wantRepo) {
			t.Errorf("%s: %s %+v %s", c.name, status, id, detail)
		}
	}
	// The same real signature must fail for any other file, or none of the above means anything.
	version := newest("npm", "sigstore")
	body, found, err := w.s.fetchAttestation(t.Context(), "https://registry.npmjs.org/-/npm/v1/attestations/sigstore@"+version)
	if err != nil || !found {
		t.Fatalf("%v %v", found, err)
	}
	bundles, err := npmSLSABundles(body)
	if err != nil || len(bundles) == 0 {
		t.Fatalf("%v %d", err, len(bundles))
	}
	status, _, _, err := w.s.verifyBundles(bundles, "sha512", make([]byte, 64))
	if err != nil || status != "invalid" {
		t.Fatalf("a signature for another file: %s %v", status, err)
	}
	tampered := bytes.Replace(bundles[0], []byte(`"payload":"`), []byte(`"payload":"AAAA`), 1)
	digest, _ := sriSHA512("sha512-" + base64.StdEncoding.EncodeToString(make([]byte, 64)))
	if status, _, _, err := w.s.verifyBundles([][]byte{tampered}, "sha512", digest); err != nil || status != "invalid" {
		t.Fatalf("a tampered bundle: %s %v", status, err)
	}
}

func TestPythonProvenanceDropped(t *testing.T) {
	doc := &pypiDoc{Files: []pypiFile{
		{Filename: "p-1.0.0.tar.gz", UploadTime: days(30), Provenance: "https://x"},
		{Filename: "p-1.1.0.tar.gz", UploadTime: days(20)},
		{Filename: "p-1.2.0.tar.gz", UploadTime: days(10)},
	}}
	facts := pypiFacts(doc, "", clock)
	if len(facts["1.0.0"].Signals) != 0 || len(facts["1.2.0"].Signals) != 0 {
		t.Fatalf("only the first version without provenance is the change: %+v", facts)
	}
	if s := facts["1.1.0"].Signals; len(s) != 1 || s[0].Code != "provenance-dropped" {
		t.Fatalf("1.1.0: %+v", s)
	}
}
