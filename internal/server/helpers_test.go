package server

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pratiquedev/pratique/internal/policy"

	"github.com/crewjam/saml"
	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-ldap/ldap/v3"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/pratiquedev/pratique/internal/blobstore"
)

const vulnFixedIn101 = `{"vulns":[{"id":"GHSA-fix","summary":"Bad thing","database_specific":{"severity":"HIGH"},"affected":[{"package":{"name":"%s","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.0.1"}]}]}]}]}`

// offered says whether metadata lists a version.
func (w *world) offered(name, version string) bool {
	w.t.Helper()
	versions, _ := w.packument(name)["versions"].(map[string]any)
	v, ok := versions[version].(map[string]any)
	return ok && !heldInListing(v)
}

// heldInListing says whether a listed npm version is one Pratique marks as not installable.
func heldInListing(v map[string]any) bool {
	d, _ := v["deprecated"].(string)
	return strings.HasPrefix(d, "Pratique: ")
}

func fixWorld(t *testing.T, name string, used bool) *world {
	t.Helper()
	w := newWorld(t)
	w.addNPMSpec(name, []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a"}, {Version: "1.0.1", Time: days(1), Publisher: "a"}})
	w.osv[name] = strings.ReplaceAll(vulnFixedIn101, "%s", name)
	if used {
		if code, body := w.get("/npm/" + name + "/-/" + name + "-1.0.0.tgz"); code != http.StatusOK {
			t.Fatalf("download: %d %s", code, body)
		}
	}
	return w
}

func signalCodes(v policy.Verdict) string {
	var out []string
	for _, s := range v.Signals {
		out = append(out, s.Code)
	}
	return strings.Join(out, ",")
}

func (w *world) verdictFor(eco, name, version string) policy.Verdict {
	w.t.Helper()
	versions, err := w.s.packageVersions(w.t.Context(), eco, name)
	if err != nil {
		w.t.Fatal(err)
	}
	info, ok := versions[version]
	if !ok {
		w.t.Fatalf("%s has no %s", name, version)
	}
	pol, err := w.s.policyFor(w.t.Context(), eco, name)
	if err != nil {
		w.t.Fatal(err)
	}
	return pol.Check(version, info.Published, info.Facts)
}

func (w *world) report(token, project string, pkgs ...projectPackage) (int, inventoryResult) {
	w.t.Helper()
	body, _ := json.Marshal(map[string]any{"project": project, "source": "ci", "packages": pkgs})
	req, _ := http.NewRequest(http.MethodPost, w.front.URL+"/api/inventory", bytes.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		w.t.Fatal(err)
	}
	defer resp.Body.Close()
	var res inventoryResult
	json.NewDecoder(resp.Body).Decode(&res)
	return resp.StatusCode, res
}

// fetchAs reads what a token is offered.
func (w *world) offeredTo(token, name string) map[string]any {
	w.t.Helper()
	code, body := w.get("/npm/"+name, "Authorization", "Bearer "+token, "Accept", "application/vnd.npm.install-v1+json")
	if code == http.StatusForbidden {
		return map[string]any{}
	}
	if code != http.StatusOK {
		w.t.Fatalf("metadata: %d %s", code, body)
	}
	var doc struct {
		Versions map[string]any `json:"versions"`
	}
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		w.t.Fatal(err)
	}
	for k, v := range doc.Versions {
		if m, ok := v.(map[string]any); ok && heldInListing(m) {
			delete(doc.Versions, k)
		}
	}
	return doc.Versions
}

func (w *world) saveTeam(c *http.Client, name string, form url.Values) int {
	w.t.Helper()
	code, _, _ := w.form(c, "/teams/"+url.PathEscape(name), form)
	return code
}

func manifestWorld(t *testing.T, name, tarball string) *world {
	t.Helper()
	w := newWorld(t)
	w.addNPMArchive(name, []npmRel{{"1.0.0", 60, map[string]string{"package.json": tarball, "index.js": "x\n"}}})
	w.packument(name)
	if code, body := w.get("/npm/" + name + "/-/" + name + "-1.0.0.tgz"); code != http.StatusOK {
		t.Fatalf("download: %d %s", code, body)
	}
	if err := w.s.runManifestChecks(t.Context()); err != nil {
		t.Fatal(err)
	}
	return w
}

const slsaAttestations = `{"attestations":[{"predicateType":"https://github.com/npm/attestation/tree/main/specs/publish/v0.1","bundle":{"which":"npm"}},{"predicateType":"https://slsa.dev/provenance/v1","bundle":{"which":"slsa"}}]}`

// provenanceWorld has a package whose newest release claims provenance, with a stand-in for Sigstore
// that accepts anything naming the given repository.
func provenanceWorld(t *testing.T, name, repo string) *world {
	t.Helper()
	w := newWorld(t)
	w.addNPMSpec(name, []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a", Attested: true}, {Version: "1.0.1", Time: days(1), Publisher: "a", Attested: true}})
	for _, v := range []string{"1.0.0", "1.0.1"} {
		w.docs["/-/npm/v1/attestations/"+name+"@"+v] = slsaAttestations
	}
	w.verifyAs(repo)
	return w
}

func (w *world) verifyAs(repo string) {
	w.s.verifyAttestation = func(b []byte, algorithm string, digest []byte) (buildIdentity, error) {
		if !strings.Contains(string(b), "slsa") {
			return buildIdentity{}, errors.New("only the build provenance should be checked")
		}
		if algorithm != "sha512" || len(digest) != 64 {
			return buildIdentity{}, errors.New("it must be checked against the listed file's hash")
		}
		if repo == "" {
			return buildIdentity{}, errors.New("signature mismatch")
		}
		return buildIdentity{Repo: repo, Workflow: repo + "/.github/workflows/publish.yml@refs/tags/v1", Commit: "abcdef0123456789"}, nil
	}
}

func (w *world) checkProvenanceNow(name string) {
	w.t.Helper()
	w.packument(name)
	if err := w.s.runProvenanceChecks(w.t.Context()); err != nil {
		w.t.Fatal(err)
	}
}

func provenanceStatus(w *world, name, version string) string {
	var status string
	w.s.db.QueryRow(`SELECT status FROM provenance WHERE name=? AND version=?`, name, version).Scan(&status)
	return status
}

func (w *world) logBlocked(prefix, action string, n int) {
	w.t.Helper()
	for i := range n {
		name := fmt.Sprintf("%s-%02d", prefix, i)
		w.addNPMSpec(name, []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a"}, {Version: "1.0.1", Time: days(1), Publisher: "a"}})
		w.s.logEvent(w.t.Context(), event{Actor: "dev", Eco: "npm", Name: name, Version: "1.0.1", Action: action, Rule: "quarantine", Detail: "x"})
	}
}

func spool(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// goRelease is a module version on the fake proxy, with hashes the fake checksum database vouches for.
type goRelease struct {
	Version string
	Age     int
	Code    string
}

func (w *world) addGoModule(path string, releases []goRelease) {
	w.t.Helper()
	sums := map[string][2]string{}
	var list []string
	escaped := goEscape(path)
	for _, rel := range releases {
		list = append(list, rel.Version)
		w.docs["/"+escaped+"/@v/"+rel.Version+".info"] = fmt.Sprintf(`{"Version":%q,"Time":%q}`, rel.Version, days(rel.Age))
		mod := []byte("module " + path + "\n")
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		for name, body := range map[string]string{"go.mod": string(mod), "lib.go": rel.Code} {
			f, err := zw.Create(path + "@" + rel.Version + "/" + name)
			if err != nil {
				w.t.Fatal(err)
			}
			io.WriteString(f, body)
		}
		zw.Close()
		// The fake upstream serves files by their decoded path.
		base := "/" + escaped + "/@v/" + rel.Version
		w.files[base+".zip"] = buf.Bytes()
		w.files[base+".mod"] = mod
		tmp := filepath.Join(w.t.TempDir(), "m.zip")
		if err := os.WriteFile(tmp, buf.Bytes(), 0o600); err != nil {
			w.t.Fatal(err)
		}
		zipHash, err := verifyGoFile("x.zip", tmp)
		if err != nil {
			w.t.Fatal(err)
		}
		modTmp := filepath.Join(w.t.TempDir(), "go.mod")
		os.WriteFile(modTmp, mod, 0o600)
		modHash, err := verifyGoFile("x.mod", modTmp)
		if err != nil {
			w.t.Fatal(err)
		}
		sums[rel.Version] = [2]string{zipHash, modHash}
	}
	w.docs["/"+escaped+"/@v/list"] = strings.Join(list, "\n") + "\n"
	previous := w.s.goSumLookup
	w.s.goSumLookup = func(p, v string) (string, string, error) {
		if p == path {
			if s, ok := sums[v]; ok {
				return s[0], s[1], nil
			}
			return "", "", errors.New("not in the checksum database")
		}
		if previous != nil {
			return previous(p, v)
		}
		return "", "", errors.New("not in the checksum database")
	}
}

type testIdP struct {
	idp     *saml.IdentityProvider
	session *saml.Session
	sp      *saml.EntityDescriptor
}

func (i *testIdP) GetServiceProvider(*http.Request, string) (*saml.EntityDescriptor, error) {
	return i.sp, nil
}

func (i *testIdP) GetSession(http.ResponseWriter, *http.Request, *saml.IdpAuthnRequest) *saml.Session {
	s := *i.session
	return &s
}

func newTestIdP(t *testing.T, base string) *testIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test idp"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(base)
	i := &testIdP{}
	i.idp = &saml.IdentityProvider{Key: key, Certificate: cert, MetadataURL: *u.JoinPath("metadata"), SSOURL: *u.JoinPath("sso"), ServiceProviderProvider: i, SessionProvider: i, Logger: nil}
	return i
}

func (w *world) withSAML(session saml.Session) *testIdP {
	w.t.Helper()
	i := newTestIdP(w.t, "https://idp.example.test")
	i.idp.Logger = testLogger{}
	i.session = &session
	meta, err := xml.Marshal(i.idp.Metadata())
	if err != nil {
		w.t.Fatal(err)
	}
	path := filepath.Join(w.t.TempDir(), "idp.xml")
	if err := os.WriteFile(path, meta, 0o600); err != nil {
		w.t.Fatal(err)
	}
	w.s.cfg.SAMLMetadata = path
	sp, err := w.s.serviceProvider(w.t.Context())
	if err != nil {
		w.t.Fatal(err)
	}
	i.sp = sp.Metadata()
	return i
}

type testLogger struct{}

var samlField = regexp.MustCompile(`name="(SAMLResponse|RelayState)"\s+value="([^"]*)"`)

// signIn runs the browser's part: start at Pratique, go to the provider, and return its answer.
func (w *world) samlAnswer(i *testIdP, c *http.Client) (response, relay string) {
	w.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, w.front.URL+"/auth/saml/start?next=/projects", nil)
	resp, err := c.Do(req)
	if err != nil {
		w.t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		w.t.Fatalf("start: %d", resp.StatusCode)
	}
	rec := httptest.NewRecorder()
	i.idp.ServeSSO(rec, httptest.NewRequest(http.MethodGet, resp.Header.Get("Location"), nil))
	for _, m := range samlField.FindAllStringSubmatch(rec.Body.String(), -1) {
		if m[1] == "SAMLResponse" {
			response = html.UnescapeString(m[2])
		} else {
			relay = html.UnescapeString(m[2])
		}
	}
	if response == "" {
		w.t.Fatalf("no response from the provider: %d %s", rec.Code, rec.Body.String())
	}
	return response, relay
}

func (w *world) postACS(c *http.Client, response, relay string) *http.Response {
	w.t.Helper()
	// A real browser's cross-site POST: its Origin is the identity provider.
	req, _ := http.NewRequest(http.MethodPost, w.front.URL+"/auth/saml/acs", strings.NewReader(url.Values{"SAMLResponse": {response}, "RelayState": {relay}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://idp.example.test")
	resp, err := c.Do(req)
	if err != nil {
		w.t.Fatal(err)
	}
	resp.Body.Close()
	return resp
}

func signedIn(t *testing.T, w *world, c *http.Client) (int, string) {
	t.Helper()
	return w.page(c, "/projects")
}

type fakeLDAP struct {
	mu       sync.Mutex
	users    map[string]string // DN to password
	entries  []*ldap.Entry
	filters  []string
	binds    []string
	listener net.Listener
}

func newFakeLDAP(t *testing.T) *fakeLDAP {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeLDAP{users: map[string]string{"cn=svc,dc=x": "svcpass"}, listener: l}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go f.serve(conn)
		}
	}()
	return f
}

func ldapResult(id int64, tag ber.Tag, code int64) *ber.Packet {
	msg := ber.NewSequence("msg")
	msg.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, "id"))
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "op")
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, "code"))
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "dn"))
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "diag"))
	msg.AppendChild(op)
	return msg
}

func (f *fakeLDAP) serve(conn net.Conn) {
	defer conn.Close()
	for {
		p, err := ber.ReadPacket(conn)
		if err != nil || len(p.Children) < 2 {
			return
		}
		id := p.Children[0].Value.(int64)
		op := p.Children[1]
		switch op.Tag {
		case ber.Tag(ldap.ApplicationBindRequest):
			dn := op.Children[1].Value.(string)
			password := op.Children[2].Data.String()
			f.mu.Lock()
			f.binds = append(f.binds, dn)
			want, ok := f.users[dn]
			f.mu.Unlock()
			code := int64(ldap.LDAPResultSuccess)
			if !ok || want != password {
				code = int64(ldap.LDAPResultInvalidCredentials)
			}
			conn.Write(ldapResult(id, ber.Tag(ldap.ApplicationBindResponse), code).Bytes())
		case ber.Tag(ldap.ApplicationSearchRequest):
			filter, _ := ldap.DecompileFilter(op.Children[6])
			f.mu.Lock()
			f.filters = append(f.filters, filter)
			entries := f.entries
			f.mu.Unlock()
			for _, e := range entries {
				msg := ber.NewSequence("msg")
				msg.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, "id"))
				body := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ber.Tag(ldap.ApplicationSearchResultEntry), nil, "entry")
				body.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, e.DN, "dn"))
				attrs := ber.NewSequence("attrs")
				for _, a := range e.Attributes {
					attr := ber.NewSequence("attr")
					attr.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, a.Name, "name"))
					set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "values")
					for _, v := range a.Values {
						set.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, v, "v"))
					}
					attr.AppendChild(set)
					attrs.AppendChild(attr)
				}
				body.AppendChild(attrs)
				msg.AppendChild(body)
				conn.Write(msg.Bytes())
			}
			conn.Write(ldapResult(id, ber.Tag(ldap.ApplicationSearchResultDone), int64(ldap.LDAPResultSuccess)).Bytes())
		default:
			return
		}
	}
}

func (w *world) withLDAP() *fakeLDAP {
	w.t.Helper()
	f := newFakeLDAP(w.t)
	f.users["uid=ada,dc=x"] = "correct horse"
	f.entries = []*ldap.Entry{ldap.NewEntry("uid=ada,dc=x", map[string][]string{"mail": {"Ada@Example.com"}, "memberOf": {"cn=pratique-admins,ou=groups,dc=x"}})}
	w.s.cfg.LDAPURL = "ldap://" + f.listener.Addr().String()
	w.s.cfg.LDAPBindDN, w.s.cfg.LDAPBindPassword, w.s.cfg.LDAPUserBase = "cn=svc,dc=x", "svcpass", "dc=x"
	w.s.cfg.LDAPUserFilter, w.s.cfg.LDAPEmailAttr = "(|(mail={login})(uid={login}))", "mail"
	return f
}

func (w *world) ldapLogin(c *http.Client, user, password string) (int, string) {
	w.t.Helper()
	code, body, _ := w.form(c, "/login/ldap", url.Values{"username": {user}, "password": {password}, "next": {"/projects"}})
	return code, body
}

const testSCIMToken = "scim-token-0123456789-0123456789-abcdef"

func (w *world) scim(method, path, body string, token ...string) (int, map[string]any) {
	w.t.Helper()
	req, _ := http.NewRequest(method, w.front.URL+"/scim/v2"+path, strings.NewReader(body))
	t := testSCIMToken
	if len(token) > 0 {
		t = token[0]
	}
	req.Header.Set("Authorization", "Bearer "+t)
	req.Header.Set("Content-Type", "application/scim+json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		w.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out
}

func (w *world) scimUser(email string) string {
	w.t.Helper()
	code, u := w.scim(http.MethodPost, "/Users", fmt.Sprintf(`{"schemas":[%q],"userName":%q,"externalId":"ext-%s","displayName":"Someone","active":true}`, scimUser, email, email))
	if code != http.StatusCreated {
		w.t.Fatalf("create: %d %v", code, u)
	}
	return u["id"].(string)
}

func (w *world) recordBuild(token string, in buildInput) (int, buildResult) {
	w.t.Helper()
	body, _ := json.Marshal(in)
	req, _ := http.NewRequest(http.MethodPost, w.front.URL+"/api/builds", bytes.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		w.t.Fatal(err)
	}
	defer resp.Body.Close()
	var res buildResult
	json.NewDecoder(resp.Body).Decode(&res)
	return resp.StatusCode, res
}

const sampleSHA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func (w *world) stored(name, version string) (int64, bool) {
	w.t.Helper()
	var evicted int64
	var sum string
	err := w.s.db.QueryRow(`SELECT sha256, evicted_at FROM artifacts WHERE name=? AND version=?`, name, version).Scan(&sum, &evicted)
	if err != nil {
		w.t.Fatalf("%s %s: %v", name, version, err)
	}
	rc, _, openErr := w.s.store.Open(w.t.Context(), sum)
	if openErr == nil {
		rc.Close()
	}
	return evicted, openErr == nil
}

func (w *world) pulled(name, version string) {
	w.t.Helper()
	if code, body := w.get("/npm/" + name + "/-/" + name + "-" + version + ".tgz"); code != 200 {
		w.t.Fatalf("pull %s %s: %d %s", name, version, code, body)
	}
}

func (w *world) cleanupAt(d time.Duration) {
	w.t.Helper()
	w.s.now = func() time.Time { return clock.Add(d) }
}

func (w *world) teamToken(owner, name, team string, bot bool) string {
	w.t.Helper()
	plain, err := w.s.createToken(context.Background(), owner, name, tokenOptions{Team: team, Bot: bot}, 0)
	if err != nil {
		w.t.Fatal(err)
	}
	return plain
}

func (w *world) packagesOf(project string) int {
	w.t.Helper()
	var n int
	if err := w.s.db.QueryRow(`SELECT count(*) FROM project_packages p JOIN projects r ON r.id=p.project_id WHERE r.name=?`, project).Scan(&n); err != nil {
		w.t.Fatal(err)
	}
	return n
}

func (w *world) ownerOf(name string) string {
	w.t.Helper()
	owner, _, err := nameOwner(context.Background(), w.s.db, name)
	if err != nil {
		w.t.Fatal(err)
	}
	return owner
}

func (w *world) mapTeam(team string, groups ...string) {
	w.t.Helper()
	if _, err := w.s.db.Exec(`INSERT INTO teams (name, actor, updated_at) VALUES (?,'t',1) ON CONFLICT DO NOTHING`, team); err != nil {
		w.t.Fatal(err)
	}
	for _, g := range groups {
		if _, err := w.s.db.Exec(`INSERT INTO team_groups (team, name) VALUES (?,?)`, team, g); err != nil {
			w.t.Fatal(err)
		}
	}
}

func firewallWorld(t *testing.T) *world {
	t.Helper()
	w := newWorld(t)
	w.s.cfg.Firewall = true
	return w
}

// sweep ages the clock past the short-lived window and removes what's no longer kept. The collector
// compares with a file's real age, and the test clock is behind today, so it jumps well ahead.
func (w *world) sweep() {
	w.t.Helper()
	w.cleanupAt(400 * 24 * time.Hour)
	if _, err := w.s.gc(w.t.Context()); err != nil {
		w.t.Fatal(err)
	}
}

// browser is a cookie-keeping client that doesn't follow redirects unless asked.
func (w *world) browser() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (w *world) form(c *http.Client, path string, v url.Values) (int, string, *http.Response) {
	w.t.Helper()
	resp, err := c.PostForm(w.front.URL+path, v)
	if err != nil {
		w.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp
}

func (w *world) adminBrowser() *http.Client {
	w.t.Helper()
	c := w.browser()
	if code, body, _ := w.form(c, "/login", url.Values{"token": {w.s.cfg.AdminToken}}); code != 303 {
		w.t.Fatalf("admin login: %d %s", code, body)
	}
	return c
}

// sessionFor signs a person in directly, for tests about what a role may do.
func (w *world) sessionFor(email string) *http.Client {
	w.t.Helper()
	rec := httptest.NewRecorder()
	if err := w.s.startSession(w.t.Context(), rec, email); err != nil {
		w.t.Fatal(err)
	}
	c := w.browser()
	u, _ := url.Parse(w.front.URL)
	c.Jar.SetCookies(u, rec.Result().Cookies())
	return c
}

func (w *world) page(c *http.Client, path string) (int, string) {
	w.t.Helper()
	resp, err := c.Get(w.front.URL + path)
	if err != nil {
		w.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// fakeIdP is a real OIDC issuer, so go-oidc performs its normal signature and claim checks.
type fakeIdP struct {
	srv      *httptest.Server
	key      *rsa.PrivateKey
	claims   map[string]any // merged over the defaults
	lastAuth url.Values
	badKey   *rsa.PrivateKey
	verifier string
}

func newFakeIdP(t *testing.T, audience string) *fakeIdP {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIdP{key: key, claims: map[string]any{}}
	mux := http.NewServeMux()
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"issuer": f.srv.URL, "authorization_endpoint": f.srv.URL + "/auth", "token_endpoint": f.srv.URL + "/token",
			"jwks_uri": f.srv.URL + "/jwks", "id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: key.Public(), KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/auth", func(w http.ResponseWriter, r *http.Request) {
		f.lastAuth = r.URL.Query()
		q := url.Values{"code": {"good-code"}, "state": {r.URL.Query().Get("state")}}
		http.Redirect(w, r, r.URL.Query().Get("redirect_uri")+"?"+q.Encode(), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		f.verifier = r.FormValue("code_verifier")
		claims := map[string]any{
			"iss": f.srv.URL, "aud": audience, "sub": "user-1", "exp": clock.Add(time.Hour).Unix(), "iat": clock.Unix(),
			"nonce": f.lastAuth.Get("nonce"), "email": "dev@example.com", "email_verified": true,
		}
		for k, v := range f.claims {
			claims[k] = v
		}
		signKey := f.key
		if f.badKey != nil {
			signKey = f.badKey
		}
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: signKey}, (&jose.SignerOptions{}).WithHeader("kid", "k1"))
		if err != nil {
			t.Error(err)
			return
		}
		payload, _ := json.Marshal(claims)
		jws, err := signer.Sign(payload)
		if err != nil {
			t.Error(err)
			return
		}
		raw, _ := jws.CompactSerialize()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"access_token": "at", "token_type": "Bearer", "id_token": raw})
	})
	return f
}

var tokenRe = regexp.MustCompile(`prq_[0-9a-f]{48}`)

func (w *world) mintToken(c *http.Client, form url.Values) string {
	w.t.Helper()
	code, body, _ := w.form(c, "/tokens", form)
	tok := tokenRe.FindString(body)
	if code != 200 || tok == "" {
		w.t.Fatalf("mint token: %d", code)
	}
	return tok
}

// composerEntry describes a release. addComposer minifies the list the way Packagist does.
type composerEntry struct {
	Version, Time, Ref, Type string
	License                  []string
	NoDist                   bool
	DistURL                  string
	Shasum                   string
}

func (w *world) addComposer(name string, entries []composerEntry) {
	w.t.Helper()
	var list []map[string]any
	for i, e := range entries {
		ref := e.Ref
		if ref == "" {
			ref = "ref" + e.Version
		}
		body := []byte("zip " + name + e.Version + ref)
		path := "/dl/" + name + "/" + ref + ".zip"
		w.files[path] = body
		distURL := e.DistURL
		if distURL == "" {
			distURL = w.up.URL + path
		}
		m := map[string]any{
			"version": e.Version, "version_normalized": strings.TrimPrefix(e.Version, "v") + ".0",
			"time": e.Time, "type": "library", "license": []string{"MIT"},
			"source": map[string]string{"type": "git", "url": "https://github.com/x/y.git", "reference": ref},
			"dist":   map[string]string{"type": "zip", "url": distURL, "reference": ref, "shasum": e.Shasum},
		}
		if e.Type != "" {
			m["type"] = e.Type
		}
		if e.License != nil {
			m["license"] = e.License
		}
		if e.NoDist {
			m["dist"] = "__unset"
		}
		if i == 0 {
			m["name"], m["description"], m["require"] = name, "kept when later entries omit it", map[string]string{"php": ">=8.1"}
		}
		list = append(list, m)
	}
	b, _ := json.Marshal(map[string]any{"packages": map[string]any{name: list}, "minified": "composer/2.0"})
	w.docs["/p2/"+name+".json"] = string(b)
}

func (w *world) composerVersions(name string) map[string]map[string]any {
	w.t.Helper()
	code, body := w.get("/composer/p2/" + name + ".json")
	if code != 200 {
		w.t.Fatalf("p2 %s: %d %s", name, code, body)
	}
	var doc struct {
		Packages map[string][]map[string]any `json:"packages"`
		Minified string                      `json:"minified"`
	}
	if err := json.Unmarshal([]byte(body), &doc); err != nil {
		w.t.Fatal(err)
	}
	if doc.Minified != "" {
		w.t.Fatal("output must be fully expanded, or removed versions would corrupt later ones")
	}
	out := map[string]map[string]any{}
	for _, v := range doc.Packages[name] {
		out[v["version"].(string)] = v
	}
	return out
}

func (w *world) advance(d time.Duration) {
	w.s.now = func() time.Time { return clock.Add(d) }
}

func makeZip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		f, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(f, content)
	}
	zw.Close()
	return buf.Bytes()
}

// npmSpec is one version, with the fields signals read.
type npmSpec struct {
	Version, Time, Publisher, License string
	Scripts, Attested                 bool
}

func (w *world) addNPMSpec(name string, specs []npmSpec) {
	w.t.Helper()
	vs, times := map[string]any{}, map[string]string{"created": oldTime, "modified": newTime}
	latest := ""
	for _, sp := range specs {
		file := fmt.Sprintf("/%s/-/%s-%s.tgz", name, name, sp.Version)
		body := []byte("tarball " + name + sp.Version)
		w.files[file] = body
		dist := map[string]any{"tarball": w.up.URL + file, "integrity": sri(body)}
		if sp.Attested {
			dist["attestations"] = map[string]any{"url": "https://x"}
		}
		v := map[string]any{"name": name, "version": sp.Version, "dist": dist, "_npmUser": map[string]string{"name": sp.Publisher}, "license": sp.License}
		if sp.Scripts {
			v["scripts"] = map[string]string{"postinstall": "node x.js"}
		}
		vs[sp.Version], times[sp.Version], latest = v, sp.Time, sp.Version
	}
	b, _ := json.Marshal(map[string]any{"name": name, "dist-tags": map[string]string{"latest": latest}, "versions": vs, "time": times})
	w.docs["/"+name] = string(b)
}

func days(n int) string { return clock.Add(-time.Duration(n) * 24 * time.Hour).Format(time.RFC3339) }

func (w *world) setRule(code, mode, param string) {
	w.t.Helper()
	if status, body, _ := w.form(w.adminBrowser(), "/settings/rules", url.Values{"code": {code}, "mode": {mode}, "param": {param}}); status != 303 {
		w.t.Fatalf("set rule %s: %d %s", code, status, body)
	}
}

const (
	testDatabaseEnv = "PRATIQUE_TEST_DATABASE_URL" // run the whole suite on Postgres
	testS3Env       = "PRATIQUE_TEST_S3_ENDPOINT"  // run the whole suite on S3-compatible storage
)

// applyTestBackends points a test server at real Postgres or S3 when asked, with data isolated per
// test. Every test in the suite then doubles as a check of that backend.
func applyTestBackends(t *testing.T, cfg *Config) {
	t.Helper()
	id, err := randomHex(6)
	if err != nil {
		t.Fatal(err)
	}
	if base := os.Getenv(testDatabaseEnv); base != "" {
		schema := "t" + id
		admin, err := sql.Open("pgx", base)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := admin.Exec(`CREATE SCHEMA ` + schema); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			admin.Exec(`DROP SCHEMA ` + schema + ` CASCADE`)
			admin.Close()
		})
		sep := "?"
		if strings.Contains(base, "?") {
			sep = "&"
		}
		cfg.DatabaseURL = base + sep + "search_path=" + schema
	}
	if endpoint := os.Getenv(testS3Env); endpoint != "" {
		cfg.S3Endpoint, cfg.S3Insecure = endpoint, true
		cfg.S3Bucket = os.Getenv("PRATIQUE_TEST_S3_BUCKET")
		cfg.S3AccessKey = os.Getenv("PRATIQUE_TEST_S3_ACCESS_KEY")
		cfg.S3SecretKey = os.Getenv("PRATIQUE_TEST_S3_SECRET_KEY")
		cfg.S3Prefix = "test-" + id + "/"
		client, err := minio.New(endpoint, &minio.Options{Creds: credentials.NewStaticV4(cfg.S3AccessKey, cfg.S3SecretKey, "")})
		if err != nil {
			t.Fatal(err)
		}
		if ok, err := client.BucketExists(context.Background(), cfg.S3Bucket); err != nil {
			t.Fatal(err)
		} else if !ok {
			if err := client.MakeBucket(context.Background(), cfg.S3Bucket, minio.MakeBucketOptions{}); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func auditKeypair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func seedEvents(t *testing.T, w *world, n int) {
	t.Helper()
	for i := range n {
		w.s.logEvent(t.Context(), event{Actor: "a", Action: "cleared", Name: fmt.Sprintf("pkg%d", i), Detail: "detail"})
	}
}

// remoteBody hides the local file's type, so the store behaves like a bucket. Wrong bytes model
// someone with write access to it.
type remoteBody struct{ io.Reader }

type fakeRemoteStore struct {
	blobstore.Store
	replace []byte
}

func (c fakeRemoteStore) Open(ctx context.Context, sum string) (io.ReadCloser, int64, error) {
	rc, n, err := c.Store.Open(ctx, sum)
	if err != nil {
		return nil, 0, err
	}
	if c.replace == nil {
		return remoteBody{rc}, n, nil
	}
	rc.Close()
	return remoteBody{bytes.NewReader(c.replace)}, n, nil
}

type failingStore struct{ blobstore.Store }

// testClockStore dates every stored file at the tests' clock. The real store reports the real
// write time, and a test that moves the server's clock forward would compare the two: it then
// passes or fails by the day it runs.
type testClockStore struct{ blobstore.Store }

func (c testClockStore) List(ctx context.Context, visit func(string, time.Time) error) error {
	return c.Store.List(ctx, func(sum string, _ time.Time) error { return visit(sum, clock) })
}

func makeTgz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: "package/" + name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(body))
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

// addNPMArchive publishes versions with real archives, in order from oldest to newest.
func (w *world) addNPMArchive(name string, versions []struct {
	Version string
	Age     int
	Files   map[string]string
}) {
	w.t.Helper()
	vs, times := map[string]any{}, map[string]string{}
	latest := ""
	for _, v := range versions {
		body := makeTgz(w.t, v.Files)
		file := fmt.Sprintf("/%s/-/%s-%s.tgz", name, name, v.Version)
		w.files[file] = body
		vs[v.Version] = map[string]any{"name": name, "version": v.Version, "dist": map[string]string{"tarball": w.up.URL + file, "integrity": sri(body)}}
		times[v.Version], latest = days(v.Age), v.Version
	}
	b, _ := json.Marshal(map[string]any{"name": name, "dist-tags": map[string]string{"latest": latest}, "versions": vs, "time": times})
	w.docs["/"+name] = string(b)
}

type npmRel = struct {
	Version string
	Age     int
	Files   map[string]string
}

func (w *world) webhookCapture() chan string {
	w.t.Helper()
	got := make(chan string, 8)
	srv := newHookServer(got)
	w.t.Cleanup(srv.Close)
	w.s.cfg.WebhookURL = srv.URL
	return got
}

func newHookServer(got chan string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- string(b)
	}))
}

// configEnvKeys are cleared around each test, because a config file fills in unset variables.
var configEnvKeys = []string{
	"PRATIQUE_LISTEN", "PRATIQUE_PUBLIC_URL", "PRATIQUE_TLS_CERT", "PRATIQUE_TLS_KEY", "PRATIQUE_MODE", "PRATIQUE_DATA", "PRATIQUE_TRUST_PROXY", "PRATIQUE_ADMIN_TOKEN", "PRATIQUE_AUDIT_KEY",
	"PRATIQUE_METRICS_TOKEN", "PRATIQUE_WEBHOOK_URL", "PRATIQUE_SECRETS_KEY", "PRATIQUE_OIDC_ISSUER", "PRATIQUE_OIDC_CLIENT_ID", "PRATIQUE_OIDC_CLIENT_SECRET",
	"PRATIQUE_OIDC_ALLOWED", "PRATIQUE_ADMINS", "PRATIQUE_OIDC_TRUST_EMAIL", "PRATIQUE_DATABASE_URL", "PRATIQUE_S3_BUCKET", "PRATIQUE_S3_ENDPOINT",
	"PRATIQUE_S3_REGION", "PRATIQUE_S3_PREFIX", "PRATIQUE_S3_ACCESS_KEY", "PRATIQUE_S3_SECRET_KEY", "PRATIQUE_S3_INSECURE", "PRATIQUE_NPM_UPSTREAM",
	"PRATIQUE_PYPI_UPSTREAM", "PRATIQUE_PYPI_FILES", "PRATIQUE_SAML_METADATA", "PRATIQUE_SAML_ENTITY_ID", "PRATIQUE_LDAP_URL", "PRATIQUE_LDAP_BIND_DN", "PRATIQUE_LDAP_BIND_PASSWORD", "PRATIQUE_LDAP_USER_BASE", "PRATIQUE_LDAP_USER_FILTER", "PRATIQUE_LDAP_EMAIL_ATTR", "PRATIQUE_LDAP_CA", "PRATIQUE_SCIM_TOKEN", "PRATIQUE_SCIM_REQUIRED", "PRATIQUE_ADMIN_GROUPS", "PRATIQUE_PACKAGIST_URL", "PRATIQUE_GO_UPSTREAM", "PRATIQUE_GO_SUMDB", "PRATIQUE_PACKAGIST_API", "PRATIQUE_COMPOSER_DIST_HOSTS",
	"PRATIQUE_NPM_UPSTREAM", "PRATIQUE_PYPI_UPSTREAM", "PRATIQUE_PYPI_FILES", "PRATIQUE_MAVEN_UPSTREAM", "PRATIQUE_GRADLE_PLUGINS_UPSTREAM", "PRATIQUE_NUGET_UPSTREAM", "PRATIQUE_OSV_URL", "PRATIQUE_OSV_FEED_URL",
	"PRATIQUE_TERRAFORM_UPSTREAM", "PRATIQUE_OPENTOFU_UPSTREAM", "PRATIQUE_TERRAFORM_DOWNLOAD_HOSTS", "PRATIQUE_MODULE_COMMIT_AGE", "PRATIQUE_GITHUB_TOKEN",
	"PRATIQUE_REQUIRE_TOKENS", "PRATIQUE_RESERVED", "PRATIQUE_CLIENT_TOKENS", "PRATIQUE_QUARANTINE", "PRATIQUE_OSV_URL", "PRATIQUE_OSV_FEED_URL", "PRATIQUE_CONFIG",
}

func cleanConfigEnv(t *testing.T) {
	t.Helper()
	for _, k := range configEnvKeys {
		t.Setenv(k, "") // restores the original afterwards, even when a file sets it meanwhile
	}
}

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "pratique.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func managedFrom(t *testing.T, body string) *managedSettings {
	t.Helper()
	_, m, err := parseConfigFile(writeConfig(t, body))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func feedServer(t *testing.T, body *string, status *int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if *status != 200 {
			w.WriteHeader(*status)
			return
		}
		io.WriteString(w, *body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

type bearerTransport struct {
	token string
	base  http.RoundTripper
}

func (b bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+b.token)
	return b.base.RoundTrip(r)
}

// agent connects with the official MCP client, the way a real AI host does.
func (w *world) agent(token string) *mcp.ClientSession {
	w.t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "test-agent", Version: "1"}, nil)
	session, err := client.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint:             w.front.URL + "/mcp",
		HTTPClient:           &http.Client{Transport: bearerTransport{token, http.DefaultTransport}},
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		w.t.Fatalf("connect: %v", err)
	}
	w.t.Cleanup(func() { session.Close() })
	return session
}

func (w *world) agentToken(extra url.Values) string {
	w.t.Helper()
	form := url.Values{"name": {"triage"}, "kind": {"agent"}, "expires_days": {"365"}}
	for k, v := range extra {
		form[k] = v
	}
	return w.mintToken(w.adminBrowser(), form)
}

func toolText(t *testing.T, s *mcp.ClientSession, name string, args map[string]any) (string, bool) {
	t.Helper()
	res, err := s.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	var b strings.Builder
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	return b.String(), res.IsError
}

func callOK(t *testing.T, s *mcp.ClientSession, name string, args map[string]any) string {
	t.Helper()
	text, isErr := toolText(t, s, name, args)
	if isErr {
		t.Fatalf("%s failed: %s", name, text)
	}
	return text
}

func callFails(t *testing.T, s *mcp.ClientSession, name string, args map[string]any, want string) {
	t.Helper()
	text, isErr := toolText(t, s, name, args)
	if !isErr || !strings.Contains(text, want) {
		t.Fatalf("%s should fail with %q, got error=%v: %s", name, want, isErr, text)
	}
}

func rel(name, version string) map[string]any {
	return map[string]any{"registry": "npm", "name": name, "version": version}
}

func with(m map[string]any, kv ...any) map[string]any {
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i].(string)] = kv[i+1]
	}
	return m
}

func rawTgz(t *testing.T, write func(*tar.Writer)) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	write(tw)
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func (w *world) addPyPIFile(project, file string, body []byte, uploaded string) {
	w.files["/f/"+file] = body
	w.docs["/simple/"+project+"/"] = fmt.Sprintf(`{"name":%q,"versions":["1.0.0"],"files":[{"filename":%q,"url":%q,"hashes":{"sha256":%q},"upload-time":%q}]}`,
		project, file, w.up.URL+"/f/"+file, hexsum(body), uploaded)
}

func (w *world) addNPMVersion(name string, extra map[string]any) {
	body := []byte("t " + name)
	f := "/" + name + "/-/" + name + "-1.0.0.tgz"
	w.files[f] = body
	v := map[string]any{"name": name, "version": "1.0.0", "dist": map[string]string{"tarball": w.up.URL + f, "integrity": sri(body)}}
	for k, x := range extra {
		v[k] = x
	}
	b, err := json.Marshal(map[string]any{"name": name, "dist-tags": map[string]string{"latest": "1.0.0"},
		"versions": map[string]any{"1.0.0": v}, "time": map[string]string{"1.0.0": oldTime}})
	if err != nil {
		w.t.Fatal(err)
	}
	w.docs["/"+name] = string(b)
}

type countingReader struct {
	r io.Reader
	n atomic.Int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n.Add(int64(n))
	return n, err
}

type splitTransport struct {
	base http.RoundTripper
	n    atomic.Int64
	gate sync.WaitGroup
}

func (s *splitTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if !strings.Contains(r.URL.Path, "/dl/vendor/lib/") {
		return s.base.RoundTrip(r)
	}
	i := s.n.Add(1)
	if i <= 2 {
		s.gate.Done()
		s.gate.Wait()
	}
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(fmt.Sprintf("archive-%d", i))), Request: r}, nil
}

// bigNPM adds a package whose document is big enough to be cached.
func (w *world) bigNPM(name string) {
	w.t.Helper()
	w.addNPMSpec(name, []npmSpec{{Version: "1.0.0", Time: days(60)}, {Version: "1.1.0", Time: days(30)}, {Version: "2.0.0", Time: days(1)}})
	var d map[string]any
	json.Unmarshal([]byte(w.docs["/"+name]), &d)
	d["readme"] = strings.Repeat("x", npmCacheMinBody)
	b, _ := json.Marshal(d)
	w.docs["/"+name] = string(b)
}

func (w *world) seedPackages(prefix string, n int) {
	w.t.Helper()
	for i := range n {
		if _, err := w.s.db.Exec(`INSERT INTO meta (eco, name, body, etag, fetched_at) VALUES ('npm',?,?,'',?)`,
			fmt.Sprintf("%s-%03d", prefix, i), []byte("{}"), clock.Unix()-int64(i)); err != nil {
			w.t.Fatal(err)
		}
	}
}

var rowLinks = regexp.MustCompile(`<td class="cell-pkg"><a class="code" href="/packages/npm/([^"]+)"`)

func (remoteBody) Close() error { return nil }

func (failingStore) Ready(context.Context) error { return fmt.Errorf("down") }

func (testLogger) Printf(string, ...any) {}
func (testLogger) Print(...any)          {}
func (testLogger) Println(...any)        {}
func (testLogger) Fatal(...any)          {}
func (testLogger) Fatalf(string, ...any) {}
func (testLogger) Fatalln(...any)        {}
func (testLogger) Panic(...any)          {}
func (testLogger) Panicf(string, ...any) {}
func (testLogger) Panicln(...any)        {}
