package server

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"html"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crewjam/saml"
	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// --- SAML, against a real identity provider from the same library, so signatures are real.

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

func (testLogger) Printf(string, ...any) {}
func (testLogger) Print(...any)          {}
func (testLogger) Println(...any)        {}
func (testLogger) Fatal(...any)          {}
func (testLogger) Fatalf(string, ...any) {}
func (testLogger) Fatalln(...any)        {}
func (testLogger) Panic(...any)          {}
func (testLogger) Panicf(string, ...any) {}
func (testLogger) Panicln(...any)        {}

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

func TestSAMLSignIn(t *testing.T) {
	w := newWorld(t)
	session := saml.Session{ID: "s1", NameID: "Ada@Example.com", NameIDFormat: string(saml.EmailAddressNameIDFormat), UserEmail: "Ada@Example.com", Groups: []string{"engineers"}, CreateTime: time.Now(), ExpireTime: time.Now().Add(time.Hour)}
	i := w.withSAML(session)
	w.s.cfg.AdminGroups = []string{"pratique-admins"}

	c := w.browser()
	response, relay := w.samlAnswer(i, c)
	resp := w.postACS(c, response, relay)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/projects" {
		t.Fatalf("sign-in: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if code, _ := signedIn(t, w, c); code != 200 {
		t.Fatalf("after sign-in: %d", code)
	}
	var email string
	var admin bool
	w.s.db.QueryRow(`SELECT email, admin FROM sessions ORDER BY expires_at DESC LIMIT 1`).Scan(&email, &admin)
	if email != "ada@example.com" || admin {
		t.Fatalf("session: %q admin=%v", email, admin)
	}
	if code, _ := w.page(c, "/people"); code != http.StatusForbidden {
		t.Fatalf("someone outside the admin group: %d", code)
	}

	// The same answer can't sign in twice.
	replay := w.browser()
	if resp := w.postACS(replay, response, relay); !strings.Contains(resp.Header.Get("Location"), "error=") {
		t.Fatal("a response was accepted twice")
	}
	if code, _ := signedIn(t, w, replay); code == 200 {
		t.Fatal("a replay signed someone in")
	}

	// A group from the provider can make someone an admin.
	session.CustomAttributes = []saml.Attribute{{Name: "groups", Values: []saml.AttributeValue{{Type: "xs:string", Value: "pratique-admins"}}}}
	i.session = &session
	c = w.browser()
	response, relay = w.samlAnswer(i, c)
	w.postACS(c, response, relay)
	if code, _ := w.page(c, "/people"); code != 200 {
		t.Fatalf("someone in the admin group: %d", code)
	}
}

func TestSAMLRefusesWhatItShould(t *testing.T) {
	session := saml.Session{ID: "s1", NameID: "ada@example.com", NameIDFormat: string(saml.EmailAddressNameIDFormat), UserEmail: "ada@example.com", CreateTime: time.Now(), ExpireTime: time.Now().Add(time.Hour)}
	refused := func(t *testing.T, w *world, c *http.Client, response, relay string) {
		t.Helper()
		resp := w.postACS(c, response, relay)
		if !strings.Contains(resp.Header.Get("Location"), "error=") {
			t.Fatalf("it was accepted: %d %s", resp.StatusCode, resp.Header.Get("Location"))
		}
		if code, _ := signedIn(t, w, c); code == 200 {
			t.Fatal("someone was signed in")
		}
	}
	t.Run("a changed email breaks the signature", func(t *testing.T) {
		w := newWorld(t)
		i := w.withSAML(session)
		c := w.browser()
		response, relay := w.samlAnswer(i, c)
		raw, err := base64.StdEncoding.DecodeString(response)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(raw, []byte("ada@example.com")) {
			t.Skip("the provider encrypted the assertion")
		}
		forged := bytes.ReplaceAll(raw, []byte("ada@example.com"), []byte("eve@example.com"))
		refused(t, w, c, base64.StdEncoding.EncodeToString(forged), relay)
	})
	t.Run("signed by another provider", func(t *testing.T) {
		w := newWorld(t)
		i := w.withSAML(session)
		other := newTestIdP(t, "https://idp.example.test")
		other.idp.Logger = testLogger{}
		other.session, other.sp = i.session, i.sp
		c := w.browser()
		response, relay := w.samlAnswer(other, c)
		refused(t, w, c, response, relay)
	})
	t.Run("nobody started a sign-in", func(t *testing.T) {
		w := newWorld(t)
		i := w.withSAML(session)
		c := w.browser()
		response, _ := w.samlAnswer(i, c)
		refused(t, w, c, response, "made-up")
		refused(t, w, c, response, "")
	})
	t.Run("an answer to a different sign-in", func(t *testing.T) {
		w := newWorld(t)
		i := w.withSAML(session)
		c := w.browser()
		response, _ := w.samlAnswer(i, c)
		_, otherRelay := w.samlAnswer(i, w.browser())
		refused(t, w, c, response, otherRelay)
	})
	t.Run("not on the allowed list", func(t *testing.T) {
		w := newWorld(t)
		i := w.withSAML(session)
		w.s.cfg.Allowed = []string{"@other.example"}
		c := w.browser()
		response, relay := w.samlAnswer(i, c)
		refused(t, w, c, response, relay)
	})
	t.Run("switched off by SCIM", func(t *testing.T) {
		w := newWorld(t)
		i := w.withSAML(session)
		w.s.db.Exec(`INSERT INTO people (id, email, external_id, name, active, created_at, updated_at) VALUES ('p1','ada@example.com','','',0,1,1)`)
		c := w.browser()
		response, relay := w.samlAnswer(i, c)
		refused(t, w, c, response, relay)
	})
}

func TestSAMLMetadataAndPages(t *testing.T) {
	w := newWorld(t)
	w.withSAML(saml.Session{})
	code, body := w.get("/auth/saml/metadata")
	if code != 200 || !strings.Contains(body, "AssertionConsumerService") || !strings.Contains(body, w.s.cfg.PublicURL+"/auth/saml/acs") {
		t.Fatalf("metadata: %d %s", code, body)
	}
	if _, page := w.page(w.browser(), "/login"); !strings.Contains(page, "/auth/saml/start") {
		t.Fatal("the sign-in page should offer it")
	}
	w.s.cfg.SAMLMetadata = "/no/such/file"
	w.s.samlSP = samlState{}
	if code, _ := w.get("/auth/saml/metadata"); code != http.StatusServiceUnavailable {
		t.Fatalf("no metadata: %d", code)
	}
}

// --- LDAP, against a small server that speaks the real protocol.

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

func TestLDAPSignIn(t *testing.T) {
	w := newWorld(t)
	f := w.withLDAP()
	w.s.cfg.AdminGroups = []string{"pratique-admins"}
	if _, page := w.page(w.browser(), "/login"); !strings.Contains(page, "/login/ldap") {
		t.Fatal("the sign-in page should offer it")
	}
	c := w.browser()
	if code, body := w.ldapLogin(c, "ada", "correct horse"); code != http.StatusSeeOther {
		t.Fatalf("sign-in: %d %s", code, body)
	}
	if code, _ := w.page(c, "/people"); code != 200 {
		t.Fatalf("a group by its CN should make someone an admin: %d", code)
	}
	var email string
	w.s.db.QueryRow(`SELECT email FROM sessions WHERE admin=1`).Scan(&email)
	if email != "ada@example.com" {
		t.Fatalf("session: %q", email)
	}
	if len(f.binds) < 2 || f.binds[0] != "cn=svc,dc=x" || f.binds[len(f.binds)-1] != "uid=ada,dc=x" {
		t.Fatalf("binds: %v", f.binds)
	}
}

func TestLDAPRefusesWhatItShould(t *testing.T) {
	t.Run("a wrong password", func(t *testing.T) {
		w := newWorld(t)
		w.withLDAP()
		c := w.browser()
		if code, body := w.ldapLogin(c, "ada", "nope"); code != http.StatusUnauthorized || !strings.Contains(body, "isn&#39;t right") {
			t.Fatalf("%d %s", code, body)
		}
		if code, _ := w.page(c, "/projects"); code == 200 {
			t.Fatal("signed in with a wrong password")
		}
		if w.events("login") == 0 {
			t.Fatal("a failure belongs in the audit log")
		}
	})
	t.Run("an empty password never reaches the directory", func(t *testing.T) {
		w := newWorld(t)
		f := w.withLDAP()
		c := w.browser()
		if code, _ := w.ldapLogin(c, "ada", ""); code != http.StatusUnauthorized {
			t.Fatalf("%d", code)
		}
		if len(f.binds) != 0 {
			t.Fatalf("binds: %v", f.binds)
		}
	})
	t.Run("a login can't change the search", func(t *testing.T) {
		w := newWorld(t)
		f := w.withLDAP()
		f.entries = nil
		w.ldapLogin(w.browser(), "*)(uid=*))(|(uid=*", "x")
		if len(f.filters) != 1 || strings.Contains(f.filters[0], "(uid=*)") {
			t.Fatalf("filter: %v", f.filters)
		}
	})
	t.Run("nobody, or more than one person", func(t *testing.T) {
		w := newWorld(t)
		f := w.withLDAP()
		f.entries = nil
		if code, _ := w.ldapLogin(w.browser(), "ada", "correct horse"); code != http.StatusUnauthorized {
			t.Fatalf("no match: %d", code)
		}
		f.entries = []*ldap.Entry{ldap.NewEntry("uid=a,dc=x", map[string][]string{"mail": {"a@x.example"}}), ldap.NewEntry("uid=b,dc=x", map[string][]string{"mail": {"b@x.example"}})}
		if code, _ := w.ldapLogin(w.browser(), "ada", "correct horse"); code != http.StatusUnauthorized {
			t.Fatalf("two matches: %d", code)
		}
	})
	t.Run("no email to go by", func(t *testing.T) {
		w := newWorld(t)
		f := w.withLDAP()
		f.entries = []*ldap.Entry{ldap.NewEntry("uid=ada,dc=x", map[string][]string{})}
		if code, _ := w.ldapLogin(w.browser(), "ada", "correct horse"); code != http.StatusForbidden {
			t.Fatalf("%d", code)
		}
	})
	t.Run("the directory is down", func(t *testing.T) {
		w := newWorld(t)
		f := w.withLDAP()
		f.listener.Close()
		if code, body := w.ldapLogin(w.browser(), "ada", "correct horse"); code != http.StatusBadGateway || !strings.Contains(body, "can&#39;t reach") {
			t.Fatalf("%d %s", code, body)
		}
	})
	t.Run("too many tries", func(t *testing.T) {
		w := newWorld(t)
		w.withLDAP()
		c := w.browser()
		code := 0
		for range 50 {
			if code, _ = w.ldapLogin(c, "ada", "nope"); code == http.StatusTooManyRequests {
				return
			}
		}
		t.Fatalf("no limit: %d", code)
	})
	if !isLoopbackHost("127.0.0.1") || !isLoopbackHost("localhost") || isLoopbackHost("ldap.example.com") {
		t.Fatal("TLS may only be skipped on this machine")
	}
}

func TestSignInConfig(t *testing.T) {
	check := func(want string, env map[string]string) {
		t.Helper()
		cleanConfigEnv(t)
		for k, v := range env {
			t.Setenv(k, v)
		}
		_, err := configFromEnv()
		if want == "" && err != nil {
			t.Errorf("%v: %v", env, err)
		}
		if want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
			t.Errorf("%v: got %v, want %q", env, err, want)
		}
	}
	check("PRATIQUE_LDAP_URL must", map[string]string{"PRATIQUE_LDAP_URL": "http://x"})
	check("PRATIQUE_LDAP_USER_BASE", map[string]string{"PRATIQUE_LDAP_URL": "ldaps://x"})
	check("must contain {login}", map[string]string{"PRATIQUE_LDAP_URL": "ldaps://x", "PRATIQUE_LDAP_USER_BASE": "dc=x", "PRATIQUE_LDAP_USER_FILTER": "(uid=admin)"})
	check("", map[string]string{"PRATIQUE_LDAP_URL": "ldaps://x", "PRATIQUE_LDAP_USER_BASE": "dc=x"})
	check("at least 32", map[string]string{"PRATIQUE_SCIM_TOKEN": "short"})
	check("nobody could ever", map[string]string{"PRATIQUE_SCIM_REQUIRED": "true"})
}

// --- SCIM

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

func TestSCIMIsOffWithoutAToken(t *testing.T) {
	w := newWorld(t)
	if code, _ := w.scim(http.MethodGet, "/Users", "", "anything"); code != http.StatusNotFound {
		t.Fatalf("%d", code)
	}
	w.s.cfg.SCIMToken = testSCIMToken
	if code, _ := w.scim(http.MethodGet, "/Users", "", "wrong"); code != http.StatusUnauthorized {
		t.Fatalf("a wrong token: %d", code)
	}
	if code, cfg := w.scim(http.MethodGet, "/ServiceProviderConfig", ""); code != 200 || cfg["patch"] == nil {
		t.Fatalf("config: %d %v", code, cfg)
	}
}

// The reason SCIM exists: someone leaves, and their access ends now.
func TestSCIMEndsAccessStraightAway(t *testing.T) {
	for name, deprovision := range map[string]func(w *world, id string){
		"Okta sends a PUT": func(w *world, id string) {
			w.scim(http.MethodPut, "/Users/"+id, `{"userName":"leaver@example.com","active":false}`)
		},
		"Entra sends a PATCH with a string": func(w *world, id string) {
			w.scim(http.MethodPatch, "/Users/"+id, `{"Operations":[{"op":"Replace","path":"active","value":"False"}]}`)
		},
		"a PATCH with no path": func(w *world, id string) {
			w.scim(http.MethodPatch, "/Users/"+id, `{"Operations":[{"op":"replace","value":{"active":false}}]}`)
		},
		"a DELETE": func(w *world, id string) {
			if code, _ := w.scim(http.MethodDelete, "/Users/"+id, ""); code != http.StatusNoContent {
				w.t.Fatalf("delete: %d", code)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.s.cfg.SCIMToken = testSCIMToken
			w.s.cfg.Allowed = []string{"@example.com"}
			id := w.scimUser("leaver@example.com")
			session := w.sessionFor("leaver@example.com")
			personal, err := w.s.createToken(t.Context(), "leaver@example.com", "laptop", tokenOptions{}, 0)
			if err != nil {
				t.Fatal(err)
			}
			bot, _ := w.s.createToken(t.Context(), "leaver@example.com", "ci", tokenOptions{Bot: true}, 0)
			w.s.cfg.AllowAnonymous = false
			w.addNPM("thing", "1.0.0", map[string]string{"1.0.0": oldTime})
			if code, _ := w.page(session, "/packages"); code != 200 {
				t.Fatalf("before: %d", code)
			}
			if code, _ := w.get("/npm/thing", "Authorization", "Bearer "+personal); code != 200 {
				t.Fatalf("token before: %d", code)
			}

			deprovision(w, id)

			if code, _ := w.page(session, "/packages"); code == 200 {
				t.Fatal("their session still works")
			}
			if code, _ := w.get("/npm/thing", "Authorization", "Bearer "+personal); code == 200 {
				t.Fatal("their personal token still works")
			}
			if code, _ := w.get("/npm/thing", "Authorization", "Bearer "+bot); code != 200 {
				t.Fatalf("a bot's token should keep a build running: %d", code)
			}
			// They can't get back in, even with a fresh session from an old sign-in.
			if code, _ := w.page(w.sessionFor("leaver@example.com"), "/packages"); code == 200 {
				t.Fatal("a new session worked")
			}
			var log string
			w.s.db.QueryRow(`SELECT detail FROM events WHERE action='person' AND rule='access-ended'`).Scan(&log)
			if !strings.Contains(log, "1 token revoked") || !strings.Contains(log, "1 bot token") {
				t.Fatalf("audit: %q", log)
			}
		})
	}
}

func TestSCIMRequired(t *testing.T) {
	w := newWorld(t)
	w.s.cfg.SCIMToken = testSCIMToken
	w.s.cfg.SCIMRequired = true
	w.s.cfg.Allowed = []string{"@example.com"}
	if code, _ := w.page(w.sessionFor("stranger@example.com"), "/packages"); code == 200 {
		t.Fatal("someone never provisioned got in")
	}
	w.scimUser("hired@example.com")
	if code, _ := w.page(w.sessionFor("hired@example.com"), "/packages"); code != 200 {
		t.Fatalf("someone provisioned: %d", code)
	}
}

func TestSCIMUsersAndGroups(t *testing.T) {
	w := newWorld(t)
	w.s.cfg.SCIMToken = testSCIMToken
	w.s.cfg.Allowed = []string{"@example.com"}
	w.s.cfg.AdminGroups = []string{"Pratique Admins"}
	ada := w.scimUser("Ada@Example.com")
	bob := w.scimUser("bob@example.com")

	if code, e := w.scim(http.MethodPost, "/Users", `{"userName":"ada@example.com"}`); code != http.StatusConflict || e["scimType"] != "uniqueness" {
		t.Fatalf("duplicate: %d %v", code, e)
	}
	if code, _ := w.scim(http.MethodPost, "/Users", `{"userName":"not-an-email"}`); code != http.StatusBadRequest {
		t.Fatalf("no email: %d", code)
	}
	if code, u := w.scim(http.MethodPost, "/Users", `{"userName":"cid123","emails":[{"value":"x@y.example","primary":false},{"value":"carol@example.com","primary":true}]}`); code != http.StatusCreated || u["userName"] != "carol@example.com" {
		t.Fatalf("email from emails: %d %v", code, u)
	}
	// Identity providers look someone up before creating them.
	if _, list := w.scim(http.MethodGet, `/Users?filter=`+url.QueryEscape(`userName eq "ADA@example.com"`), ""); list["totalResults"].(float64) != 1 {
		t.Fatalf("filter: %v", list)
	}
	if _, list := w.scim(http.MethodGet, `/Users?filter=`+url.QueryEscape(`userName eq "nobody@example.com"`), ""); list["totalResults"].(float64) != 0 {
		t.Fatalf("no match: %v", list)
	}
	if code, _ := w.scim(http.MethodGet, `/Users?filter=`+url.QueryEscape(`userName co "ada"`), ""); code != http.StatusBadRequest {
		t.Fatalf("an unsupported filter should say so: %d", code)
	}
	if _, list := w.scim(http.MethodGet, `/Users?startIndex=2&count=1`, ""); list["itemsPerPage"].(float64) != 1 || list["startIndex"].(float64) != 2 || list["totalResults"].(float64) != 3 {
		t.Fatalf("paging: %v", list)
	}
	if code, _ := w.scim(http.MethodGet, "/Users/nope", ""); code != http.StatusNotFound {
		t.Fatalf("no such user: %d", code)
	}

	// Membership of the admin group applies on the next request, both ways.
	session := w.sessionFor("ada@example.com")
	if code, _ := w.page(session, "/people"); code != http.StatusForbidden {
		t.Fatalf("not yet an admin: %d", code)
	}
	code, group := w.scim(http.MethodPost, "/Groups", fmt.Sprintf(`{"displayName":"Pratique Admins","members":[{"value":%q}]}`, ada))
	if code != http.StatusCreated {
		t.Fatalf("group: %d %v", code, group)
	}
	gid := group["id"].(string)
	if code, _ := w.page(session, "/people"); code != 200 {
		t.Fatalf("in the admin group: %d", code)
	}
	if _, u := w.scim(http.MethodGet, "/Users/"+ada, ""); len(u["groups"].([]any)) != 1 {
		t.Fatalf("user's groups: %v", u)
	}
	w.scim(http.MethodPatch, "/Groups/"+gid, fmt.Sprintf(`{"Operations":[{"op":"remove","path":"members[value eq \"%s\"]"}]}`, ada))
	if code, _ := w.page(session, "/people"); code != http.StatusForbidden {
		t.Fatalf("taken out of the group: %d", code)
	}
	w.scim(http.MethodPatch, "/Groups/"+gid, fmt.Sprintf(`{"Operations":[{"op":"Add","path":"members","value":[{"value":%q},{"value":%q},{"value":"nobody"}]}]}`, ada, bob))
	if _, g := w.scim(http.MethodGet, "/Groups/"+gid, ""); len(g["members"].([]any)) != 2 {
		t.Fatalf("members: %v", g)
	}
	w.scim(http.MethodPatch, "/Groups/"+gid, fmt.Sprintf(`{"Operations":[{"op":"replace","path":"members","value":[{"value":%q}]}]}`, bob))
	if _, g := w.scim(http.MethodGet, "/Groups/"+gid, ""); len(g["members"].([]any)) != 1 {
		t.Fatalf("replaced members: %v", g)
	}
	if _, list := w.scim(http.MethodGet, `/Groups?filter=`+url.QueryEscape(`displayName eq "Pratique Admins"`), ""); list["totalResults"].(float64) != 1 {
		t.Fatalf("group filter: %v", list)
	}
	if code, _ := w.scim(http.MethodPost, "/Groups", `{"displayName":"Pratique Admins"}`); code != http.StatusConflict {
		t.Fatalf("duplicate group: %d", code)
	}
	w.scim(http.MethodPatch, "/Groups/"+gid, `{"Operations":[{"op":"replace","path":"displayName","value":"Renamed"}]}`)
	if _, g := w.scim(http.MethodGet, "/Groups/"+gid, ""); g["displayName"] != "Renamed" {
		t.Fatalf("rename: %v", g)
	}

	// Renaming someone ends what belonged to the old address.
	w.scim(http.MethodPatch, "/Users/"+bob, `{"Operations":[{"op":"replace","path":"userName","value":"robert@example.com"}]}`)
	if _, u := w.scim(http.MethodGet, "/Users/"+bob, ""); u["userName"] != "robert@example.com" {
		t.Fatalf("rename: %v", u)
	}

	// Deleted, then back again as someone new.
	if code, _ := w.scim(http.MethodDelete, "/Users/"+ada, ""); code != http.StatusNoContent {
		t.Fatal(code)
	}
	if code, _ := w.scim(http.MethodGet, "/Users/"+ada, ""); code != http.StatusNotFound {
		t.Fatalf("a deleted user: %d", code)
	}
	w.scimUser("ada@example.com")
	if code, _ := w.scim(http.MethodDelete, "/Groups/"+gid, ""); code != http.StatusNoContent {
		t.Fatal(code)
	}

	admin := w.adminBrowser()
	if _, page := w.page(admin, "/people"); !strings.Contains(page, "ada@example.com") || !strings.Contains(page, "robert@example.com") {
		t.Fatal("the people page should list them")
	}
	if _, page := w.page(admin, "/people?q=robert"); strings.Contains(page, "ada@example.com") {
		t.Fatal("search")
	}
	if code, _ := w.page(w.sessionFor("robert@example.com"), "/people"); code != http.StatusForbidden {
		t.Fatalf("only admins see this: %d", code)
	}
}

// --- Build records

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

func TestBuildsAnswerWhatWentIn(t *testing.T) {
	w := newWorld(t)
	w.addNPMSpec("usedpkg", []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a"}, {Version: "1.1.0", Time: days(30), Publisher: "a"}})
	before := w.upstream.Load()
	code, res := w.recordBuild("", buildInput{Name: "acme/api", Number: "41", Commit: "abcdef0123456789", Repo: "https://github.com/acme/api", Branch: "main", URL: "https://ci.example/41", Status: "success",
		Produced: []buildItem{{"npm", "acme-api", "1.2.3", sampleSHA}, {"npm", "../bad", "1", ""}},
		Consumed: []projectPackage{{"npm", "usedpkg", "1.0.0"}, {"nope", "x", "1"}}})
	if code != 200 || res.Produced != 1 || res.Consumed != 1 || res.Skipped != 2 {
		t.Fatalf("%d %+v", code, res)
	}
	if got := w.upstream.Load(); got != before {
		t.Fatalf("recording made %d upstream requests", got-before)
	}
	admin := w.adminBrowser()
	for _, q := range []string{"acme/api", "abcdef01", sampleSHA, "usedpkg", "usedpkg@1.0.0", "acme-api@1.2.3"} {
		if _, page := w.page(admin, "/builds?q="+url.QueryEscape(q)); !strings.Contains(page, "acme/api #41") {
			t.Errorf("searching for %q should find it", q)
		}
	}
	for _, q := range []string{"usedpkg@9.9.9", "unrelated"} {
		if _, page := w.page(admin, "/builds?q="+url.QueryEscape(q)); strings.Contains(page, "acme/api #41") {
			t.Errorf("searching for %q shouldn't find it", q)
		}
	}
	code, page := w.page(admin, fmt.Sprintf("/builds/%d", res.ID))
	if code != 200 {
		t.Fatal(code)
	}
	for _, want := range []string{"abcdef0123456789", "github.com/acme/api", "acme-api", "usedpkg", "Open this run", "Nothing stored yet"} {
		if !strings.Contains(page, want) {
			t.Errorf("the build's page lacks %q", want)
		}
	}
	if _, page := w.page(admin, "/packages/npm/usedpkg"); !strings.Contains(page, "acme/api #41") {
		t.Fatal("the package's page should link the build")
	}

	// A malware report later names the build.
	w.osv["usedpkg"] = `{"vulns":[{"id":"MAL-8","affected":[{"package":{"name":"usedpkg","ecosystem":"npm"},"versions":["1.0.0"]}]}]}`
	if err := w.s.recheck(t.Context()); err != nil {
		t.Fatal(err)
	}
	if w.incidents("malware-in-project") != 1 {
		t.Fatal("it should open an incident")
	}
	if _, page := w.page(admin, "/incidents"); !strings.Contains(page, "acme/api #41") {
		t.Fatal("the incident should name the build")
	}
	if _, page := w.page(admin, "/builds"); !strings.Contains(page, "1 package reported as malware") {
		t.Fatal("the list should show it")
	}
	if _, page := w.page(admin, fmt.Sprintf("/builds/%d", res.ID)); !strings.Contains(page, "MAL-8") {
		t.Fatal("the build's page should say why")
	}
	// The next build that uses it is told straight away.
	if _, res := w.recordBuild("", buildInput{Name: "acme/api", Number: "42", Consumed: []projectPackage{{"npm", "usedpkg", "1.0.0"}}}); len(res.KnownMalware) != 1 {
		t.Fatalf("%+v", res)
	}
	// Reporting the same run again replaces it.
	if _, res2 := w.recordBuild("", buildInput{Name: "acme/api", Number: "41", Consumed: []projectPackage{{"npm", "usedpkg", "1.1.0"}}}); res2.ID != res.ID {
		t.Fatal("the same run should keep its record")
	}
	if _, page := w.page(admin, fmt.Sprintf("/builds/%d", res.ID)); strings.Contains(page, "MAL-8") {
		t.Fatal("a replaced record shouldn't keep what it dropped")
	}
}

// A file stored under a version that its build didn't make is what a stolen publish token looks like.
func TestBuildCatchesAFileItDidntMake(t *testing.T) {
	w := newWorld(t)
	w.addNPMSpec("shipped", []npmSpec{{Version: "1.0.0", Time: days(60), Publisher: "a"}})
	if code, _ := w.get("/npm/shipped/-/shipped-1.0.0.tgz"); code != 200 {
		t.Fatal(code)
	}
	var real string
	w.s.db.QueryRow(`SELECT sha256 FROM artifacts WHERE name='shipped'`).Scan(&real)
	if _, res := w.recordBuild("", buildInput{Name: "a", Number: "1", Produced: []buildItem{{"npm", "shipped", "1.0.0", real}}}); len(res.Mismatches) != 0 {
		t.Fatalf("the same file: %+v", res)
	}
	_, res := w.recordBuild("", buildInput{Name: "a", Number: "2", Produced: []buildItem{{"npm", "shipped", "1.0.0", sampleSHA}}})
	if len(res.Mismatches) != 1 || w.incidents("build-mismatch") != 1 {
		t.Fatalf("a different file: %+v", res)
	}
	admin := w.adminBrowser()
	if _, page := w.page(admin, fmt.Sprintf("/builds/%d", res.ID)); !strings.Contains(page, "A different file is stored") {
		t.Fatal("the page should say so")
	}
}

func TestBuildInputIsChecked(t *testing.T) {
	w := newWorld(t)
	for _, bad := range []buildInput{{Number: "1"}, {Name: "a"}, {Name: "a", Number: "1", Status: "weird"}} {
		if code, _ := w.recordBuild("", bad); code != http.StatusBadRequest {
			t.Errorf("%+v: %d", bad, code)
		}
	}
	// Only a web address becomes a link, because CI could be told to report anything.
	_, res := w.recordBuild("", buildInput{Name: "a", Number: "1", URL: "javascript:alert(1)", Repo: "<script>x</script>", Produced: []buildItem{{"npm", "p", "1", "not-a-hash"}}})
	if res.Skipped != 1 {
		t.Fatalf("a bad hash should be skipped: %+v", res)
	}
	_, page := w.page(w.adminBrowser(), fmt.Sprintf("/builds/%d", res.ID))
	if strings.Contains(page, "javascript:") || strings.Contains(page, "<script>x") {
		t.Fatal("reported text must stay text")
	}
	w.s.cfg.AllowAnonymous = false
	if code, _ := w.recordBuild("", buildInput{Name: "a", Number: "2"}); code != http.StatusUnauthorized {
		t.Fatalf("no token: %d", code)
	}
	if code, _ := w.recordBuild(w.agentToken(nil), buildInput{Name: "a", Number: "2"}); code != http.StatusForbidden {
		t.Fatalf("an AI's token: %d", code)
	}
	it, err := parseProduced("python:acme-lib@2.0.0")
	if err != nil || it.Registry != "python" || it.Name != "acme-lib" || it.Version != "2.0.0" {
		t.Fatalf("%+v %v", it, err)
	}
	it, err = parseProduced("npm:@acme/lib@1.0.0")
	if err != nil || it.Name != "@acme/lib" || it.Version != "1.0.0" {
		t.Fatalf("a scoped name: %+v %v", it, err)
	}
	file := filepath.Join(t.TempDir(), "f.tgz")
	os.WriteFile(file, []byte("x"), 0o600)
	if it, err := parseProduced("npm:a@1=" + file); err != nil || !buildSHARe.MatchString(it.SHA256) {
		t.Fatalf("%+v %v", it, err)
	}
	for _, bad := range []string{"nothing", "npm:noversion", "npm:a@1=/no/such/file"} {
		if _, err := parseProduced(bad); err == nil {
			t.Errorf("%q should be refused", bad)
		}
	}
	t.Setenv("GITLAB_CI", "")
	t.Setenv("GITHUB_ACTIONS", "true")
	t.Setenv("GITHUB_REPOSITORY", "acme/api")
	t.Setenv("GITHUB_RUN_NUMBER", "7")
	t.Setenv("GITHUB_SERVER_URL", "https://github.com")
	t.Setenv("GITHUB_RUN_ID", "99")
	if d := ciDefaults(); d.Name != "acme/api" || d.Number != "7" || d.URL != "https://github.com/acme/api/actions/runs/99" {
		t.Fatalf("%+v", d)
	}
}

// --- Storage cleanup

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

func TestCleanupIsOffAndPreviewChangesNothing(t *testing.T) {
	w := newWorld(t)
	w.addNPMSpec("idle", []npmSpec{{Version: "1.0.0", Time: days(300), Publisher: "a"}, {Version: "1.1.0", Time: days(200), Publisher: "a"}})
	w.pulled("idle", "1.0.0")
	w.cleanupAt(200 * 24 * time.Hour)
	if err := w.s.cleanupJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	if evicted, ok := w.stored("idle", "1.0.0"); evicted != 0 || !ok {
		t.Fatal("cleanup must do nothing until someone turns it on")
	}
	admin := w.adminBrowser()
	_, page := w.page(admin, "/storage?preview=1&keep_newest=0&unused_days=30")
	if !strings.Contains(page, "idle") || !strings.Contains(page, "Not downloaded for over 30 days") || !strings.Contains(page, "nothing has been saved") {
		t.Fatal("the preview should list it")
	}
	if evicted, ok := w.stored("idle", "1.0.0"); evicted != 0 || !ok {
		t.Fatal("a preview must change nothing")
	}
	if _, page := w.page(admin, "/storage"); strings.Contains(page, "Remove these now") && strings.Contains(page, "keep_newest=0") {
		t.Fatal("the preview's settings shouldn't stick")
	}
	if code, _ := w.page(admin, "/storage?preview=1&unused_days=soon"); code != http.StatusBadRequest {
		t.Fatalf("a bad number: %d", code)
	}
	if code, _ := w.page(admin, "/storage?preview=1&unused_days=-1"); code != http.StatusBadRequest {
		t.Fatalf("a negative number: %d", code)
	}
}

func TestCleanupRemovesAndFilesComeBackIdentical(t *testing.T) {
	w := newWorld(t)
	w.addNPMSpec("oldie", []npmSpec{{Version: "1.0.0", Time: days(300), Publisher: "a"}, {Version: "1.1.0", Time: days(200), Publisher: "a"}})
	w.pulled("oldie", "1.0.0")
	w.pulled("oldie", "1.1.0")
	var before string
	w.s.db.QueryRow(`SELECT sha256 FROM artifacts WHERE version='1.0.0'`).Scan(&before)
	w.cleanupAt(200 * 24 * time.Hour)
	if _, err := w.s.runCleanup(t.Context(), cleanupPolicy{UnusedDays: 90, KeepNewest: 1}, "test"); err != nil {
		t.Fatal(err)
	}
	if evicted, ok := w.stored("oldie", "1.0.0"); evicted == 0 || ok {
		t.Fatalf("it should be gone: evicted=%d file=%v", evicted, ok)
	}
	if evicted, ok := w.stored("oldie", "1.1.0"); evicted != 0 || !ok {
		t.Fatal("the newest should stay")
	}
	// It's fetched again, and comes back the same.
	code, body := w.get("/npm/oldie/-/oldie-1.0.0.tgz")
	if code != 200 || body != "tarball oldie1.0.0" {
		t.Fatalf("again: %d %q", code, body)
	}
	if evicted, ok := w.stored("oldie", "1.0.0"); evicted != 0 || !ok {
		t.Fatal("it should be back")
	}
	// A file that changes while it's gone is exactly what the pin is for.
	w.s.db.Exec(`UPDATE artifacts SET sha256=?, evicted_at=1 WHERE version='1.0.0'`, sampleSHA)
	if code, _ := w.get("/npm/oldie/-/oldie-1.0.0.tgz"); code == 200 {
		t.Fatal("a file that came back different was served")
	}
	if w.incidents("hash-changed") != 1 {
		t.Fatal("it should open an incident")
	}
}

func TestCleanupLeavesAloneWhatItShould(t *testing.T) {
	w := newWorld(t)
	w.addNPMSpec("inproject", []npmSpec{{Version: "1.0.0", Time: days(300), Publisher: "a"}, {Version: "1.1.0", Time: days(200), Publisher: "a"}})
	w.addNPMSpec("inbuild", []npmSpec{{Version: "1.0.0", Time: days(300), Publisher: "a"}, {Version: "1.1.0", Time: days(200), Publisher: "a"}})
	w.addNPMSpec("loose", []npmSpec{{Version: "1.0.0", Time: days(300), Publisher: "a"}, {Version: "1.1.0", Time: days(200), Publisher: "a"}})
	for _, n := range []string{"inproject", "inbuild", "loose"} {
		w.pulled(n, "1.0.0")
		w.pulled(n, "1.1.0")
	}
	w.report("", "acme/api", projectPackage{"npm", "inproject", "1.0.0"})
	w.s.db.Exec(`INSERT INTO artifacts (eco, name, version, file, sha256, declared, size, first_seen, sha1) VALUES ('composer','acme/x','1.0.0','1.0.0.zip',?,'ref-abc',5,1,'')`, sampleSHA)
	w.cleanupAt(200 * 24 * time.Hour)
	w.recordBuild("", buildInput{Name: "a", Number: "1", Consumed: []projectPackage{{"npm", "inbuild", "1.0.0"}}})
	plan, err := w.s.runCleanup(t.Context(), cleanupPolicy{UnusedDays: 90}, "test")
	if err != nil {
		t.Fatal(err)
	}
	if evicted, _ := w.stored("inproject", "1.0.0"); evicted != 0 {
		t.Fatal("a project's lockfile protects a version")
	}
	if evicted, _ := w.stored("inbuild", "1.0.0"); evicted != 0 {
		t.Fatal("a recent build protects a version")
	}
	if evicted, _ := w.stored("loose", "1.0.0"); evicted == 0 {
		t.Fatal("nothing protects this one")
	}
	if evicted, _ := w.stored("inproject", "1.1.0"); evicted == 0 {
		t.Fatal("only the version in use is protected")
	}
	var composer int64
	w.s.db.QueryRow(`SELECT evicted_at FROM artifacts WHERE eco='composer'`).Scan(&composer)
	if composer != 0 || plan.UnstableFiles != 1 {
		t.Fatalf("an archive with no stable hash must stay: %d %+v", composer, plan)
	}
}

func TestCleanupRemovesWhatNoClientReceived(t *testing.T) {
	w := newWorld(t)
	w.addNPMArchive("merely", []npmRel{{"1.0.0", 300, map[string]string{"index.js": "a\n"}}, {"1.1.0", 200, map[string]string{"index.js": "b\n"}}})
	if code, _ := w.page(w.adminBrowser(), "/diff/npm/merely?to=1.1.0"); code != 200 {
		t.Fatal(code)
	}
	if evicted, ok := w.stored("merely", "1.1.0"); evicted != 0 || !ok {
		t.Fatal("comparing stores the files")
	}
	w.cleanupAt(20 * 24 * time.Hour)
	if plan, _ := w.s.planCleanup(t.Context(), cleanupPolicy{UndeliveredDays: 30, KeepNewest: 3}); len(plan.Remove) != 0 {
		t.Fatalf("too soon: %+v", plan.Remove)
	}
	w.cleanupAt(400 * 24 * time.Hour) // the collector compares with the file's real age
	// The newest versions aren't protected here, because nobody ever received these.
	if _, err := w.s.runCleanup(t.Context(), cleanupPolicy{UndeliveredDays: 30, KeepNewest: 3}, "test"); err != nil {
		t.Fatal(err)
	}
	if evicted, ok := w.stored("merely", "1.1.0"); evicted == 0 || ok {
		t.Fatal("it should be removed")
	}
	// Comparing works again, fetching it back.
	if code, page := w.page(w.adminBrowser(), "/diff/npm/merely?to=1.1.0"); code != 200 || !strings.Contains(page, "line-add") {
		t.Fatalf("compare after removal: %d", code)
	}
	// A held release that was removed isn't fetched back, even to compare.
	w = newWorld(t)
	w.addNPMArchive("heldback", []npmRel{{"1.0.0", 60, map[string]string{"index.js": "a\n"}}, {"1.1.0", 1, map[string]string{"index.js": "b\n"}}})
	w.s.db.Exec(`INSERT INTO artifacts (eco, name, version, file, sha256, declared, size, first_seen, sha1, evicted_at) VALUES ('npm','heldback','1.1.0','heldback-1.1.0.tgz',?,'sha512-x',1,1,'',5)`, sampleSHA)
	w.packument("heldback")
	before := w.upstream.Load()
	if code, page := w.page(w.adminBrowser(), "/diff/npm/heldback?to=1.1.0"); code != 200 || !strings.Contains(page, "downloaded it and can") {
		t.Fatalf("%d", code)
	}
	if got := w.upstream.Load(); got != before {
		t.Fatalf("%d upstream requests for a held release", got-before)
	}
}

func TestCleanupSizeLimitGoesOldestFirst(t *testing.T) {
	w := newWorld(t)
	for i, n := range []string{"first", "second"} {
		w.addNPMSpec(n, []npmSpec{{Version: "1.0.0", Time: days(300), Publisher: "a"}})
		w.cleanupAt(time.Duration(i) * time.Hour)
		w.pulled(n, "1.0.0")
	}
	w.s.db.Exec(`UPDATE artifacts SET size=?`, int64(1)<<30)
	plan, err := w.s.planCleanup(t.Context(), cleanupPolicy{MaxGB: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Remove) != 1 || plan.Remove[0].Name != "first" || !strings.Contains(plan.Remove[0].Reason, "Least recently used") {
		t.Fatalf("%+v", plan.Remove)
	}
	if plan, _ := w.s.planCleanup(t.Context(), cleanupPolicy{MaxGB: 1, KeepNewest: 1}); len(plan.Remove) != 0 {
		t.Fatalf("what's kept stays, even over the limit: %+v", plan.Remove)
	}
}

func TestCleanupSettingsAndBuildRecords(t *testing.T) {
	w := newWorld(t)
	w.recordBuild("", buildInput{Name: "old", Number: "1", Consumed: []projectPackage{{"npm", "x", "1.0.0"}}})
	admin := w.adminBrowser()
	save := url.Values{"unused_days": {"60"}, "keep_newest": {"2"}, "undelivered_days": {"10"}, "max_gb": {"5"}, "build_days": {"30"}, "enabled": {"on"}}
	if code, _, _ := w.form(admin, "/storage/policy", save); code >= 400 {
		t.Fatalf("save: %d", code)
	}
	p, err := w.s.cleanupPolicy(t.Context())
	if err != nil || !p.Enabled || p.UnusedDays != 60 || p.KeepNewest != 2 || p.UndeliveredDays != 10 || p.MaxGB != 5 || p.BuildDays != 30 {
		t.Fatalf("%+v %v", p, err)
	}
	if code, _, _ := w.form(admin, "/storage/policy", url.Values{"unused_days": {"99999"}}); code != http.StatusBadRequest {
		t.Fatalf("too many days: %d", code)
	}
	w.cleanupAt(60 * 24 * time.Hour)
	admin = w.adminBrowser()
	if err := w.s.cleanupJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	var builds, items int
	w.s.db.QueryRow(`SELECT count(*) FROM builds`).Scan(&builds)
	w.s.db.QueryRow(`SELECT count(*) FROM build_items`).Scan(&items)
	if builds != 0 || items != 0 {
		t.Fatalf("old build records should go: %d %d", builds, items)
	}
	if code, _ := w.page(admin, "/storage"); code != 200 {
		t.Fatal(code)
	}
	w.s.cfg.Allowed = []string{"@example.com"}
	viewer := w.sessionFor("dev@example.com")
	if code, _ := w.page(viewer, "/storage"); code != http.StatusForbidden {
		t.Fatalf("a viewer saw storage: %d", code)
	}
	if code, _, _ := w.form(viewer, "/storage/run", url.Values{}); code != http.StatusForbidden {
		t.Fatalf("a viewer ran cleanup: %d", code)
	}
	for _, bad := range []string{"storage_cleanup: { unused_days: -1 }\n", "storage_cleanup: { keep_newest: 99999 }\n", "storage_cleanup: { nonsense: 1 }\n"} {
		if _, _, err := parseConfigFile(writeConfig(t, bad)); err == nil {
			t.Errorf("%q should be refused", bad)
		}
	}
	_, m, err := parseConfigFile(writeConfig(t, "storage_cleanup: { enabled: true, unused_days: 7 }\n"))
	if err != nil {
		t.Fatal(err)
	}
	w.s.cfg.Managed = m
	if p, _ := w.s.cleanupPolicy(t.Context()); !p.Managed || p.UnusedDays != 7 {
		t.Fatalf("the file should win: %+v", p)
	}
	if code, _, _ := w.form(w.adminBrowser(), "/storage/policy", save); code != http.StatusConflict {
		t.Fatalf("a policy from the file can't be changed here: %d", code)
	}
}
