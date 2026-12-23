package server

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/crewjam/saml"
	"github.com/go-ldap/ldap/v3"
)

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
	t.Run("an answer submitted from another browser", func(t *testing.T) {
		// Login CSRF: someone starts a sign-in, keeps the answer, and posts it from a victim's browser.
		w := newWorld(t)
		i := w.withSAML(session)
		response, relay := w.samlAnswer(i, w.browser())
		refused(t, w, w.browser(), response, relay)
		victim := w.browser()
		w.samlAnswer(i, victim) // the victim has a sign-in of their own in progress
		refused(t, w, victim, response, relay)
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

// The identity provider's POST is cross-site, which only carries a SameSite=None cookie.
func TestSAMLCookieReachesTheACSOverHTTPS(t *testing.T) {
	w := newWorld(t)
	w.s.cfg.PublicURL = "https://pratique.example.com"
	if c := w.s.samlCookie("x", 60); c.SameSite != http.SameSiteNoneMode || !c.Secure || !c.HttpOnly {
		t.Fatalf("over https: %+v", c)
	}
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

// An admin SCIM doesn't know can't turn on "only provisioned people", because it would lock them out.
func TestRequiringSCIMCannotLockOutTheAdminWhoSavesIt(t *testing.T) {
	w := newWorld(t)
	if w.s.secretsKey == nil { // Postgres in CI: no key file, so give it the variable's worth
		w.s.secretsKey = make([]byte, 32)
	}
	if code, _, _ := w.form(w.adminBrowser(), "/settings/config", url.Values{"section": {"people"}, "allowed": {"@example.com"}, "admins": {"boss@example.com"}}); code != 303 {
		t.Fatalf("who may sign in: %d", code)
	}
	boss := w.sessionFor("boss@example.com")
	form := url.Values{"section": {"scim"}, "scim_token": {testSCIMToken}, "scim_required": {"on"}}
	if code, body, _ := w.form(boss, "/settings/config", form); code != 400 || !strings.Contains(body, "boss@example.com") || w.s.conf().SCIMRequired {
		t.Fatalf("an admin who isn't provisioned: %d", code)
	}
	if code, _ := w.page(boss, "/settings"); code != 200 {
		t.Fatalf("the admin lost access: %d", code)
	}
	if code, _, _ := w.form(boss, "/settings/config", url.Values{"section": {"scim"}, "scim_token": {testSCIMToken}}); code != 303 {
		t.Fatalf("the token alone: %d", code)
	}
	w.scimUser("boss@example.com")
	if code, _, _ := w.form(boss, "/settings/config", url.Values{"section": {"scim"}, "scim_required": {"on"}}); code != 303 || !w.s.conf().SCIMRequired {
		t.Fatalf("a provisioned admin: %d", code)
	}
	if code, _ := w.page(boss, "/settings"); code != 200 {
		t.Fatalf("a provisioned admin lost access: %d", code)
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

func TestSSO(t *testing.T) {
	w := newWorld(t)
	idp := newFakeIdP(t, "pratique-client")
	w.s.cfg.OIDCIssuer = idp.srv.URL
	w.s.cfg.OIDCClientID = "pratique-client"
	w.s.cfg.OIDCClientSecret = "secret"
	w.s.cfg.Allowed = []string{"@example.com"}
	w.s.cfg.Admins = []string{"boss@example.com"}

	// signIn walks the redirects by hand, and returns where the callback finally sends the browser.
	signIn := func(c *http.Client) string {
		t.Helper()
		next := w.front.URL + "/auth/sso?next=/settings"
		for range 5 {
			resp, err := c.Get(next)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			loc := resp.Header.Get("Location")
			if strings.Contains(next, "/auth/callback") {
				return loc
			}
			if loc == "" {
				t.Fatalf("no redirect from %s: %d", next, resp.StatusCode)
			}
			if strings.HasPrefix(loc, "/") {
				loc = w.front.URL + loc
			}
			next = loc
		}
		t.Fatal("too many redirects")
		return ""
	}

	c := w.browser()
	if got := signIn(c); got != "/settings" {
		t.Fatalf("sign-in ended at %q", got)
	}
	if idp.lastAuth.Get("code_challenge_method") != "S256" || idp.verifier == "" {
		t.Fatalf("PKCE not used: %v verifier=%q", idp.lastAuth, idp.verifier)
	}
	if code, body := w.page(c, "/settings"); code != 200 || !strings.Contains(body, "dev@example.com") || !strings.Contains(body, "Viewer") {
		t.Fatalf("signed-in page: %d", code)
	}
	if code, _, _ := w.form(c, "/settings/quarantine", url.Values{"eco": {"npm"}, "value": {"1"}, "unit": {"days"}}); code != 403 {
		t.Fatalf("SSO viewer changed a setting: %d", code)
	}

	idp.claims["email"] = "boss@example.com"
	admin := w.browser()
	signIn(admin)
	if code, _, _ := w.form(admin, "/settings/quarantine", url.Values{"eco": {"npm"}, "value": {"1"}, "unit": {"days"}}); code != 303 {
		t.Fatalf("SSO admin: %d", code)
	}

	rejected := func(name, wantErr string, setup, undo func()) {
		t.Helper()
		setup()
		defer undo()
		c := w.browser()
		if got := signIn(c); got != "/login?error="+wantErr {
			t.Errorf("%s: ended at %q", name, got)
		}
		if code, _ := w.page(c, "/"); code != 303 {
			t.Errorf("%s: got a session", name)
		}
	}
	reset := func() { idp.claims = map[string]any{}; idp.badKey = nil }
	rejected("other domain", "denied", func() { idp.claims["email"] = "someone@evil.com" }, reset)
	rejected("unverified email", "email", func() { idp.claims["email_verified"] = false }, reset)
	rejected("no verification claim", "email", func() { idp.claims["email_verified"] = nil }, reset)
	rejected("wrong audience", "sso", func() { idp.claims["aud"] = "another-app" }, reset)
	rejected("wrong issuer", "sso", func() { idp.claims["iss"] = "https://evil.example" }, reset)
	rejected("expired", "sso", func() { idp.claims["exp"] = clock.Add(-time.Hour).Unix() }, reset)
	rejected("wrong nonce", "sso", func() { idp.claims["nonce"] = "forged" }, reset)
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rejected("forged signature", "sso", func() { idp.badKey = other }, reset)

	// A callback with a state the browser didn't start is refused before any code is redeemed.
	c2 := w.browser()
	resp, err := c2.Get(w.front.URL + "/auth/sso")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	resp, err = c2.Get(w.front.URL + "/auth/callback?code=good-code&state=forged")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Header.Get("Location") != "/login?error=sso" {
		t.Errorf("forged state: %s", resp.Header.Get("Location"))
	}
}
