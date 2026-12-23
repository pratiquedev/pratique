package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/samlsp"
	"github.com/go-ldap/ldap/v3"
)

// SAML and LDAP are two more ways to prove who someone is. They end the same way as OIDC, in a session,
// and go through the same checks. The XML signature checks that SAML depends on are left to crewjam/saml.

const (
	samlRequestTTL   = 10 * time.Minute
	samlCookie       = "pratique_saml"
	maxMetadataBytes = 8 << 20
	samlMetadataTTL  = 24 * time.Hour
	ldapTimeout      = 10 * time.Second
)

var samlEmailAttributes = []string{"email", "mail", "emailAddress", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress", "urn:oid:0.9.2342.19200300.100.1.3"}
var samlGroupAttributes = []string{"groups", "group", "memberOf", "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups", "http://schemas.xmlsoap.org/claims/Group"}

// loginAllowed is the gate every sign-in passes, whichever way someone proved who they are.
func (s *Server) loginAllowed(ctx context.Context, email string) (bool, error) {
	if !s.emailAllowed(email) {
		return false, nil
	}
	return s.provisionedOK(ctx, email)
}

// provisionedOK applies what SCIM says: someone deprovisioned can't get in by any route, and with
// provisioning required, nor can someone it has never mentioned.
func (s *Server) provisionedOK(ctx context.Context, email string) (bool, error) {
	var active bool
	err := s.db.QueryRowContext(ctx, `SELECT active FROM people WHERE email=?`, email).Scan(&active)
	if errors.Is(err, sql.ErrNoRows) {
		return !s.conf().SCIMRequired, nil
	}
	return active, err
}

// scimActive says whether SCIM has provisioned someone and they are active.
func (s *Server) scimActive(ctx context.Context, email string) (bool, error) {
	var active bool
	err := s.db.QueryRowContext(ctx, `SELECT active FROM people WHERE email=?`, email).Scan(&active)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return active, err
}

func (s *Server) inAdminGroup(groups []string) bool {
	for _, g := range groups {
		if slices.ContainsFunc(s.conf().AdminGroups, func(want string) bool { return strings.EqualFold(want, g) }) {
			return true
		}
	}
	return false
}

// finishSignIn is the last step of SAML and LDAP.
func (s *Server) finishSignIn(w http.ResponseWriter, r *http.Request, email, method string, groups []string, next string) {
	ctx := r.Context()
	ip := s.clientIP(r)
	ok, err := s.loginAllowed(ctx, email)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if !ok {
		s.logEvent(ctx, event{Actor: email, IP: ip, Action: "login", Rule: "failed", Detail: "signed in with " + method + ", but this account isn't allowed"})
		s.ssoFailed(w, r, "denied", nil)
		return
	}
	if err := s.rememberGroups(ctx, email, groups); err != nil {
		s.serverError(w, r, err)
		return
	}
	if err := s.startSessionAs(ctx, w, email, s.inAdminGroup(groups)); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.logEvent(ctx, event{Actor: email, IP: ip, Action: "login", Rule: method, Detail: "signed in with " + method})
	http.Redirect(w, r, safeNext(next), http.StatusSeeOther)
}

// --- SAML

type samlState struct {
	mu      sync.Mutex
	sp      *saml.ServiceProvider
	fetched time.Time
}

// serviceProvider loads the identity provider's metadata, and reloads it daily so that a rotated signing
// certificate gets picked up. If a reload fails, the last good one is kept.
func (s *Server) serviceProvider(ctx context.Context) (*saml.ServiceProvider, error) {
	s.samlSP.mu.Lock()
	defer s.samlSP.mu.Unlock()
	if s.samlSP.sp != nil && s.now().Sub(s.samlSP.fetched) < samlMetadataTTL {
		return s.samlSP.sp, nil
	}
	raw, err := s.readSAMLMetadata(ctx)
	var meta *saml.EntityDescriptor
	if err == nil {
		meta, err = samlsp.ParseMetadata(raw)
	}
	if err != nil {
		if s.samlSP.sp != nil {
			slog.Warn("could not refresh the SAML metadata, keeping the last one", "err", err)
			s.samlSP.fetched = s.now()
			return s.samlSP.sp, nil
		}
		return nil, fmt.Errorf("reading the identity provider's metadata: %w", err)
	}
	public, err := url.Parse(s.cfg.PublicURL)
	if err != nil {
		return nil, err
	}
	entity := s.conf().SAMLEntityID
	if entity == "" {
		entity = s.cfg.PublicURL + "/auth/saml/metadata"
	}
	s.samlSP.sp = &saml.ServiceProvider{
		EntityID:          entity,
		MetadataURL:       *public.JoinPath("/auth/saml/metadata"),
		AcsURL:            *public.JoinPath("/auth/saml/acs"),
		IDPMetadata:       meta,
		AllowIDPInitiated: false, // a login must start here, or a stolen response could be replayed into one
		AuthnNameIDFormat: saml.EmailAddressNameIDFormat,
	}
	s.samlSP.fetched = s.now()
	return s.samlSP.sp, nil
}

func (s *Server) readSAMLMetadata(ctx context.Context) ([]byte, error) {
	return s.fetchSAMLMetadata(ctx, s.conf().SAMLMetadata)
}

func (s *Server) fetchSAMLMetadata(ctx context.Context, source string) ([]byte, error) {
	if !strings.HasPrefix(source, "https://") && !strings.HasPrefix(source, "http://") {
		return os.ReadFile(source)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.plain.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("it returned %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxMetadataBytes))
}

func (s *Server) uiSAMLStart(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	sp, err := s.serviceProvider(ctx)
	if err != nil {
		s.ssoFailed(w, r, "sso", err)
		return
	}
	request, err := sp.MakeAuthenticationRequest(sp.GetSSOBindingLocation(saml.HTTPRedirectBinding), saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		s.ssoFailed(w, r, "sso", err)
		return
	}
	relay, err := randomHex(24)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM saml_requests WHERE expires_at<?`, s.now().Unix()); err != nil {
		s.serverError(w, r, err)
		return
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO saml_requests (relay, request_id, next, expires_at) VALUES (?,?,?,?)`, relay, request.ID, safeNext(r.URL.Query().Get("next")), s.now().Add(samlRequestTTL).Unix()); err != nil {
		s.serverError(w, r, err)
		return
	}
	target, err := request.Redirect(relay, sp)
	if err != nil {
		s.ssoFailed(w, r, "sso", err)
		return
	}
	http.SetCookie(w, s.samlCookie(relay, int(samlRequestTTL.Seconds())))
	http.Redirect(w, r, target.String(), http.StatusFound)
}

// samlCookie ties a sign-in to the browser that started it. Without it, someone could start a sign-in,
// keep their own provider's answer, and submit it from a victim's browser, signing the victim in as them.
// The answer arrives as a cross-site POST, which only sends a SameSite=None cookie, and that needs HTTPS.
func (s *Server) samlCookie(value string, maxAge int) *http.Cookie {
	c := &http.Cookie{Name: samlCookie, Value: value, Path: "/auth/saml", HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: s.secureCookies(), MaxAge: maxAge}
	if c.Secure {
		c.SameSite = http.SameSiteNoneMode
	}
	return c
}

// uiSAMLACS receives the identity provider's answer. It's a cross-site POST by design, so there's no
// origin check. What ties it to this login is the single-use relay value and request ID, and the cookie
// set at the start, which proves this browser started that login.
func (s *Server) uiSAMLACS(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if s.limiter.blocked(s.clientIP(r), s.now()) {
		s.ssoFailed(w, r, "limit", nil)
		return
	}
	sp, err := s.serviceProvider(ctx)
	if err != nil {
		s.ssoFailed(w, r, "sso", err)
		return
	}
	relay := r.PostFormValue("RelayState")
	bound, _ := r.Cookie(samlCookie)
	http.SetCookie(w, s.samlCookie("", -1))
	if bound == nil || !tokenEqual(relay, bound.Value) {
		s.limiter.fail(s.clientIP(r), s.now())
		s.ssoFailed(w, r, "sso", errors.New("the sign-in response wasn't started in this browser"))
		return
	}
	var requestID, next string
	err = s.db.QueryRowContext(ctx, `SELECT request_id, next FROM saml_requests WHERE relay=? AND expires_at>?`, relay, s.now().Unix()).Scan(&requestID, &next)
	if err != nil {
		s.limiter.fail(s.clientIP(r), s.now())
		s.ssoFailed(w, r, "sso", errors.New("the sign-in response doesn't belong to a sign-in in progress"))
		return
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM saml_requests WHERE relay=?`, relay)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		s.ssoFailed(w, r, "sso", errors.New("the sign-in response was already used"))
		return
	}
	assertion, err := sp.ParseResponse(r, []string{requestID})
	if err != nil {
		s.limiter.fail(s.clientIP(r), s.now())
		var invalid *saml.InvalidResponseError
		if errors.As(err, &invalid) {
			err = invalid.PrivateErr // says why, and it's only for the log
		}
		s.ssoFailed(w, r, "sso", err)
		return
	}
	// The same assertion can't be used twice, even within its validity.
	until := s.now().Add(samlRequestTTL)
	if assertion.Conditions != nil && assertion.Conditions.NotOnOrAfter.After(until) {
		until = assertion.Conditions.NotOnOrAfter
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM saml_assertions WHERE expires_at<?`, s.now().Unix()); err != nil {
		s.serverError(w, r, err)
		return
	}
	res, err = s.db.ExecContext(ctx, `INSERT INTO saml_assertions (id, expires_at) VALUES (?,?) ON CONFLICT DO NOTHING`, assertion.ID, until.Unix())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		s.ssoFailed(w, r, "sso", errors.New("that assertion was already used"))
		return
	}
	email, groups := samlIdentity(assertion)
	if email == "" {
		s.ssoFailed(w, r, "email", errors.New("the assertion names no email address"))
		return
	}
	s.finishSignIn(w, r, email, "SAML", groups, next)
}

func samlIdentity(a *saml.Assertion) (string, []string) {
	email := ""
	var groups []string
	for _, statement := range a.AttributeStatements {
		for _, attr := range statement.Attributes {
			name := attr.Name
			if email == "" && (slices.Contains(samlEmailAttributes, name) || slices.Contains(samlEmailAttributes, attr.FriendlyName)) && len(attr.Values) > 0 {
				email = attr.Values[0].Value
			}
			if slices.Contains(samlGroupAttributes, name) || slices.Contains(samlGroupAttributes, attr.FriendlyName) {
				for _, v := range attr.Values {
					groups = append(groups, v.Value)
				}
			}
		}
	}
	if email == "" && a.Subject != nil && a.Subject.NameID != nil && strings.Contains(a.Subject.NameID.Value, "@") {
		email = a.Subject.NameID.Value
	}
	return strings.ToLower(strings.TrimSpace(email)), groups
}

func (s *Server) uiSAMLMetadata(w http.ResponseWriter, r *http.Request) {
	sp, err := s.serviceProvider(r.Context())
	if err != nil {
		slog.Warn("could not build the SAML metadata", "err", err)
		http.Error(w, "SAML isn't ready: Pratique can't read the identity provider's metadata.", http.StatusServiceUnavailable)
		return
	}
	body, err := xml.MarshalIndent(sp.Metadata(), "", "  ")
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	_, _ = w.Write(body)
}

// --- LDAP

type ldapIdentity struct {
	Email  string
	Groups []string
}

var errLDAPRejected = errors.New("that username or password isn't right")

// ldapConnect opens a connection that can't leak a password: TLS unless it's only on this machine.
func (s *Server) ldapConnect() (*ldap.Conn, error) { return s.ldapConnectWith(s.conf()) }

func (s *Server) ldapConnectWith(c Config) (*ldap.Conn, error) {
	u, err := url.Parse(c.LDAPURL)
	if err != nil {
		return nil, err
	}
	config := &tls.Config{ServerName: u.Hostname(), MinVersion: tls.VersionTLS12}
	if ca := c.LDAPCAFile; ca != "" {
		// From the UI it's the certificate itself; from the environment, a file holding it.
		pem := []byte(ca)
		if !strings.HasPrefix(strings.TrimSpace(ca), "-----BEGIN") {
			// Only the operator's environment may name a file on the server.
			if !s.locked["ldap_ca"] {
				return nil, errors.New("the CA certificate isn't a PEM certificate")
			}
			if pem, err = os.ReadFile(ca); err != nil {
				return nil, err
			}
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("PRATIQUE_LDAP_CA holds no certificate")
		}
		config.RootCAs = pool
	}
	conn, err := ldap.DialURL(c.LDAPURL, ldap.DialWithTLSConfig(config), ldap.DialWithDialer(&net.Dialer{Timeout: ldapTimeout}))
	if err != nil {
		return nil, err
	}
	conn.SetTimeout(ldapTimeout)
	if u.Scheme == "ldap" && !isLoopbackHost(u.Hostname()) {
		if err := conn.StartTLS(config); err != nil {
			conn.Close()
			return nil, fmt.Errorf("starting TLS: %w", err)
		}
	}
	return conn, nil
}

func isLoopbackHost(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

// ldapAuthenticate finds the person with the service account, then proves the password by binding as
// them. An empty password never gets that far: many directories accept it as an anonymous bind and
// report success, which would let anyone in as anyone.
func (s *Server) ldapAuthenticate(login, password string) (ldapIdentity, error) {
	login = strings.TrimSpace(login)
	if login == "" || password == "" {
		return ldapIdentity{}, errLDAPRejected
	}
	conn, err := s.ldapConnect()
	if err != nil {
		return ldapIdentity{}, err
	}
	defer conn.Close()
	if s.conf().LDAPBindDN != "" {
		if err := conn.Bind(s.conf().LDAPBindDN, s.conf().LDAPBindPassword); err != nil {
			return ldapIdentity{}, fmt.Errorf("the service account can't sign in: %w", err)
		}
	}
	filter := strings.ReplaceAll(s.conf().LDAPUserFilter, "{login}", ldap.EscapeFilter(login))
	result, err := conn.Search(ldap.NewSearchRequest(s.conf().LDAPUserBase, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, int(ldapTimeout/time.Second), false,
		filter, []string{s.conf().LDAPEmailAttr, "memberOf"}, nil))
	if err != nil {
		return ldapIdentity{}, fmt.Errorf("searching: %w", err)
	}
	if len(result.Entries) != 1 {
		return ldapIdentity{}, errLDAPRejected // none, or too many to know which is meant
	}
	entry := result.Entries[0]
	if err := conn.Bind(entry.DN, password); err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials) {
			return ldapIdentity{}, errLDAPRejected
		}
		return ldapIdentity{}, err
	}
	id := ldapIdentity{Email: strings.ToLower(strings.TrimSpace(entry.GetAttributeValue(s.conf().LDAPEmailAttr)))}
	for _, dn := range entry.GetAttributeValues("memberOf") {
		id.Groups = append(id.Groups, dn)
		if parsed, err := ldap.ParseDN(dn); err == nil && len(parsed.RDNs) > 0 && len(parsed.RDNs[0].Attributes) > 0 {
			id.Groups = append(id.Groups, parsed.RDNs[0].Attributes[0].Value) // a group can be named by its CN
		}
	}
	return id, nil
}

func (s *Server) uiLDAPLogin(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	next := safeNext(r.PostFormValue("next"))
	if s.limiter.blocked(ip, s.now()) {
		s.renderLogin(w, r, http.StatusTooManyRequests, next, "limit")
		return
	}
	id, err := s.ldapAuthenticate(r.PostFormValue("username"), r.PostFormValue("password"))
	switch {
	case errors.Is(err, errLDAPRejected):
		s.limiter.fail(ip, s.now())
		s.logEvent(r.Context(), event{Actor: "unknown", IP: ip, Action: "login", Rule: "failed", Detail: "wrong directory username or password"})
		s.renderLogin(w, r, http.StatusUnauthorized, next, "ldap")
		return
	case err != nil:
		slog.Warn("directory sign-in failed", "err", err)
		s.renderLogin(w, r, http.StatusBadGateway, next, "ldap-down")
		return
	case id.Email == "":
		s.renderLogin(w, r, http.StatusForbidden, next, "email")
		return
	}
	s.finishSignIn(w, r, id.Email, "LDAP", id.Groups, next)
}
