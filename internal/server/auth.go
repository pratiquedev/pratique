package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pratiquedev/pratique/internal/policy"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const (
	sessionCookie = "pratique_session"
	oidcCookie    = "pratique_oidc"
	sessionTTL    = 12 * time.Hour
	adminActor    = "admin" // the admin token's identity; SSO emails always contain @
)

// principal is whoever is making a request: a signed-in person or a client token.
type principal struct {
	Actor   string // the name recorded in the audit log
	Email   string
	Admin   bool
	Publish bool
	// Triage marks an AI agent, which only ever talks to /mcp. WhoPulled lets it see people's names.
	Triage    bool
	WhoPulled bool
	// Team decides whose quarantine and rules apply to this client. Empty follows the default policy.
	Team string
}

func (p principal) Role() string {
	if p.Admin {
		return "Admin"
	}
	return "Viewer"
}

type principalKey struct{}

func withPrincipal(r *http.Request, p principal) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), principalKey{}, p))
}

func principalOf(r *http.Request) principal {
	p, _ := r.Context().Value(principalKey{}).(principal)
	return p
}

func actorOf(r *http.Request) string { return principalOf(r).Actor }

// requestToken reads a bearer token (npm) or a Basic password (pip, uv, automation).
func requestToken(r *http.Request) string {
	if _, pw, ok := r.BasicAuth(); ok {
		return pw
	}
	if t, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		return t
	}
	return ""
}

func tokenEqual(got, want string) bool {
	return want != "" && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func hashSecret(secret string) string {
	h := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(h[:])
}

// --- Client tokens, for npm, pip, uv and CI

// clientAuth identifies package clients. A bad token is always rejected, even where anonymous
// access is allowed, so a typo doesn't silently lose the caller's identity in the audit log.
func (s *Server) clientAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := requestToken(r)
		if tok == "" && s.cfg.AllowAnonymous {
			next.ServeHTTP(w, withPrincipal(r, principal{Actor: "anonymous"}))
			return
		}
		p, ok, err := s.lookupClientToken(r.Context(), tok)
		if err != nil {
			s.unavailable(w, err)
			return
		}
		if !ok {
			// A client that reached Pratique through a redirect at the network edge has no token for it yet,
			// so the message says how to connect. npm prints its own text for a 401 and never the body, but it
			// does print an npm-notice header.
			msg := "pratique: a valid client token is required. Create one at " + s.cfg.PublicURL + "/tokens, and set up your package manager as " + s.cfg.PublicURL + "/connect shows"
			w.Header().Set("WWW-Authenticate", `Basic realm="pratique"`)
			if strings.HasPrefix(r.URL.Path, "/npm/") {
				w.Header().Set("npm-notice", msg)
			}
			clientRefusal(w, r, http.StatusUnauthorized, msg)
			return
		}
		if p.Triage {
			http.Error(w, "pratique: an AI triage token can only be used at /mcp", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, withPrincipal(r, p))
	})
}

func (s *Server) lookupClientToken(ctx context.Context, tok string) (principal, bool, error) {
	if tok == "" {
		return principal{}, false, nil
	}
	for name, want := range s.cfg.ClientTokens {
		if tokenEqual(tok, want) {
			p := principal{Actor: policy.BotPrefix + name}
			if s.cfg.Managed != nil {
				p.Team = s.cfg.Managed.TokenTeams[name]
			}
			return p, true, nil
		}
	}
	var id int64
	var name, owner, team string
	var publish, bot, triage, whoPulled bool
	var lastUsed int64
	// The lookup is by hash, so timing reveals nothing useful about the token.
	err := s.db.QueryRowContext(ctx,
		`SELECT id, name, owner, team, publish, bot, triage, who_pulled, coalesce(last_used, 0) FROM tokens
		 WHERE hash=? AND (expires_at IS NULL OR expires_at>?)`, hashSecret(tok), s.now().Unix()).Scan(&id, &name, &owner, &team, &publish, &bot, &triage, &whoPulled, &lastUsed)
	if errors.Is(err, sql.ErrNoRows) {
		return principal{}, false, nil
	}
	if err != nil {
		return principal{}, false, err
	}
	if s.now().Unix()-lastUsed > 60 {
		if _, err := s.db.ExecContext(ctx, `UPDATE tokens SET last_used=? WHERE id=?`, s.now().Unix(), id); err != nil {
			slog.Warn("could not update token last_used", "err", err)
		}
	}
	if bot {
		return principal{Actor: policy.BotPrefix + name, Email: owner, Publish: publish, Triage: triage, WhoPulled: whoPulled, Team: team}, true, nil
	}
	if team, err = s.personalTeam(ctx, owner, team); err != nil {
		return principal{}, false, err
	}
	return principal{Actor: owner + " (" + name + ")", Email: owner, Publish: publish, Team: team}, true, nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// createToken returns the plaintext once; only its hash is stored.
func (s *Server) createToken(ctx context.Context, owner, name string, o tokenOptions, ttl time.Duration) (string, error) {
	secret, err := randomHex(24)
	if err != nil {
		return "", err
	}
	plain := "prq_" + secret
	var expires any
	if ttl > 0 {
		expires = s.now().Add(ttl).Unix()
	}
	_, err = s.db.ExecContext(ctx,
		`INSERT INTO tokens (hash, name, owner, team, publish, bot, triage, who_pulled, created_at, expires_at) VALUES (?,?,?,?,?,?,?,?,?,?)`,
		hashSecret(plain), name, owner, o.Team, o.Publish, boolInt(o.Bot), boolInt(o.Triage), boolInt(o.WhoPulled), s.now().Unix(), expires)
	return plain, err
}

type tokenOptions struct {
	Publish, Bot, Triage, WhoPulled bool
	Team                            string
}

// --- Web sessions

func (s *Server) secureCookies() bool { return strings.HasPrefix(s.cfg.PublicURL, "https://") }

func (s *Server) startSession(ctx context.Context, w http.ResponseWriter, email string) error {
	return s.startSessionAs(ctx, w, email, false)
}

// startSessionAs records whether a group from the sign-in made this person an admin. It lasts as long as
// the session, because SAML and LDAP only say so when someone signs in.
func (s *Server) startSessionAs(ctx context.Context, w http.ResponseWriter, email string, admin bool) error {
	secret, err := randomHex(32)
	if err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at<?`, s.now().Unix()); err != nil {
		return err
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO sessions (hash, email, expires_at, admin) VALUES (?,?,?,?)`,
		hashSecret(secret), email, s.now().Add(sessionTTL).Unix(), boolInt(admin)); err != nil {
		return err
	}
	// Only admins may publish. Group-based admin status is only known at sign-in, so this is where a
	// former admin's personal tokens lose publish access. Bot tokens serve CI and keep theirs.
	if p, ok := s.userFor(ctx, email, admin); ok && !p.Admin {
		// publish is a boolean on Postgres, so it's compared with bound values rather than 0 and 1.
		res, err := s.db.ExecContext(ctx, `UPDATE tokens SET publish=? WHERE owner=? AND bot=0 AND publish=?`, false, email, true)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			s.logEvent(ctx, event{Actor: "system", Action: "setting", Rule: "publish", Detail: fmt.Sprintf("removed publish access from %d of %s's tokens, who is no longer an admin", n, email)})
		}
	}
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: secret, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode,
		Secure: s.secureCookies(), MaxAge: int(sessionTTL.Seconds()),
	})
	return nil
}

// userFor builds a principal from an email, re-evaluating access on every request so that removing
// someone from the allow or admin list takes effect without waiting for the session to expire.
func (s *Server) userFor(ctx context.Context, email string, sessionAdmin bool) (principal, bool) {
	if email == adminActor {
		return principal{Actor: adminActor, Admin: true, Publish: true}, s.cfg.AdminToken != ""
	}
	if !s.emailAllowed(email) {
		return principal{}, false
	}
	if ok, err := s.provisionedOK(ctx, email); err != nil || !ok {
		return principal{}, false
	}
	admin := sessionAdmin || slices.Contains(s.conf().Admins, email) || s.scimAdmin(ctx, email)
	return principal{Actor: email, Email: email, Admin: admin, Publish: admin}, true
}

func (s *Server) emailAllowed(email string) bool {
	_, domain, ok := strings.Cut(email, "@")
	if !ok || domain == "" {
		return false
	}
	// A company's own SAML or LDAP only knows its own people, so an empty list means all of them. OIDC
	// can be a public provider, which is why it refuses to start without one.
	if len(s.conf().Allowed) == 0 && (s.conf().SAMLMetadata != "" || s.conf().LDAPURL != "") {
		return true
	}
	return slices.Contains(s.conf().Allowed, email) || slices.Contains(s.conf().Allowed, "@"+domain)
}

func (s *Server) currentUser(r *http.Request) (principal, bool) {
	// Scripts authenticate on each request. A token that doesn't match still falls through to the
	// cookie, because browsers keep resending old Basic credentials for an address.
	// Guesses here share the login form's limit, or they'd be a way around it.
	tok, ip := requestToken(r), s.clientIP(r)
	if tok != "" && !s.limiter.blocked(ip, s.now()) && tokenEqual(tok, s.cfg.AdminToken) {
		return s.userFor(r.Context(), adminActor, false)
	}
	failed := func() (principal, bool) {
		if tok != "" {
			s.limiter.fail(ip, s.now())
		}
		return principal{}, false
	}
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return failed()
	}
	var email string
	var sessionAdmin bool
	err = s.db.QueryRowContext(r.Context(), `SELECT email, admin FROM sessions WHERE hash=? AND expires_at>?`,
		hashSecret(c.Value), s.now().Unix()).Scan(&email, &sessionAdmin)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) {
			slog.Error("session lookup failed", "err", err)
		}
		return failed()
	}
	// A wrong token sent with a valid session still counts as a guess, or a signed-in viewer could try
	// admin tokens without limit. Browsers resend a client token they were given, so that doesn't count.
	if tok != "" {
		if _, ok, err := s.lookupClientToken(r.Context(), tok); err == nil && !ok {
			s.limiter.fail(ip, s.now())
		}
	}
	return s.userFor(r.Context(), email, sessionAdmin)
}

// requireUser sends browsers to the login page and scripts a plain 401.
func (s *Server) requireUser(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := s.currentUser(r)
		if !ok {
			// Browsers always get the login page, even when sending stale credentials. Scripts get a 401.
			if r.Method == http.MethodGet && (r.Header.Get("Authorization") == "" || strings.Contains(r.Header.Get("Accept"), "text/html")) {
				http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusSeeOther)
				return
			}
			http.Error(w, "Sign in to continue.", http.StatusUnauthorized)
			return
		}
		next(w, withPrincipal(r, p))
	}
}

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return s.requireUser(func(w http.ResponseWriter, r *http.Request) {
		if !principalOf(r).Admin {
			s.message(w, r, http.StatusForbidden, "Admin access required", "Ask an admin to make this change. You can request an exception from the package's page.")
			return
		}
		next(w, r)
	})
}

// safeNext keeps post-login redirects on this site.
func safeNext(next string) string {
	// url.Parse rejects control characters, which browsers strip, turning /<tab>/host into //host.
	u, err := url.Parse(next)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil {
		return "/"
	}
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.Contains(next, "\\") {
		return "/"
	}
	return next
}

// loginLimiter slows token guessing per address.
// ponytail: in-memory and per-process, which is enough for one instance; share it when scaling out.
type loginLimiter struct {
	mu    sync.Mutex
	fails map[string][]time.Time
}

const (
	maxLoginFails   = 10
	loginFailWindow = time.Minute
)

func (l *loginLimiter) blocked(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	recent := slices.DeleteFunc(l.fails[ip], func(t time.Time) bool { return now.Sub(t) > loginFailWindow })
	if len(recent) == 0 {
		delete(l.fails, ip)
		return false
	}
	l.fails[ip] = recent
	return len(recent) >= maxLoginFails
}

func (l *loginLimiter) fail(ip string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fails == nil {
		l.fails = map[string][]time.Time{}
	}
	l.fails[ip] = append(l.fails[ip], now)
}

func (s *Server) uiLogin(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.currentUser(r); ok {
		http.Redirect(w, r, safeNext(r.URL.Query().Get("next")), http.StatusSeeOther)
		return
	}
	s.renderLogin(w, r, http.StatusOK, safeNext(r.URL.Query().Get("next")), r.URL.Query().Get("error"))
}

func (s *Server) renderLogin(w http.ResponseWriter, r *http.Request, code int, next, errCode string) {
	msg := map[string]string{
		"denied": "This account isn't allowed to use Pratique. Ask an admin to add you.",
		"sso":    "Single sign-on didn't complete. Try again, or contact your admin if it keeps failing.",
		"email":  "Your identity provider didn't confirm your email address, so you can't sign in.",
	}[errCode]
	if errCode == "token" {
		msg = "That admin token isn't valid."
	}
	if errCode == "limit" {
		msg = "Too many failed attempts. Wait a minute and try again."
	}
	if errCode == "ldap" {
		msg = "That username or password isn't right."
	}
	if errCode == "ldap-down" {
		msg = "Pratique can't reach your directory right now. Try again, or contact your admin if it keeps failing."
	}
	s.renderBare(w, code, "login", "Sign in", map[string]any{
		"Next": next, "Error": msg, "SSO": s.conf().OIDCIssuer != "", "SAML": s.conf().SAMLMetadata != "", "LDAP": s.conf().LDAPURL != "", "Token": s.cfg.AdminToken != "",
	})
}

func (s *Server) uiLoginPost(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	next := safeNext(r.PostFormValue("next"))
	if s.limiter.blocked(ip, s.now()) {
		s.renderLogin(w, r, http.StatusTooManyRequests, next, "limit")
		return
	}
	if !tokenEqual(r.PostFormValue("token"), s.cfg.AdminToken) {
		s.limiter.fail(ip, s.now())
		s.logEvent(r.Context(), event{Actor: "unknown", IP: ip, Action: "login", Rule: "failed", Detail: "wrong admin token"})
		s.renderLogin(w, r, http.StatusUnauthorized, next, "token")
		return
	}
	if err := s.startSession(r.Context(), w, adminActor); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.logEvent(r.Context(), event{Actor: adminActor, IP: ip, Action: "login", Rule: "token", Detail: "signed in with the admin token"})
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (s *Server) uiLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		if _, err := s.db.ExecContext(r.Context(), `DELETE FROM sessions WHERE hash=?`, hashSecret(c.Value)); err != nil {
			slog.Error("session delete failed", "err", err)
		}
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: s.secureCookies(), MaxAge: -1})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// --- OIDC

func (s *Server) oidcContext(ctx context.Context) context.Context {
	return oidc.ClientContext(ctx, s.plain)
}

// provider discovers the issuer once. It isn't done at startup, so an identity provider outage
// can't stop package traffic. The background context matters: go-oidc keeps it for key refresh.
func (s *Server) provider() (*oidc.Provider, error) {
	s.oidcMu.Lock()
	defer s.oidcMu.Unlock()
	if s.oidcProvider != nil {
		return s.oidcProvider, nil
	}
	p, err := oidc.NewProvider(s.oidcContext(context.Background()), s.conf().OIDCIssuer)
	if err != nil {
		return nil, err
	}
	s.oidcProvider = p
	return p, nil
}

func (s *Server) oauthConfig(p *oidc.Provider) *oauth2.Config {
	return &oauth2.Config{
		ClientID: s.conf().OIDCClientID, ClientSecret: s.conf().OIDCClientSecret,
		Endpoint: p.Endpoint(), RedirectURL: s.cfg.PublicURL + "/auth/callback",
		Scopes: []string{oidc.ScopeOpenID, "email", "profile"},
	}
}

func (s *Server) ssoFailed(w http.ResponseWriter, r *http.Request, code string, err error) {
	if err != nil {
		slog.Warn("single sign-on failed", "reason", code, "err", err)
	}
	http.Redirect(w, r, "/login?error="+code, http.StatusSeeOther)
}

func (s *Server) uiSSOStart(w http.ResponseWriter, r *http.Request) {
	if s.conf().OIDCIssuer == "" {
		http.NotFound(w, r)
		return
	}
	p, err := s.provider()
	if err != nil {
		s.ssoFailed(w, r, "sso", err)
		return
	}
	state, err1 := randomHex(24)
	nonce, err2 := randomHex(24)
	if err := errors.Join(err1, err2); err != nil {
		s.serverError(w, r, err)
		return
	}
	verifier := oauth2.GenerateVerifier()
	next := safeNext(r.URL.Query().Get("next"))
	http.SetCookie(w, &http.Cookie{
		Name: oidcCookie, Value: url.Values{"s": {state}, "n": {nonce}, "v": {verifier}, "r": {next}}.Encode(),
		Path: "/auth", HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: s.secureCookies(), MaxAge: 600,
	})
	http.Redirect(w, r, s.oauthConfig(p).AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)), http.StatusSeeOther)
}

func (s *Server) uiSSOCallback(w http.ResponseWriter, r *http.Request) {
	if s.conf().OIDCIssuer == "" {
		http.NotFound(w, r)
		return
	}
	c, err := r.Cookie(oidcCookie)
	if err != nil {
		s.ssoFailed(w, r, "sso", errors.New("the sign-in cookie is missing or expired"))
		return
	}
	http.SetCookie(w, &http.Cookie{Name: oidcCookie, Path: "/auth", HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: s.secureCookies(), MaxAge: -1})
	saved, err := url.ParseQuery(c.Value)
	if err != nil || !tokenEqual(r.URL.Query().Get("state"), saved.Get("s")) {
		s.ssoFailed(w, r, "sso", errors.New("state mismatch"))
		return
	}
	email, groups, err := s.exchangeCode(r.Context(), r.URL.Query().Get("code"), saved)
	if errors.Is(err, errEmailUnverified) {
		s.ssoFailed(w, r, "email", err)
		return
	}
	if err != nil {
		s.ssoFailed(w, r, "sso", err)
		return
	}
	ip := s.clientIP(r)
	allowed, err := s.loginAllowed(r.Context(), email)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if !allowed {
		s.logEvent(r.Context(), event{Actor: email, IP: ip, Action: "login", Rule: "failed", Detail: "account not on the allow list"})
		s.ssoFailed(w, r, "denied", nil)
		return
	}
	if err := s.rememberGroups(r.Context(), email, groups); err != nil {
		s.serverError(w, r, err)
		return
	}
	if err := s.startSessionAs(r.Context(), w, email, s.inAdminGroup(groups)); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.logEvent(r.Context(), event{Actor: email, IP: ip, Action: "login", Rule: "sso", Detail: "signed in with single sign-on"})
	http.Redirect(w, r, safeNext(saved.Get("r")), http.StatusSeeOther)
}

var errEmailUnverified = errors.New("email not verified by the identity provider")

// exchangeCode redeems the code and verifies the ID token's signature, issuer, audience, expiry
// and nonce. It returns the lowercased, verified email and the groups the provider listed.
func (s *Server) exchangeCode(ctx context.Context, code string, saved url.Values) (string, []string, error) {
	p, err := s.provider()
	if err != nil {
		return "", nil, err
	}
	octx := s.oidcContext(ctx)
	tok, err := s.oauthConfig(p).Exchange(octx, code, oauth2.VerifierOption(saved.Get("v")))
	if err != nil {
		return "", nil, fmt.Errorf("exchanging code: %w", err)
	}
	raw, ok := tok.Extra("id_token").(string)
	if !ok {
		return "", nil, errors.New("the token response has no id_token")
	}
	idt, err := p.Verifier(&oidc.Config{ClientID: s.conf().OIDCClientID, Now: s.now}).Verify(octx, raw)
	if err != nil {
		return "", nil, fmt.Errorf("verifying id_token: %w", err)
	}
	if !tokenEqual(idt.Nonce, saved.Get("n")) {
		return "", nil, errors.New("nonce mismatch")
	}
	var claims struct {
		Email    string     `json:"email"`
		Verified *bool      `json:"email_verified"`
		Groups   oidcGroups `json:"groups"`
	}
	if err := idt.Claims(&claims); err != nil {
		return "", nil, fmt.Errorf("reading claims: %w", err)
	}
	if claims.Email == "" || (!s.conf().OIDCTrustEmail && (claims.Verified == nil || !*claims.Verified)) {
		return "", nil, errEmailUnverified
	}
	return strings.ToLower(claims.Email), claims.Groups, nil
}
