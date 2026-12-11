package server

import (
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"github.com/pratiquedev/pratique/internal/version"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"text/template"
	"time"
	"unicode"
)

// Sign-in for pratique-connect follows the device flow (RFC 8628): the tool shows a short code, a
// signed-in person confirms it in the browser, and the tool collects a personal token. It works from
// an SSH session too, where a browser can't reach a callback on the machine. The token never appears
// in a URL, and only its hash is stored.

const (
	deviceCodeTTL     = 10 * time.Minute
	devicePollSeconds = 5
	// Anyone can start a sign-in, so pending codes are capped per address, with a global ceiling.
	deviceMaxPending      = 5000
	deviceMaxPendingPerIP = 20
	deviceTokenTTL        = 90 * 24 * time.Hour
	// Letters only, without vowels, so a code can't spell a word and is easy to read out.
	userCodeAlphabet = "BCDFGHJKLMNPQRSTVWXZ"
)

func newUserCode() string {
	b := make([]byte, 8)
	rand.Read(b)
	for i := range b {
		b[i] = userCodeAlphabet[int(b[i])%len(userCodeAlphabet)]
	}
	return string(b[:4]) + "-" + string(b[4:])
}

// normalUserCode accepts a code typed in lowercase, with or without the dash.
func normalUserCode(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) {
			return unicode.ToUpper(r)
		}
		return -1
	}, s)
	if len(s) != 8 {
		return ""
	}
	return s[:4] + "-" + s[4:]
}

func cleanDeviceName(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune(".-_ ", r) {
			return r
		}
		return -1
	}, strings.TrimSpace(s))
	if len(s) > 40 {
		s = s[:40]
	}
	if s == "" {
		s = "unnamed"
	}
	return s
}

// deviceStart is called by the tool. Anyone can call it, so pending codes are capped.
func (s *Server) deviceStart(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ctx := r.Context()
	now := s.now().Unix()
	if _, err := s.db.ExecContext(ctx, `DELETE FROM device_codes WHERE expires_at<=?`, now); err != nil {
		s.unavailable(w, err)
		return
	}
	ip := s.clientIP(r)
	var pending, fromIP int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*), coalesce(sum(CASE WHEN ip=? THEN 1 ELSE 0 END), 0) FROM device_codes`, ip).Scan(&pending, &fromIP); err != nil {
		s.unavailable(w, err)
		return
	}
	if pending >= deviceMaxPending || fromIP >= deviceMaxPendingPerIP {
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "slow_down"})
		return
	}
	device, err := randomHex(32)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	user := newUserCode()
	_, err = s.db.ExecContext(ctx, `INSERT INTO device_codes (device_hash, user_code, name, owner, ip, created_at, expires_at) VALUES (?,?,?,?,?,?,?)`,
		hashSecret(device), user, cleanDeviceName(r.PostFormValue("name")), "", ip, now, now+int64(deviceCodeTTL/time.Second))
	if err != nil {
		s.unavailable(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"device_code": device, "user_code": user, "verification_uri": s.cfg.PublicURL + "/connect/device",
		"expires_in": int(deviceCodeTTL / time.Second), "interval": devicePollSeconds,
	})
}

// deviceToken is polled by the tool. An approved code is used up by the first poll that sees it.
func (s *Server) deviceToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	ctx := r.Context()
	hash := hashSecret(r.PostFormValue("device_code"))
	now := s.now().Unix()
	var owner, name string
	err := s.db.QueryRowContext(ctx, `DELETE FROM device_codes WHERE device_hash=? AND owner<>'' AND expires_at>? RETURNING owner, name`, hash, now).Scan(&owner, &name)
	if errors.Is(err, sql.ErrNoRows) {
		var n int
		if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM device_codes WHERE device_hash=? AND expires_at>?`, hash, now).Scan(&n); err != nil {
			s.unavailable(w, err)
			return
		}
		if n == 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "expired_token"})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "authorization_pending"})
		return
	}
	if err != nil {
		s.unavailable(w, err)
		return
	}
	// The approver may have lost access since the approval, so check again before a token exists.
	if _, ok := s.userFor(ctx, owner, false); !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "access_denied"})
		return
	}
	tokenName := "connect: " + name
	plain, err := s.createToken(ctx, owner, tokenName, tokenOptions{}, deviceTokenTTL)
	if err != nil {
		s.unavailable(w, err)
		return
	}
	s.logEvent(ctx, event{Actor: owner, IP: s.clientIP(r), Action: "token", Rule: "created", Detail: fmt.Sprintf("created token %q by signing in with pratique-connect", tokenName)})
	writeJSON(w, http.StatusOK, map[string]any{"token": plain, "owner": owner, "expires_at": s.now().Add(deviceTokenTTL).Unix()})
}

func (s *Server) uiDevice(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusOK, "device", "Sign in a device", map[string]any{"URL": s.cfg.PublicURL})
}

// uiDeviceCheck shows which device asked before anyone approves it, so a code sent by someone else
// can be recognised.
func (s *Server) uiDeviceCheck(w http.ResponseWriter, r *http.Request) {
	code := normalUserCode(r.PostFormValue("code"))
	var name, ip string
	var created int64
	err := s.db.QueryRowContext(r.Context(), `SELECT name, ip, created_at FROM device_codes WHERE user_code=? AND owner='' AND expires_at>?`, code, s.now().Unix()).Scan(&name, &ip, &created)
	if errors.Is(err, sql.ErrNoRows) {
		s.render(w, r, http.StatusNotFound, "device", "Sign in a device", map[string]any{"URL": s.cfg.PublicURL, "Error": "That code isn't valid. Check it, or run pratique-connect login again for a new one. Codes last 10 minutes."})
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "device", "Sign in a device", map[string]any{"Code": code, "Name": name, "IP": ip, "Created": time.Unix(created, 0)})
}

func (s *Server) uiDeviceDecide(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	code := normalUserCode(r.PostFormValue("code"))
	approve := r.PostFormValue("decision") == "approve"
	var q string
	var args []any
	if approve {
		q, args = `UPDATE device_codes SET owner=? WHERE user_code=? AND owner='' AND expires_at>?`, []any{p.Actor, code, s.now().Unix()}
	} else {
		q, args = `DELETE FROM device_codes WHERE user_code=? AND owner='' AND expires_at>?`, []any{code, s.now().Unix()}
	}
	res, err := s.db.ExecContext(r.Context(), q, args...)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if n, _ := res.RowsAffected(); n != 1 {
		s.message(w, r, http.StatusNotFound, "That code has expired", "Run pratique-connect login again for a new code.")
		return
	}
	if approve {
		s.message(w, r, http.StatusOK, "Device signed in", "Go back to your terminal. pratique-connect is setting up your package managers.")
		return
	}
	s.message(w, r, http.StatusOK, "Sign-in refused", "The device didn't get a token. If you didn't start this sign-in, someone may have sent you the code on purpose.")
}

// deviceRevoke lets pratique-connect logout delete its own token.
func (s *Server) deviceRevoke(w http.ResponseWriter, r *http.Request) {
	var name, owner string
	err := s.db.QueryRowContext(r.Context(), `DELETE FROM tokens WHERE hash=? AND bot=0 RETURNING name, owner`, hashSecret(requestToken(r))).Scan(&name, &owner)
	if errors.Is(err, sql.ErrNoRows) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown_token"})
		return
	}
	if err != nil {
		s.unavailable(w, err)
		return
	}
	s.logEvent(r.Context(), event{Actor: owner, IP: s.clientIP(r), Action: "token", Rule: "revoked", Detail: fmt.Sprintf("revoked token %q with pratique-connect", name)})
	w.WriteHeader(http.StatusNoContent)
}

// deviceWhoami lets pratique-connect doctor check that its token still works.
func (s *Server) deviceWhoami(w http.ResponseWriter, r *http.Request) {
	p, ok, err := s.lookupClientToken(r.Context(), requestToken(r))
	if err != nil {
		s.unavailable(w, err)
		return
	}
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid_token"})
		return
	}
	var exp sql.NullInt64
	s.db.QueryRowContext(r.Context(), `SELECT expires_at FROM tokens WHERE hash=?`, hashSecret(requestToken(r))).Scan(&exp)
	writeJSON(w, http.StatusOK, map[string]any{"actor": p.Actor, "expires_at": exp.Int64, "server_version": version.Version})
}

var clientFile = regexp.MustCompile(`^pratique-connect-(linux|darwin)-(amd64|arm64)$|^pratique-connect-windows-(amd64|arm64)\.exe$`)

// deviceDownload serves the pratique-connect builds that ship in the image, so the tool always
// matches the server and needs no other download site.
func (s *Server) deviceDownload(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("file")
	if s.cfg.ClientsDir == "" || !clientFile.MatchString(name) {
		http.Error(w, "pratique: no pratique-connect build with that name on this server", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	http.ServeFile(w, r, filepath.Join(s.cfg.ClientsDir, name))
}

var installScript = template.Must(template.New("install").Parse(`#!/bin/sh
# Installs pratique-connect from {{.}} and signs you in.
set -eu
os=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$(uname -m)" in x86_64|amd64) arch=amd64 ;; arm64|aarch64) arch=arm64 ;; *) echo "pratique-connect: unsupported CPU $(uname -m)" >&2; exit 1 ;; esac
case "$os" in linux|darwin) ;; *) echo "pratique-connect: unsupported system $os; download it from {{.}}/connect" >&2; exit 1 ;; esac
dir="${PRATIQUE_BIN:-$HOME/.local/bin}"
mkdir -p "$dir"
curl -fsSL "{{.}}/connect/download/pratique-connect-$os-$arch" -o "$dir/pratique-connect.tmp"
chmod 755 "$dir/pratique-connect.tmp"
mv "$dir/pratique-connect.tmp" "$dir/pratique-connect"
echo "Installed $dir/pratique-connect"
case ":$PATH:" in *":$dir:"*) ;; *) echo "Add $dir to your PATH." ;; esac
exec "$dir/pratique-connect" login {{.}}
`))

func (s *Server) deviceInstallScript(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	installScript.Execute(w, s.cfg.PublicURL)
}
