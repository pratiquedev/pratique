package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// maxPublishTokenDays limits a personal token with publish access.
const maxPublishTokenDays = 90

type tokenRow struct {
	ID                              int64
	Name, Owner                     string
	Publish, Bot, Triage, WhoPulled bool
	Team                            string
	CreatedAt, LastUsed, ExpiresAt  time.Time
}

func (s *Server) tokenList(ctx context.Context, r *http.Request, p principal) ([]tokenRow, pager, error) {
	where := ""
	args := []any{}
	if !p.Admin {
		where = ` WHERE owner=?`
		args = append(args, p.Actor)
	}
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM tokens`+where, args...).Scan(&total); err != nil {
		return nil, pager{}, err
	}
	page := newPager(r, total, tokensPageSize)
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, owner, team, publish, bot, triage, who_pulled, created_at, coalesce(last_used,0), coalesce(expires_at,0) FROM tokens`+where+` ORDER BY id DESC LIMIT ? OFFSET ?`, append(args, page.Size, page.Offset())...)
	if err != nil {
		return nil, pager{}, err
	}
	defer rows.Close()
	var out []tokenRow
	for rows.Next() {
		var t tokenRow
		var created, used, exp int64
		if err := rows.Scan(&t.ID, &t.Name, &t.Owner, &t.Team, &t.Publish, &t.Bot, &t.Triage, &t.WhoPulled, &created, &used, &exp); err != nil {
			return nil, pager{}, err
		}
		t.CreatedAt = time.Unix(created, 0)
		if used > 0 {
			t.LastUsed = time.Unix(used, 0)
		}
		if exp > 0 {
			t.ExpiresAt = time.Unix(exp, 0)
		}
		out = append(out, t)
	}
	return out, page, rows.Err()
}

func (s *Server) renderTokens(w http.ResponseWriter, r *http.Request, created string) {
	pub, _ := url.Parse(s.cfg.PublicURL)
	if pub == nil {
		pub = &url.URL{}
	}
	list, page, err := s.tokenList(r.Context(), r, principalOf(r))
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	teams, err := s.allTeams(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	mine, err := s.myTeams(r.Context(), principalOf(r).Email)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "tokens", "Access tokens", map[string]any{
		"URL": s.cfg.PublicURL, "Host": pub.Host, "HostName": pub.Hostname(), "Scheme": pub.Scheme,
		"MyTeams": mine, "List": list, "Pager": page, "Created": created, "Teams": teams, "Expiries": []struct {
			Days  int
			Label string
		}{{90, "90 days"}, {30, "30 days"}, {365, "1 year"}, {0, "No expiry"}},
	})
}

func (s *Server) uiTokens(w http.ResponseWriter, r *http.Request) { s.renderTokens(w, r, "") }

func (s *Server) uiCreateToken(w http.ResponseWriter, r *http.Request) {
	p := principalOf(r)
	name := strings.TrimSpace(r.PostFormValue("name"))
	if name == "" || len(name) > 60 {
		s.message(w, r, http.StatusBadRequest, "Name your token", "Use up to 60 characters, such as “laptop” or “ci”, so the audit log shows where a download came from.")
		return
	}
	publish := r.PostFormValue("publish") == "on"
	if publish && !p.Admin {
		s.message(w, r, http.StatusForbidden, "Admin access required", "Only admins can create tokens with publish access. Ask an admin to create one.")
		return
	}
	days, err := strconv.Atoi(r.PostFormValue("expires_days"))
	if err != nil || days < 0 || days > 365 {
		s.message(w, r, http.StatusBadRequest, "That token wasn't created", "Choose one of the offered expiry options.")
		return
	}
	kind := r.PostFormValue("kind")
	// A personal token that can publish is valuable to steal, and outlives its owner's admin role unless
	// they sign in again, so it can't last longer than 90 days.
	if publish && kind != "bot" && kind != "agent" && (days == 0 || days > maxPublishTokenDays) {
		s.message(w, r, http.StatusBadRequest, "That token wasn't created", fmt.Sprintf("A personal token with publish access must expire within %d days. Use a bot token for CI.", maxPublishTokenDays))
		return
	}
	opts := tokenOptions{Publish: publish, Bot: kind == "bot" || kind == "agent", Triage: kind == "agent", WhoPulled: kind == "agent" && r.PostFormValue("who_pulled") == "on"}
	if team := r.PostFormValue("team"); team != "" {
		if !p.Admin {
			mine, err := s.myTeams(r.Context(), p.Email)
			if err != nil {
				s.serverError(w, r, err)
				return
			}
			if !slices.Contains(mine, team) {
				s.message(w, r, http.StatusForbidden, "That token wasn't created", "You can only put a token in a team you belong to.")
				return
			}
		}
		t, err := s.loadTeam(r.Context(), team)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		if t == nil {
			s.message(w, r, http.StatusBadRequest, "That token wasn't created", "There's no team with that name.")
			return
		}
		opts.Team = team
	}
	if opts.Bot && !p.Admin {
		s.message(w, r, http.StatusForbidden, "Admin access required", "Only admins can create tokens for bots and AI agents. Ask an admin to create one.")
		return
	}
	if opts.Triage && publish {
		s.message(w, r, http.StatusBadRequest, "That token wasn't created", "An AI triage token can't publish packages. Clear that option and try again.")
		return
	}
	bot := opts.Bot
	plain, err := s.createToken(r.Context(), p.Actor, name, opts, time.Duration(days)*24*time.Hour)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.logEvent(r.Context(), event{Actor: p.Actor, IP: s.clientIP(r), Action: "token", Rule: "created", Detail: fmt.Sprintf("created token %q (publish access: %t, bot: %t, AI triage: %t, who pulled: %t)", name, publish, bot, opts.Triage, opts.WhoPulled)})
	// Rendered directly, not redirected, so the secret never appears in a URL. It's shown once.
	s.renderTokens(w, r, plain)
}

func (s *Server) uiRevokeToken(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	p := principalOf(r)
	q, args := `DELETE FROM tokens WHERE id=? RETURNING name`, []any{id}
	if !p.Admin {
		q, args = `DELETE FROM tokens WHERE id=? AND owner=? RETURNING name`, []any{id, p.Actor}
	}
	var name string
	err = s.db.QueryRowContext(r.Context(), q, args...).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.logEvent(r.Context(), event{Actor: p.Actor, IP: s.clientIP(r), Action: "token", Rule: "revoked", Detail: fmt.Sprintf("revoked token %q", name)})
	noticeRedirect(w, r, samePage(r, "/tokens"), "token-revoked")
}
