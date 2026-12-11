package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/pratiquedev/pratique/internal/policy"
)

// A project or build name has one owner, so a token can't rewrite what another team reported. That matters
// because these records decide who gets a malware alert and what cleanup keeps: replacing a project's list
// would quietly hide a bad package. Projects and builds share one set of names, since they usually name the
// same repository, and an owner is stored with its kind so a person can later move into a team.
const (
	ownerTeam  = "team:"
	ownerActor = "actor:"
)

// ownerIdentity is the person or bot behind a client, so all of someone's tokens count as them. A personal
// token's actor also names the token, as in "alice@example.com (laptop)".
func ownerIdentity(p principal) string {
	if p.Email == "" || strings.HasPrefix(p.Actor, policy.BotPrefix) {
		return p.Actor
	}
	return p.Email
}

// writerOwner is who a new record belongs to if this client writes it first.
func writerOwner(p principal) string {
	if p.Team != "" {
		return ownerTeam + p.Team
	}
	return ownerActor + ownerIdentity(p)
}

// ownedBy says whether a person or bot owns a record. Older records were given the writer's full actor, which
// can name a token.
func ownedBy(owner string, p principal) bool {
	id := ownerActor + ownerIdentity(p)
	return owner == id || strings.HasPrefix(owner, id+" (")
}

func ownerLabel(owner string) string {
	if team, ok := strings.CutPrefix(owner, ownerTeam); ok {
		return "team " + team
	}
	if actor, ok := strings.CutPrefix(owner, ownerActor); ok {
		return actor
	}
	return "nobody yet"
}

// ownerError is a write refused because someone else owns the name.
type ownerError struct{ Name, Owner string }

func (e ownerError) Error() string {
	if e.Owner == "" {
		return fmt.Sprintf("%s has no owner yet, and only a team can claim it. Ask an admin to put your token in a team", e.Name)
	}
	return fmt.Sprintf("%s belongs to %s. Report it with that owner's token, or ask an admin to change its owner", e.Name, ownerLabel(e.Owner))
}

type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// nameOwner finds who owns a name. The project decides if there is one, then the newest build.
func nameOwner(ctx context.Context, q rowQuerier, name string) (owner string, found bool, err error) {
	err = q.QueryRowContext(ctx, `SELECT owner FROM projects WHERE name=?`, name).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		err = q.QueryRowContext(ctx, `SELECT owner FROM builds WHERE name=? ORDER BY created_at DESC, id DESC LIMIT 1`, name).Scan(&owner)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return owner, err == nil, err
}

// claimName decides whether this client may write a name, and returns the owner to store. A token moved
// into a team brings its own names along. An admin can write anything without taking it over. needTeam stops
// someone with no team from claiming a new name.
func claimName(ctx context.Context, q rowQuerier, p principal, name string, needTeam bool) (string, error) {
	owner, found, err := nameOwner(ctx, q, name)
	if err != nil {
		return "", err
	}
	return decideOwner(p, name, owner, found, needTeam)
}

// decideOwner applies the ownership rules to a name's current owner.
func decideOwner(p principal, name, owner string, found, needTeam bool) (string, error) {
	mine := writerOwner(p)
	switch {
	case !found || owner == "":
		if needTeam && p.Team == "" && !p.Admin {
			return "", ownerError{name, ""}
		}
		return mine, nil
	case p.Admin:
		return owner, nil
	case owner == mine || ownedBy(owner, p):
		return mine, nil
	}
	return "", ownerError{name, owner}
}

// logRefusedWrite is for the security team: someone tried to rewrite a record that isn't theirs.
func (s *Server) logRefusedWrite(ctx context.Context, p principal, kind string, e ownerError) {
	s.logEvent(ctx, event{Actor: p.Actor, Action: "write-refused", Rule: kind, Detail: fmt.Sprintf("tried to report %s, which belongs to %s", e.Name, ownerLabel(e.Owner))})
}

// ownership is what the project and build pages show about a name's owner.
type ownership struct {
	Name, Label, Team string
	Teams             []team
	Admin             bool
	Package           bool   // a private package's name, which owners publish under rather than report
	Eco               string // set only for a private package
}

func (s *Server) ownershipOf(ctx context.Context, p principal, name string) (ownership, error) {
	owner, _, err := nameOwner(ctx, s.db, name)
	if err != nil {
		return ownership{}, err
	}
	return s.ownershipWith(ctx, p, name, owner)
}

// packageOwnership is who may publish new versions of a private package.
func (s *Server) packageOwnership(ctx context.Context, p principal, eco, name string) (ownership, error) {
	var owner string
	err := s.db.QueryRowContext(ctx, `SELECT owner FROM private_files WHERE eco=? AND name=? ORDER BY published_at LIMIT 1`, eco, name).Scan(&owner)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return ownership{}, err
	}
	o, err := s.ownershipWith(ctx, p, name, owner)
	o.Package = true
	o.Eco = eco
	return o, err
}

func (s *Server) ownershipWith(ctx context.Context, p principal, name, owner string) (ownership, error) {
	o := ownership{Name: name, Label: ownerLabel(owner), Team: strings.TrimPrefix(owner, ownerTeam), Admin: p.Admin}
	if !strings.HasPrefix(owner, ownerTeam) {
		o.Team = ""
	}
	if p.Admin {
		teams, err := s.allTeams(ctx)
		if err != nil {
			return ownership{}, err
		}
		o.Teams = teams
	}
	return o, nil
}

// uiSetOwner lets an admin hand a name to a team, or free it for the next client that reports it.
func (s *Server) uiSetOwner(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	name, teamName := r.PostFormValue("name"), r.PostFormValue("team")
	owner := ""
	if teamName != "" {
		t, err := s.loadTeam(ctx, teamName)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		if t == nil {
			s.message(w, r, http.StatusBadRequest, "The owner wasn't changed", "There's no team with that name.")
			return
		}
		owner = ownerTeam + teamName
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	defer tx.Rollback()
	// A project and a private package can share a name, so the form says which one it means: the
	// package page sends the ecosystem, and a project or build page doesn't.
	queries := []string{`UPDATE projects SET owner=? WHERE name=?`, `UPDATE builds SET owner=? WHERE name=?`}
	args := []any{owner, name}
	eco := r.PostFormValue("eco")
	if eco != "" {
		queries = []string{`UPDATE private_files SET owner=? WHERE name=? AND eco=?`}
		args = append(args, eco)
	}
	var changed int64
	for _, q := range queries {
		res, err := tx.ExecContext(ctx, q, args...)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		n, _ := res.RowsAffected()
		changed += n
	}
	if changed == 0 {
		http.NotFound(w, r)
		return
	}
	if err := tx.Commit(); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.logEvent(ctx, event{Actor: actorOf(r), IP: s.clientIP(r), Action: "setting", Rule: "owner", Detail: fmt.Sprintf("%s now belongs to %s", name, ownerLabel(owner))})
	if eco != "" {
		noticeRedirect(w, r, pkgPath(eco, name)+"?tab=policy", "owner-set-package")
		return
	}
	var id int64
	if err := s.db.QueryRowContext(ctx, `SELECT id FROM projects WHERE name=?`, name).Scan(&id); err == nil {
		noticeRedirect(w, r, "/projects/"+strconv.FormatInt(id, 10), "owner-set")
		return
	}
	if err := s.db.QueryRowContext(ctx, `SELECT id FROM builds WHERE name=? ORDER BY created_at DESC, id DESC LIMIT 1`, name).Scan(&id); err == nil {
		noticeRedirect(w, r, "/builds/"+strconv.FormatInt(id, 10), "owner-set")
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
