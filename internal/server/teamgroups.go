package server

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
)

// A team can list identity provider groups, so people and their personal tokens join it without an admin
// doing anything, and leave it when the group says so. Groups come from SCIM, which is current, or from the
// last sign-in over OIDC, SAML or LDAP, which is as fresh as that sign-in. Bot tokens don't follow a person,
// so their team stays whatever an admin chose.

// oidcGroups reads a groups claim, which some providers send as one string when there's a single group.
type oidcGroups []string

func (g *oidcGroups) UnmarshalJSON(b []byte) error {
	var one string
	if len(b) > 0 && b[0] == '"' && json.Unmarshal(b, &one) == nil {
		*g = oidcGroups{one}
		return nil
	}
	var many []string
	if json.Unmarshal(b, &many) != nil {
		*g = nil // an unreadable claim counts as no groups, and shouldn't stop someone signing in
		return nil
	}
	*g = many
	return nil
}

// rememberGroups replaces what the last sign-in said. A provider that sends no groups empties the list, so
// someone can lose a team but never keep one they may have left.
func (s *Server) rememberGroups(ctx context.Context, email string, groups []string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM person_groups WHERE email=?`, email); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, g := range groups {
		g = strings.ToLower(strings.TrimSpace(g))
		if g == "" || seen[g] {
			continue
		}
		seen[g] = true
		if _, err := tx.ExecContext(ctx, `INSERT INTO person_groups (email, name) VALUES (?,?)`, email, g); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Server) queryStrings(ctx context.Context, q string, args ...any) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *Server) personSCIMGroups(ctx context.Context, email string) ([]string, error) {
	return s.queryStrings(ctx, `SELECT g.name FROM people_groups g JOIN people_group_members m ON m.group_id=g.id JOIN people p ON p.id=m.person_id WHERE p.email=? AND p.active=1`, email)
}

// groupTeams maps each lowercased group to the teams that list it.
func (s *Server) groupTeams(ctx context.Context) (map[string][]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT team, name FROM team_groups`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var team, group string
		if err := rows.Scan(&team, &group); err != nil {
			return nil, err
		}
		if !s.managedTeam(team) { // the file wins over a team of the same name made in the UI
			out[group] = append(out[group], team)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if s.cfg.Managed != nil {
		for _, t := range s.cfg.Managed.Teams {
			for _, g := range t.Groups {
				g = strings.ToLower(g)
				out[g] = append(out[g], t.Name)
			}
		}
	}
	return out, nil
}

func (s *Server) teamsOfPerson(ctx context.Context, email string, mapping map[string][]string) ([]string, error) {
	if len(mapping) == 0 || email == "" {
		return nil, nil
	}
	remembered, err := s.queryStrings(ctx, `SELECT name FROM person_groups WHERE email=?`, email)
	if err != nil {
		return nil, err
	}
	fromSCIM, err := s.personSCIMGroups(ctx, email)
	if err != nil {
		return nil, err
	}
	// For a person SCIM provisions, SCIM alone decides who is in a group that SCIM manages, so a
	// group remembered from sign-in doesn't outlive a removal there.
	managed, err := s.queryStrings(ctx, `SELECT name FROM people_groups WHERE EXISTS (SELECT 1 FROM people WHERE email=?)`, email)
	if err != nil {
		return nil, err
	}
	for i := range managed {
		managed[i] = strings.ToLower(managed[i])
	}
	remembered = slices.DeleteFunc(remembered, func(g string) bool { return slices.Contains(managed, strings.ToLower(g)) })
	var out []string
	for _, g := range append(remembered, fromSCIM...) {
		out = append(out, mapping[strings.ToLower(g)]...)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// myTeams lists the teams a person belongs to through their groups.
func (s *Server) myTeams(ctx context.Context, email string) ([]string, error) {
	mapping, err := s.groupTeams(ctx)
	if err != nil {
		return nil, err
	}
	return s.teamsOfPerson(ctx, email, mapping)
}

// personalTeam is the team a person's token acts for right now. A token keeps a team an admin chose unless
// that team is run by groups and the person has left them. With no team of its own, a token joins the person's
// team when they have exactly one, since with several there's no way to know which they meant.
// ponytail: a few small queries on each personal token's request. Cache per token if that shows up under load.
func (s *Server) personalTeam(ctx context.Context, email, tokenTeam string) (string, error) {
	mapping, err := s.groupTeams(ctx)
	if err != nil || len(mapping) == 0 {
		return tokenTeam, err
	}
	mine, err := s.teamsOfPerson(ctx, email, mapping)
	if err != nil {
		return "", err
	}
	if tokenTeam != "" {
		runByGroups := false
		for _, teams := range mapping {
			runByGroups = runByGroups || slices.Contains(teams, tokenTeam)
		}
		if !runByGroups || slices.Contains(mine, tokenTeam) {
			return tokenTeam, nil
		}
	}
	if len(mine) == 1 {
		return mine[0], nil
	}
	return "", nil
}
