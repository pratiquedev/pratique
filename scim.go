package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// SCIM lets a company's identity provider tell Pratique who works there. What matters most is the end
// of that: when someone leaves, their sessions and personal tokens stop working straight away, instead
// of whenever someone remembers. Their bots' tokens are left alone, because revoking them could stop a
// production build, and an admin decides about those under Access tokens.

const (
	scimUser    = "urn:ietf:params:scim:schemas:core:2.0:User"
	scimGroup   = "urn:ietf:params:scim:schemas:core:2.0:Group"
	scimList    = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	scimError   = "urn:ietf:params:scim:api:messages:2.0:Error"
	scimPatchOp = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	scimPageMax = 200
	maxSCIMBody = 4 << 20
)

func scimJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/scim+json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func scimFail(w http.ResponseWriter, code int, kind, detail string) {
	body := map[string]any{"schemas": []string{scimError}, "status": strconv.Itoa(code), "detail": detail}
	if kind != "" {
		body["scimType"] = kind
	}
	scimJSON(w, code, body)
}

func (s *Server) handleSCIM(w http.ResponseWriter, r *http.Request) {
	if s.cfg.SCIMToken == "" {
		http.NotFound(w, r)
		return
	}
	ip := s.clientIP(r)
	if s.limiter.blocked(ip, s.now()) {
		scimFail(w, http.StatusTooManyRequests, "", "too many failed attempts")
		return
	}
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || !tokenEqual(token, s.cfg.SCIMToken) {
		s.limiter.fail(ip, s.now())
		scimFail(w, http.StatusUnauthorized, "", "a valid SCIM token is required")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSCIMBody)
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/scim/v2"), "/")
	kind, id, _ := strings.Cut(rest, "/")
	switch kind {
	case "ServiceProviderConfig":
		s.scimConfig(w)
	case "ResourceTypes":
		s.scimResourceTypes(w)
	case "Schemas":
		scimJSON(w, http.StatusOK, map[string]any{"schemas": []string{scimList}, "totalResults": 0, "Resources": []any{}})
	case "Users":
		s.scimUsers(w, r, id)
	case "Groups":
		s.scimGroups(w, r, id)
	default:
		scimFail(w, http.StatusNotFound, "", "no such endpoint")
	}
}

func (s *Server) scimConfig(w http.ResponseWriter) {
	no := map[string]bool{"supported": false}
	scimJSON(w, http.StatusOK, map[string]any{
		"schemas":        []string{"urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"},
		"patch":          map[string]bool{"supported": true},
		"bulk":           map[string]any{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
		"filter":         map[string]any{"supported": true, "maxResults": scimPageMax},
		"changePassword": no, "sort": no, "etag": no,
		"authenticationSchemes": []map[string]string{{"type": "oauthbearertoken", "name": "Bearer token", "description": "The token set as PRATIQUE_SCIM_TOKEN"}},
	})
}

func (s *Server) scimResourceTypes(w http.ResponseWriter) {
	scimJSON(w, http.StatusOK, map[string]any{"schemas": []string{scimList}, "totalResults": 2, "Resources": []map[string]any{
		{"id": "User", "name": "User", "endpoint": "/Users", "schema": scimUser},
		{"id": "Group", "name": "Group", "endpoint": "/Groups", "schema": scimGroup},
	}})
}

var scimFilterRe = regexp.MustCompile(`(?i)^\s*(userName|externalId|displayName|id)\s+eq\s+"((?:[^"\\]|\\.)*)"\s*$`)

// scimFilter reads the one filter identity providers actually send: an attribute equals a value.
func scimFilter(raw string) (attr, value string, ok bool) {
	if strings.TrimSpace(raw) == "" {
		return "", "", true
	}
	m := scimFilterRe.FindStringSubmatch(raw)
	if m == nil {
		return "", "", false
	}
	return strings.ToLower(m[1]), strings.NewReplacer(`\"`, `"`, `\\`, `\`).Replace(m[2]), true
}

func scimPage(r *http.Request) (start, count int) {
	start, count = 1, 100
	if n, err := strconv.Atoi(r.URL.Query().Get("startIndex")); err == nil && n > 1 {
		start = n
	}
	if n, err := strconv.Atoi(r.URL.Query().Get("count")); err == nil && n >= 0 {
		count = min(n, scimPageMax)
	}
	return start, count
}

// --- Users

type scimPerson struct {
	ID, Email, ExternalID, Name string
	Active                      bool
	Created, Updated            time.Time
}

func (p scimPerson) resource(ctx context.Context, s *Server) map[string]any {
	groups := []map[string]string{}
	rows, err := s.db.QueryContext(ctx, `SELECT g.id, g.name FROM people_groups g JOIN people_group_members m ON m.group_id=g.id WHERE m.person_id=? ORDER BY g.name`, p.ID)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var id, name string
			if rows.Scan(&id, &name) == nil {
				groups = append(groups, map[string]string{"value": id, "display": name})
			}
		}
	}
	return map[string]any{
		"schemas": []string{scimUser}, "id": p.ID, "externalId": p.ExternalID, "userName": p.Email, "displayName": p.Name,
		"active": p.Active, "emails": []map[string]any{{"value": p.Email, "primary": true, "type": "work"}}, "groups": groups,
		"meta": map[string]any{"resourceType": "User", "created": p.Created.UTC().Format(time.RFC3339), "lastModified": p.Updated.UTC().Format(time.RFC3339), "location": s.cfg.PublicURL + "/scim/v2/Users/" + p.ID},
	}
}

const scimPersonColumns = `id, email, external_id, name, active, created_at, updated_at`

func scanPerson(row interface{ Scan(...any) error }) (scimPerson, error) {
	var p scimPerson
	var created, updated int64
	err := row.Scan(&p.ID, &p.Email, &p.ExternalID, &p.Name, &p.Active, &created, &updated)
	p.Created, p.Updated = time.Unix(created, 0), time.Unix(updated, 0)
	return p, err
}

// scimUserInput is what's read from a request. Active is a pointer, because leaving it out isn't false.
type scimUserInput struct {
	UserName    string `json:"userName"`
	ExternalID  string `json:"externalId"`
	DisplayName string `json:"displayName"`
	Active      any    `json:"active"`
	Emails      []struct {
		Value   string `json:"value"`
		Primary any    `json:"primary"`
	} `json:"emails"`
	Name struct {
		Formatted  string `json:"formatted"`
		GivenName  string `json:"givenName"`
		FamilyName string `json:"familyName"`
	} `json:"name"`
}

func (in scimUserInput) email() string {
	if strings.Contains(in.UserName, "@") {
		return strings.ToLower(strings.TrimSpace(in.UserName))
	}
	for _, e := range in.Emails {
		if scimBool(e.Primary, false) && e.Value != "" {
			return strings.ToLower(strings.TrimSpace(e.Value))
		}
	}
	if len(in.Emails) > 0 {
		return strings.ToLower(strings.TrimSpace(in.Emails[0].Value))
	}
	return ""
}

func (in scimUserInput) display() string {
	if in.DisplayName != "" {
		return in.DisplayName
	}
	if in.Name.Formatted != "" {
		return in.Name.Formatted
	}
	return strings.TrimSpace(in.Name.GivenName + " " + in.Name.FamilyName)
}

// scimBool accepts a real boolean, or the strings "True" and "False" that some providers send.
func scimBool(v any, fallback bool) bool {
	switch t := v.(type) {
	case bool:
		return t
	case string:
		switch strings.ToLower(t) {
		case "true":
			return true
		case "false":
			return false
		}
	}
	return fallback
}

func (s *Server) scimUsers(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	switch {
	case id == "" && r.Method == http.MethodGet:
		s.scimListUsers(w, r)
	case id == "" && r.Method == http.MethodPost:
		s.scimCreateUser(w, r)
	case id != "" && r.Method == http.MethodGet:
		if p, ok := s.scimFindUser(w, r, id); ok {
			scimJSON(w, http.StatusOK, p.resource(ctx, s))
		}
	case id != "" && r.Method == http.MethodPut:
		s.scimReplaceUser(w, r, id)
	case id != "" && r.Method == http.MethodPatch:
		s.scimPatchUser(w, r, id)
	case id != "" && r.Method == http.MethodDelete:
		s.scimDeleteUser(w, r, id)
	default:
		scimFail(w, http.StatusMethodNotAllowed, "", "that method isn't supported here")
	}
}

func (s *Server) scimFindUser(w http.ResponseWriter, r *http.Request, id string) (scimPerson, bool) {
	p, err := scanPerson(s.db.QueryRowContext(r.Context(), `SELECT `+scimPersonColumns+` FROM people WHERE id=? AND deleted=0`, id))
	if errors.Is(err, sql.ErrNoRows) {
		scimFail(w, http.StatusNotFound, "", "no such user")
		return p, false
	}
	if err != nil {
		scimFail(w, http.StatusInternalServerError, "", "the user couldn't be read")
		return p, false
	}
	return p, true
}

func (s *Server) scimListUsers(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	attr, value, ok := scimFilter(r.URL.Query().Get("filter"))
	if !ok {
		scimFail(w, http.StatusBadRequest, "invalidFilter", "only `attribute eq \"value\"` is supported")
		return
	}
	where, args := " WHERE deleted=0", []any{}
	switch attr {
	case "username":
		where, args = where+" AND email=?", []any{strings.ToLower(value)}
	case "externalid":
		where, args = where+" AND external_id=?", []any{value}
	case "id":
		where, args = where+" AND id=?", []any{value}
	case "displayname":
		where, args = where+" AND name=?", []any{value}
	}
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM people`+where, args...).Scan(&total); err != nil {
		scimFail(w, http.StatusInternalServerError, "", "the list couldn't be read")
		return
	}
	start, count := scimPage(r)
	rows, err := s.db.QueryContext(ctx, `SELECT `+scimPersonColumns+` FROM people`+where+` ORDER BY email LIMIT ? OFFSET ?`, append(args, count, start-1)...)
	if err != nil {
		scimFail(w, http.StatusInternalServerError, "", "the list couldn't be read")
		return
	}
	var people []scimPerson
	for rows.Next() {
		p, err := scanPerson(rows)
		if err != nil {
			rows.Close()
			scimFail(w, http.StatusInternalServerError, "", "the list couldn't be read")
			return
		}
		people = append(people, p)
	}
	rows.Close()
	resources := make([]map[string]any, 0, len(people))
	for _, p := range people {
		resources = append(resources, p.resource(ctx, s))
	}
	scimJSON(w, http.StatusOK, map[string]any{"schemas": []string{scimList}, "totalResults": total, "startIndex": start, "itemsPerPage": len(resources), "Resources": resources})
}

func (s *Server) scimCreateUser(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var in scimUserInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		scimFail(w, http.StatusBadRequest, "invalidSyntax", "the request isn't valid JSON")
		return
	}
	email := in.email()
	if !strings.Contains(email, "@") {
		scimFail(w, http.StatusBadRequest, "invalidValue", "userName or a primary email must be an email address")
		return
	}
	id, err := randomHex(16)
	if err != nil {
		scimFail(w, http.StatusInternalServerError, "", "the user couldn't be created")
		return
	}
	now := s.now().Unix()
	active := scimBool(in.Active, true)
	// Someone deleted earlier and now coming back is new again.
	if _, err := s.db.ExecContext(ctx, `DELETE FROM people WHERE email=? AND deleted=1`, email); err != nil {
		scimFail(w, http.StatusInternalServerError, "", "the user couldn't be created")
		return
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO people (id, email, external_id, name, active, created_at, updated_at) VALUES (?,?,?,?,?,?,?) ON CONFLICT DO NOTHING`, id, email, in.ExternalID, in.display(), boolInt(active), now, now)
	if err != nil {
		scimFail(w, http.StatusInternalServerError, "", "the user couldn't be created")
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		scimFail(w, http.StatusConflict, "uniqueness", "a user with that userName already exists")
		return
	}
	s.logEvent(ctx, event{Actor: "scim", IP: s.clientIP(r), Action: "person", Rule: "provisioned", Detail: email + " was provisioned"})
	if !active {
		s.offboard(ctx, r, email)
	}
	if p, ok := s.scimFindUser(w, r, id); ok {
		scimJSON(w, http.StatusCreated, p.resource(ctx, s))
	}
}

func (s *Server) scimReplaceUser(w http.ResponseWriter, r *http.Request, id string) {
	p, ok := s.scimFindUser(w, r, id)
	if !ok {
		return
	}
	var in scimUserInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		scimFail(w, http.StatusBadRequest, "invalidSyntax", "the request isn't valid JSON")
		return
	}
	email := in.email()
	if !strings.Contains(email, "@") {
		scimFail(w, http.StatusBadRequest, "invalidValue", "userName or a primary email must be an email address")
		return
	}
	s.scimApply(w, r, p, email, in.ExternalID, in.display(), scimBool(in.Active, p.Active))
}

// scimApply saves a change, and acts on what it means: someone switched off, or renamed.
func (s *Server) scimApply(w http.ResponseWriter, r *http.Request, p scimPerson, email, externalID, name string, active bool) {
	ctx := r.Context()
	if _, err := s.db.ExecContext(ctx, `UPDATE people SET email=?, external_id=?, name=?, active=?, updated_at=? WHERE id=?`, email, externalID, name, boolInt(active), s.now().Unix(), p.ID); err != nil {
		scimFail(w, http.StatusConflict, "uniqueness", "another user has that userName")
		return
	}
	if email != p.Email {
		// Sessions and tokens belong to an address, and that person is no longer known by the old one.
		s.offboard(ctx, r, p.Email)
	}
	switch {
	case p.Active && !active:
		s.offboard(ctx, r, email)
		s.logEvent(ctx, event{Actor: "scim", IP: s.clientIP(r), Action: "person", Rule: "deprovisioned", Detail: email + " was deprovisioned"})
	case !p.Active && active:
		s.logEvent(ctx, event{Actor: "scim", IP: s.clientIP(r), Action: "person", Rule: "reactivated", Detail: email + " was reactivated"})
	}
	if updated, ok := s.scimFindUser(w, r, p.ID); ok {
		scimJSON(w, http.StatusOK, updated.resource(ctx, s))
	}
}

// offboard ends someone's access now: their sessions, and the tokens that act as them.
func (s *Server) offboard(ctx context.Context, r *http.Request, email string) {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE email=?`, email); err != nil {
		s.scimLogFailure(ctx, r, email, err)
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM tokens WHERE owner=? AND bot=0`, email)
	if err != nil {
		s.scimLogFailure(ctx, r, email, err)
		return
	}
	n, _ := res.RowsAffected()
	var bots int
	_ = s.db.QueryRowContext(ctx, `SELECT count(*) FROM tokens WHERE owner=? AND bot=1`, email).Scan(&bots)
	detail := fmt.Sprintf("access ended for %s: sessions ended and %s revoked", email, plural(int(n), "token"))
	if bots > 0 {
		detail += fmt.Sprintf(". %s they created stay active, so review them", plural(bots, "bot token"))
	}
	s.logEvent(ctx, event{Actor: "scim", IP: s.clientIP(r), Action: "person", Rule: "access-ended", Detail: detail})
}

func (s *Server) scimLogFailure(ctx context.Context, r *http.Request, email string, err error) {
	s.logEvent(ctx, event{Actor: "scim", IP: s.clientIP(r), Action: "person", Rule: "failed", Detail: "couldn't end access for " + email + ": " + err.Error()})
}

type scimOperation struct {
	Op    string          `json:"op"`
	Path  string          `json:"path"`
	Value json.RawMessage `json:"value"`
}

func scimOperations(r *http.Request) ([]scimOperation, error) {
	var body struct {
		Operations []scimOperation `json:"Operations"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		return nil, err
	}
	return body.Operations, nil
}

func (s *Server) scimPatchUser(w http.ResponseWriter, r *http.Request, id string) {
	p, ok := s.scimFindUser(w, r, id)
	if !ok {
		return
	}
	ops, err := scimOperations(r)
	if err != nil {
		scimFail(w, http.StatusBadRequest, "invalidSyntax", "the request isn't valid JSON")
		return
	}
	email, externalID, name, active := p.Email, p.ExternalID, p.Name, p.Active
	set := func(attr string, raw json.RawMessage) {
		var str string
		_ = json.Unmarshal(raw, &str)
		switch strings.ToLower(attr) {
		case "active":
			var v any
			_ = json.Unmarshal(raw, &v)
			active = scimBool(v, active)
		case "username":
			if strings.Contains(str, "@") {
				email = strings.ToLower(strings.TrimSpace(str))
			}
		case "externalid":
			externalID = str
		case "displayname", "name.formatted":
			name = str
		}
	}
	for _, op := range ops {
		if !strings.EqualFold(op.Op, "replace") && !strings.EqualFold(op.Op, "add") {
			continue // removing an attribute changes nothing that matters here
		}
		if op.Path != "" {
			set(op.Path, op.Value)
			continue
		}
		// Without a path, the value is an object of attributes to set.
		var attrs map[string]json.RawMessage
		if err := json.Unmarshal(op.Value, &attrs); err != nil {
			scimFail(w, http.StatusBadRequest, "invalidValue", "that operation's value isn't an object")
			return
		}
		for attr, raw := range attrs {
			set(attr, raw)
		}
	}
	s.scimApply(w, r, p, email, externalID, name, active)
}

func (s *Server) scimDeleteUser(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	p, ok := s.scimFindUser(w, r, id)
	if !ok {
		return
	}
	s.offboard(ctx, r, p.Email)
	// The row stays, marked inactive, so that deleting someone can't be undone by them signing in again
	// where provisioning isn't required. It no longer appears to the identity provider as a user.
	if _, err := s.db.ExecContext(ctx, `DELETE FROM people_group_members WHERE person_id=?`, id); err != nil {
		scimFail(w, http.StatusInternalServerError, "", "the user couldn't be deleted")
		return
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE people SET active=0, deleted=1, updated_at=? WHERE id=?`, s.now().Unix(), id); err != nil {
		scimFail(w, http.StatusInternalServerError, "", "the user couldn't be deleted")
		return
	}
	s.logEvent(ctx, event{Actor: "scim", IP: s.clientIP(r), Action: "person", Rule: "deleted", Detail: p.Email + " was deleted"})
	w.WriteHeader(http.StatusNoContent)
}

// --- Groups

func (s *Server) scimGroupResource(ctx context.Context, id, name, externalID string) map[string]any {
	members := []map[string]string{}
	rows, err := s.db.QueryContext(ctx, `SELECT p.id, p.email FROM people p JOIN people_group_members m ON m.person_id=p.id WHERE m.group_id=? ORDER BY p.email`, id)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var pid, email string
			if rows.Scan(&pid, &email) == nil {
				members = append(members, map[string]string{"value": pid, "display": email})
			}
		}
	}
	return map[string]any{"schemas": []string{scimGroup}, "id": id, "displayName": name, "externalId": externalID, "members": members,
		"meta": map[string]any{"resourceType": "Group", "location": s.cfg.PublicURL + "/scim/v2/Groups/" + id}}
}

func (s *Server) scimGroups(w http.ResponseWriter, r *http.Request, id string) {
	ctx := r.Context()
	if id == "" {
		switch r.Method {
		case http.MethodGet:
			s.scimListGroups(w, r)
		case http.MethodPost:
			s.scimCreateGroup(w, r)
		default:
			scimFail(w, http.StatusMethodNotAllowed, "", "that method isn't supported here")
		}
		return
	}
	var name, externalID string
	err := s.db.QueryRowContext(ctx, `SELECT name, external_id FROM people_groups WHERE id=?`, id).Scan(&name, &externalID)
	if errors.Is(err, sql.ErrNoRows) {
		scimFail(w, http.StatusNotFound, "", "no such group")
		return
	}
	if err != nil {
		scimFail(w, http.StatusInternalServerError, "", "the group couldn't be read")
		return
	}
	switch r.Method {
	case http.MethodGet:
		scimJSON(w, http.StatusOK, s.scimGroupResource(ctx, id, name, externalID))
	case http.MethodPut:
		var in struct {
			DisplayName string `json:"displayName"`
			ExternalID  string `json:"externalId"`
			Members     []struct {
				Value string `json:"value"`
			} `json:"members"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.DisplayName == "" {
			scimFail(w, http.StatusBadRequest, "invalidValue", "a group needs a displayName")
			return
		}
		if _, err := s.db.ExecContext(ctx, `UPDATE people_groups SET name=?, external_id=? WHERE id=?`, in.DisplayName, in.ExternalID, id); err != nil {
			scimFail(w, http.StatusConflict, "uniqueness", "another group has that name")
			return
		}
		if _, err := s.db.ExecContext(ctx, `DELETE FROM people_group_members WHERE group_id=?`, id); err != nil {
			scimFail(w, http.StatusInternalServerError, "", "the group couldn't be saved")
			return
		}
		for _, m := range in.Members {
			s.scimAddMember(ctx, id, m.Value)
		}
		s.logEvent(ctx, event{Actor: "scim", IP: s.clientIP(r), Action: "person", Rule: "group", Detail: "group " + in.DisplayName + " was replaced"})
		scimJSON(w, http.StatusOK, s.scimGroupResource(ctx, id, in.DisplayName, in.ExternalID))
	case http.MethodPatch:
		s.scimPatchGroup(w, r, id, name, externalID)
	case http.MethodDelete:
		for _, q := range []string{`DELETE FROM people_group_members WHERE group_id=?`, `DELETE FROM people_groups WHERE id=?`} {
			if _, err := s.db.ExecContext(ctx, q, id); err != nil {
				scimFail(w, http.StatusInternalServerError, "", "the group couldn't be deleted")
				return
			}
		}
		s.logEvent(ctx, event{Actor: "scim", IP: s.clientIP(r), Action: "person", Rule: "group", Detail: "group " + name + " was deleted"})
		w.WriteHeader(http.StatusNoContent)
	default:
		scimFail(w, http.StatusMethodNotAllowed, "", "that method isn't supported here")
	}
}

func (s *Server) scimListGroups(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	attr, value, ok := scimFilter(r.URL.Query().Get("filter"))
	if !ok {
		scimFail(w, http.StatusBadRequest, "invalidFilter", "only `attribute eq \"value\"` is supported")
		return
	}
	where, args := "", []any{}
	switch attr {
	case "displayname":
		where, args = " WHERE name=?", []any{value}
	case "externalid":
		where, args = " WHERE external_id=?", []any{value}
	case "id":
		where, args = " WHERE id=?", []any{value}
	case "username":
		scimFail(w, http.StatusBadRequest, "invalidFilter", "groups don't have a userName")
		return
	}
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM people_groups`+where, args...).Scan(&total); err != nil {
		scimFail(w, http.StatusInternalServerError, "", "the list couldn't be read")
		return
	}
	start, count := scimPage(r)
	rows, err := s.db.QueryContext(ctx, `SELECT id, name, external_id FROM people_groups`+where+` ORDER BY name LIMIT ? OFFSET ?`, append(args, count, start-1)...)
	if err != nil {
		scimFail(w, http.StatusInternalServerError, "", "the list couldn't be read")
		return
	}
	type g struct{ id, name, ext string }
	var list []g
	for rows.Next() {
		var x g
		if err := rows.Scan(&x.id, &x.name, &x.ext); err != nil {
			rows.Close()
			scimFail(w, http.StatusInternalServerError, "", "the list couldn't be read")
			return
		}
		list = append(list, x)
	}
	rows.Close()
	resources := make([]map[string]any, 0, len(list))
	for _, x := range list {
		resources = append(resources, s.scimGroupResource(ctx, x.id, x.name, x.ext))
	}
	scimJSON(w, http.StatusOK, map[string]any{"schemas": []string{scimList}, "totalResults": total, "startIndex": start, "itemsPerPage": len(resources), "Resources": resources})
}

func (s *Server) scimCreateGroup(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var in struct {
		DisplayName string `json:"displayName"`
		ExternalID  string `json:"externalId"`
		Members     []struct {
			Value string `json:"value"`
		} `json:"members"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || strings.TrimSpace(in.DisplayName) == "" {
		scimFail(w, http.StatusBadRequest, "invalidValue", "a group needs a displayName")
		return
	}
	id, err := randomHex(16)
	if err != nil {
		scimFail(w, http.StatusInternalServerError, "", "the group couldn't be created")
		return
	}
	res, err := s.db.ExecContext(ctx, `INSERT INTO people_groups (id, name, external_id) VALUES (?,?,?) ON CONFLICT DO NOTHING`, id, in.DisplayName, in.ExternalID)
	if err != nil {
		scimFail(w, http.StatusInternalServerError, "", "the group couldn't be created")
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		scimFail(w, http.StatusConflict, "uniqueness", "a group with that name already exists")
		return
	}
	for _, m := range in.Members {
		s.scimAddMember(ctx, id, m.Value)
	}
	s.logEvent(ctx, event{Actor: "scim", IP: s.clientIP(r), Action: "person", Rule: "group", Detail: "group " + in.DisplayName + " was created"})
	scimJSON(w, http.StatusCreated, s.scimGroupResource(ctx, id, in.DisplayName, in.ExternalID))
}

func (s *Server) scimAddMember(ctx context.Context, group, person string) {
	var known int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM people WHERE id=? AND deleted=0`, person).Scan(&known); err != nil || known == 0 {
		return
	}
	_, _ = s.db.ExecContext(ctx, `INSERT INTO people_group_members (group_id, person_id) VALUES (?,?) ON CONFLICT DO NOTHING`, group, person)
}

var scimMemberPathRe = regexp.MustCompile(`(?i)^members\[\s*value\s+eq\s+"([^"]+)"\s*\]$`)

func (s *Server) scimPatchGroup(w http.ResponseWriter, r *http.Request, id, name, externalID string) {
	ctx := r.Context()
	ops, err := scimOperations(r)
	if err != nil {
		scimFail(w, http.StatusBadRequest, "invalidSyntax", "the request isn't valid JSON")
		return
	}
	readMembers := func(raw json.RawMessage) []string {
		var list []struct {
			Value string `json:"value"`
		}
		_ = json.Unmarshal(raw, &list)
		out := make([]string, 0, len(list))
		for _, m := range list {
			out = append(out, m.Value)
		}
		return out
	}
	for _, op := range ops {
		verb, path := strings.ToLower(op.Op), strings.TrimSpace(op.Path)
		switch {
		case verb == "remove" && scimMemberPathRe.MatchString(path):
			target := scimMemberPathRe.FindStringSubmatch(path)[1]
			if _, err := s.db.ExecContext(ctx, `DELETE FROM people_group_members WHERE group_id=? AND person_id=?`, id, target); err != nil {
				scimFail(w, http.StatusInternalServerError, "", "the group couldn't be saved")
				return
			}
		case verb == "remove" && strings.EqualFold(path, "members"):
			targets := readMembers(op.Value)
			if len(targets) == 0 {
				if _, err := s.db.ExecContext(ctx, `DELETE FROM people_group_members WHERE group_id=?`, id); err != nil {
					scimFail(w, http.StatusInternalServerError, "", "the group couldn't be saved")
					return
				}
			}
			for _, target := range targets {
				if _, err := s.db.ExecContext(ctx, `DELETE FROM people_group_members WHERE group_id=? AND person_id=?`, id, target); err != nil {
					scimFail(w, http.StatusInternalServerError, "", "the group couldn't be saved")
					return
				}
			}
		case verb == "add" && strings.EqualFold(path, "members"):
			for _, target := range readMembers(op.Value) {
				s.scimAddMember(ctx, id, target)
			}
		case verb == "replace" && strings.EqualFold(path, "members"):
			if _, err := s.db.ExecContext(ctx, `DELETE FROM people_group_members WHERE group_id=?`, id); err != nil {
				scimFail(w, http.StatusInternalServerError, "", "the group couldn't be saved")
				return
			}
			for _, target := range readMembers(op.Value) {
				s.scimAddMember(ctx, id, target)
			}
		case (verb == "replace" || verb == "add") && strings.EqualFold(path, "displayName"):
			var v string
			_ = json.Unmarshal(op.Value, &v)
			if v != "" {
				name = v
			}
		case (verb == "replace" || verb == "add") && strings.EqualFold(path, "externalId"):
			_ = json.Unmarshal(op.Value, &externalID)
		case (verb == "replace" || verb == "add") && path == "":
			var attrs struct {
				DisplayName string `json:"displayName"`
				ExternalID  string `json:"externalId"`
			}
			if json.Unmarshal(op.Value, &attrs) == nil {
				if attrs.DisplayName != "" {
					name = attrs.DisplayName
				}
				if attrs.ExternalID != "" {
					externalID = attrs.ExternalID
				}
			}
		}
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE people_groups SET name=?, external_id=? WHERE id=?`, name, externalID, id); err != nil {
		scimFail(w, http.StatusConflict, "uniqueness", "another group has that name")
		return
	}
	s.logEvent(ctx, event{Actor: "scim", IP: s.clientIP(r), Action: "person", Rule: "group", Detail: "group " + name + " was changed"})
	// Entra expects either the group or nothing here, and some providers reject an empty 200.
	scimJSON(w, http.StatusOK, s.scimGroupResource(ctx, id, name, externalID))
}

// scimAdmin says whether a group SCIM knows about makes this person an admin. It's read on every
// request, so taking someone out of the group takes effect at once.
func (s *Server) scimAdmin(ctx context.Context, email string) bool {
	if len(s.cfg.AdminGroups) == 0 {
		return false
	}
	rows, err := s.db.QueryContext(ctx, `SELECT g.name FROM people_groups g JOIN people_group_members m ON m.group_id=g.id JOIN people p ON p.id=m.person_id WHERE p.email=? AND p.active=1`, email)
	if err != nil {
		return false
	}
	defer rows.Close()
	var groups []string
	for rows.Next() {
		var g string
		if rows.Scan(&g) == nil {
			groups = append(groups, g)
		}
	}
	return s.inAdminGroup(groups)
}

// --- The People page

type personRow struct {
	Email, Name string
	Active      bool
	Groups      string
	Tokens      int
	Updated     time.Time
}

const peoplePageSize = 50

func (s *Server) uiPeople(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	where := ` WHERE deleted=0 AND (?='' OR lower(email) LIKE '%' || lower(?) || '%' OR lower(name) LIKE '%' || lower(?) || '%')`
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM people`+where, q, q, q).Scan(&total); err != nil {
		s.serverError(w, r, err)
		return
	}
	page := newPager(r, total, peoplePageSize)
	rows, err := s.db.QueryContext(ctx, `SELECT email, name, active, updated_at,
		  (SELECT count(*) FROM tokens t WHERE t.owner=people.email)
		FROM people`+where+` ORDER BY active, email LIMIT ? OFFSET ?`, q, q, q, page.Size, page.Offset())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var list []personRow
	for rows.Next() {
		var p personRow
		var ts int64
		if err := rows.Scan(&p.Email, &p.Name, &p.Active, &ts, &p.Tokens); err != nil {
			rows.Close()
			s.serverError(w, r, err)
			return
		}
		p.Updated = time.Unix(ts, 0)
		list = append(list, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		s.serverError(w, r, err)
		return
	}
	for i := range list {
		gr, err := s.db.QueryContext(ctx, `SELECT g.name FROM people_groups g JOIN people_group_members m ON m.group_id=g.id JOIN people p ON p.id=m.person_id WHERE p.email=? ORDER BY g.name`, list[i].Email)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		var names []string
		for gr.Next() {
			var n string
			if gr.Scan(&n) == nil {
				names = append(names, n)
			}
		}
		gr.Close()
		list[i].Groups = strings.Join(names, ", ")
	}
	var methods []string
	if s.cfg.OIDCIssuer != "" {
		methods = append(methods, "OIDC")
	}
	if s.cfg.SAMLMetadata != "" {
		methods = append(methods, "SAML")
	}
	if s.cfg.LDAPURL != "" {
		methods = append(methods, "LDAP")
	}
	if s.cfg.AdminToken != "" {
		methods = append(methods, "admin token")
	}
	s.render(w, r, http.StatusOK, "people", "People", map[string]any{
		"List": list, "Pager": page, "Total": total, "Q": q, "Methods": methods, "SCIM": s.cfg.SCIMToken != "", "SCIMRequired": s.cfg.SCIMRequired,
		"AdminGroups": s.cfg.AdminGroups, "ACS": s.cfg.PublicURL + "/auth/saml/acs", "SAMLMeta": s.cfg.PublicURL + "/auth/saml/metadata", "SCIMURL": s.cfg.PublicURL + "/scim/v2", "SAML": s.cfg.SAMLMetadata != "",
	})
}
