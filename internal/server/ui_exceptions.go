package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/justpolidor/pratique/internal/policy"
)

var expiryOptions = []struct {
	Days  int
	Label string
}{{1, "1 day"}, {7, "7 days"}, {30, "30 days"}, {90, "90 days"}, {0, "No expiry"}}

// parseExpiry accepts only the offered choices and returns nil for "no expiry".
func (s *Server) parseExpiry(v string) (any, bool) {
	days, err := strconv.Atoi(v)
	if err != nil {
		return nil, false
	}
	for _, o := range expiryOptions {
		if o.Days == days {
			if days == 0 {
				return nil, true
			}
			return s.now().AddDate(0, 0, days).Unix(), true
		}
	}
	return nil, false
}

var versionRe = regexp.MustCompile(`^[A-Za-z0-9*][A-Za-z0-9.+!_~-]*$`)

func (s *Server) saveOverride(ctx context.Context, tx interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}, eco, name, version, action, reason, actor, owner string, expires any) error {
	_, err := tx.ExecContext(ctx,
		`INSERT INTO overrides (eco, name, version, action, reason, actor, owner, created_at, expires_at) VALUES (?,?,?,?,?,?,?,?,?)
		 ON CONFLICT (eco, name, version) DO UPDATE SET action=excluded.action, reason=excluded.reason, actor=excluded.actor, owner=excluded.owner, reminded_at=0, created_at=excluded.created_at, expires_at=excluded.expires_at`,
		eco, name, version, action, reason, actor, owner, s.now().Unix(), expires)
	return err
}

// managedConflict stops the UI changing a setting the config file owns. The file would silently win
// anyway, so the person is told where the setting really lives.
func (s *Server) managedConflict(w http.ResponseWriter, r *http.Request) {
	s.message(w, r, http.StatusConflict, "This is set in the config file", "Change it in "+filepath.Base(s.cfg.Managed.File)+" and restart Pratique, so the file stays the source of truth.")
}

func (s *Server) managedException(eco, name, version string) bool {
	if s.cfg.Managed == nil {
		return false
	}
	for _, m := range s.cfg.Managed.Exceptions {
		if m.Eco == eco && m.Name == name && m.Version == version {
			return true
		}
	}
	return false
}

func (s *Server) uiSetOverride(w http.ResponseWriter, r *http.Request) {
	defer s.forgetBlocked()
	eco, name := r.PostFormValue("eco"), policy.NormalizeName(r.PostFormValue("eco"), r.PostFormValue("name"))
	version, action := r.PostFormValue("version"), r.PostFormValue("action")
	reason := strings.TrimSpace(r.PostFormValue("reason"))
	owner := strings.TrimSpace(r.PostFormValue("owner"))
	if owner == "" {
		owner = actorOf(r)
	}
	if len(owner) > 200 {
		s.message(w, r, http.StatusBadRequest, "That exception wasn't saved", "Keep the owner to 200 characters.")
		return
	}
	if s.managedException(eco, name, version) {
		s.managedConflict(w, r)
		return
	}
	if !validName(eco, name) || !versionRe.MatchString(version) || (action != "allow" && action != "block") {
		s.message(w, r, http.StatusBadRequest, "That exception wasn't saved", "The package, version or action isn't valid. Go back to the package and try again.")
		return
	}
	if reason == "" || len(reason) > 500 {
		s.message(w, r, http.StatusBadRequest, "Add a reason", "Exceptions need a reason of up to 500 characters, so the audit log explains them.")
		return
	}
	expires, ok := s.parseExpiry(r.PostFormValue("expires_days"))
	if !ok {
		expires = nil // the block form and scripts may omit it
		if r.PostFormValue("expires_days") != "" {
			s.message(w, r, http.StatusBadRequest, "That exception wasn't saved", "Choose one of the offered expiry options.")
			return
		}
	}
	if action == "block" {
		expires = nil // a block lasts until someone removes it; only allows can lapse
	}
	ctx := r.Context()
	if err := s.saveOverride(ctx, s.db, eco, name, version, action, reason, actorOf(r), owner, expires); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.logEvent(ctx, event{Actor: actorOf(r), IP: s.clientIP(r), Eco: eco, Name: name, Version: version, Action: "override", Rule: action, Detail: reason})
	versionRedirect(w, r, eco, name, version, "exception-saved")
}

func (s *Server) uiDeleteOverride(w http.ResponseWriter, r *http.Request) {
	defer s.forgetBlocked()
	eco, name, version := r.PostFormValue("eco"), policy.NormalizeName(r.PostFormValue("eco"), r.PostFormValue("name")), r.PostFormValue("version")
	if !validName(eco, name) {
		s.message(w, r, http.StatusBadRequest, "That exception wasn't removed", "The package name isn't valid.")
		return
	}
	if s.managedException(eco, name, version) {
		s.managedConflict(w, r)
		return
	}
	if _, err := s.db.ExecContext(r.Context(), `DELETE FROM overrides WHERE eco=? AND name=? AND version=?`, eco, name, version); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.logEvent(r.Context(), event{Actor: actorOf(r), IP: s.clientIP(r), Eco: eco, Name: name, Version: version, Action: "override", Rule: "removed", Detail: "exception removed"})
	versionRedirect(w, r, eco, name, version, "exception-removed")
}

type exceptionRequest struct {
	ID                                      int64
	Eco, Name, Version, Reason, Requester   string
	Status, DecidedBy, Note, MalwareWarning string
	CreatedAt, DecidedAt, ExpiresAt         time.Time
	Assessments                             []assessment
	// What an approver needs beside the request: the decision, and who already has the version.
	Decision         *policy.Verdict
	Pulled, Projects int
	SuggestDays      int // the expiry that covers the rest of a quarantine, so the request doesn't recur
}

// requestContext fills in a pending request's decision from cached data, so the page never waits on a
// registry, and counts who already has the version.
func (s *Server) requestContext(ctx context.Context, e *exceptionRequest) {
	e.SuggestDays = expiryOptions[0].Days
	if rels, err := s.releases(preferCached(ctx), e.Eco, e.Name); err == nil {
		for _, rel := range rels {
			if rel.Version == e.Version {
				v := rel.Verdict
				e.Decision = &v
				break
			}
		}
	}
	if e.Decision != nil && !e.Decision.Until.IsZero() {
		need := int(math.Ceil(e.Decision.Until.Sub(s.now()).Hours() / 24))
		e.SuggestDays = 0
		for _, o := range expiryOptions {
			if o.Days >= need {
				e.SuggestDays = o.Days
				break
			}
		}
	}
	s.db.QueryRowContext(ctx, `SELECT
		(SELECT count(DISTINCT actor) FROM events WHERE eco=? AND name=? AND version=? AND action='cleared'),
		(SELECT count(*) FROM project_packages WHERE eco=? AND name=? AND version=?)`,
		e.Eco, e.Name, e.Version, e.Eco, e.Name, e.Version).Scan(&e.Pulled, &e.Projects)
}

func (s *Server) uiRequests(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM requests`).Scan(&total); err != nil {
		s.serverError(w, r, err)
		return
	}
	page := newPager(r, total, requestsPageSize)
	rows, err := s.db.QueryContext(ctx, `SELECT id, eco, name, version, reason, requester, status, decided_by, note, created_at, coalesce(decided_at,0), coalesce(expires_at,0)
		FROM requests ORDER BY status<>'pending', id DESC LIMIT ? OFFSET ?`, page.Size, page.Offset())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var list []exceptionRequest
	for rows.Next() {
		var e exceptionRequest
		var created, decided, expires int64
		if err := rows.Scan(&e.ID, &e.Eco, &e.Name, &e.Version, &e.Reason, &e.Requester, &e.Status, &e.DecidedBy, &e.Note, &created, &decided, &expires); err != nil {
			rows.Close()
			s.serverError(w, r, err)
			return
		}
		e.CreatedAt = time.Unix(created, 0)
		if decided > 0 {
			e.DecidedAt = time.Unix(decided, 0)
		}
		if expires > 0 {
			e.ExpiresAt = time.Unix(expires, 0)
		}
		list = append(list, e)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		s.serverError(w, r, err)
		return
	}
	// An exact allow overrides the malware rule, so the approver must see that before deciding.
	var pending, decided []exceptionRequest
	for _, e := range list {
		if e.Status != "pending" {
			decided = append(decided, e)
			continue
		}
		mal, err := s.malware(ctx, e.Eco, e.Name, false)
		if err != nil {
			e.MalwareWarning = "Threat data is unavailable, so this version couldn't be checked for malware reports."
		}
		for _, m := range mal {
			if m.Matches(e.Version) {
				e.MalwareWarning = "This version is reported as malware (" + m.ID + "). Approve only if you've confirmed the report is wrong."
				break
			}
		}
		if list, err := s.assessmentsFor(ctx, e.Eco, e.Name); err == nil {
			e.Assessments = list[e.Version]
		}
		s.requestContext(ctx, &e)
		pending = append(pending, e)
	}
	s.render(w, r, http.StatusOK, "requests", "Exception requests", map[string]any{"Pending": pending, "Decided": decided, "Expiries": expiryOptions, "Pager": page})
}

// maxPendingRequests stops one account filling the queue and the alerts.
const maxPendingRequests = 20

func (s *Server) uiCreateRequest(w http.ResponseWriter, r *http.Request) {
	eco, name := r.PostFormValue("eco"), policy.NormalizeName(r.PostFormValue("eco"), r.PostFormValue("name"))
	version := r.PostFormValue("version")
	reason := strings.TrimSpace(r.PostFormValue("reason"))
	if !validName(eco, name) || !versionRe.MatchString(version) || version == "*" {
		s.message(w, r, http.StatusBadRequest, "That request wasn't sent", "The package or version isn't valid. Go back to the package and try again.")
		return
	}
	if reason == "" || len(reason) > 500 {
		s.message(w, r, http.StatusBadRequest, "Add a reason", "Tell the reviewer why you need this version, in up to 500 characters.")
		return
	}
	ctx := r.Context()
	// An internal package never comes from upstream, so there's no exception to ask for. Accepting this
	// would also send its name to the registry, to threat feeds and to AI agents.
	private, err := s.isPrivate(ctx, eco, name)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if private {
		s.message(w, r, http.StatusBadRequest, "That request wasn't sent", "This is an internal package, so it isn't subject to these checks.")
		return
	}
	var pending int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM requests WHERE requester=? AND status='pending'`, actorOf(r)).Scan(&pending); err != nil {
		s.serverError(w, r, err)
		return
	}
	if pending >= maxPendingRequests {
		s.message(w, r, http.StatusTooManyRequests, "That request wasn't sent", fmt.Sprintf("You already have %d requests waiting for a decision. Ask an admin to review them first.", pending))
		return
	}
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO requests (eco, name, version, reason, requester, created_at, status) VALUES (?,?,?,?,?,?,'pending') ON CONFLICT DO NOTHING`,
		eco, name, version, reason, actorOf(r), s.now().Unix())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		versionRedirect(w, r, eco, name, version, "request-exists")
		return
	}
	s.logEvent(ctx, event{Actor: actorOf(r), IP: s.clientIP(r), Eco: eco, Name: name, Version: version, Action: "request", Rule: "created", Detail: reason})
	s.notify(fmt.Sprintf("Pratique: %s requests an exception for %s@%s", actorOf(r), name, version), reason+"\n"+s.cfg.PublicURL+"/requests")
	versionRedirect(w, r, eco, name, version, "request-sent")
}

func (s *Server) uiApproveRequest(w http.ResponseWriter, r *http.Request) {
	defer s.forgetBlocked()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	expires, ok := s.parseExpiry(r.PostFormValue("expires_days"))
	if !ok {
		s.message(w, r, http.StatusBadRequest, "That request wasn't approved", "Choose one of the offered expiry options.")
		return
	}
	ctx := r.Context()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	defer tx.Rollback()
	var eco, name, version, reason, requester string
	note := strings.TrimSpace(r.PostFormValue("note"))
	if len(note) > 500 {
		s.message(w, r, http.StatusBadRequest, "That note is too long", "Keep the note to 500 characters or fewer.")
		return
	}
	err = tx.QueryRowContext(ctx, `UPDATE requests SET status='approved', decided_by=?, decided_at=?, expires_at=?, note=? WHERE id=? AND status='pending'
		RETURNING eco, name, version, reason, requester`, actorOf(r), s.now().Unix(), expires, note, id).Scan(&eco, &name, &version, &reason, &requester)
	if errors.Is(err, sql.ErrNoRows) {
		s.message(w, r, http.StatusConflict, "This request was already decided", "Another admin may have just reviewed it. Check the list of requests.")
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if err := s.saveOverride(ctx, tx, eco, name, version, "allow", "requested by "+requester+": "+reason, actorOf(r), requester, expires); err != nil {
		s.serverError(w, r, err)
		return
	}
	if err := tx.Commit(); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.logEvent(ctx, event{Actor: actorOf(r), IP: s.clientIP(r), Eco: eco, Name: name, Version: version, Action: "request", Rule: "approved", Detail: "requested by " + requester + ": " + reason})
	s.notifyRequester(eco, name, version, requester, "approved", note)
	noticeRedirect(w, r, samePage(r, "/requests"), "request-approved")
}

func (s *Server) uiDenyRequest(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	note := strings.TrimSpace(r.PostFormValue("note"))
	if len(note) > 500 {
		s.message(w, r, http.StatusBadRequest, "That note is too long", "Keep the note to 500 characters or fewer.")
		return
	}
	ctx := r.Context()
	var eco, name, version, requester string
	err = s.db.QueryRowContext(ctx, `UPDATE requests SET status='denied', decided_by=?, decided_at=?, note=? WHERE id=? AND status='pending'
		RETURNING eco, name, version, requester`, actorOf(r), s.now().Unix(), note, id).Scan(&eco, &name, &version, &requester)
	if errors.Is(err, sql.ErrNoRows) {
		s.message(w, r, http.StatusConflict, "This request was already decided", "Another admin may have just reviewed it. Check the list of requests.")
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.logEvent(ctx, event{Actor: actorOf(r), IP: s.clientIP(r), Eco: eco, Name: name, Version: version, Action: "request", Rule: "denied", Detail: "requested by " + requester + ". " + note})
	s.notifyRequester(eco, name, version, requester, "denied", note)
	noticeRedirect(w, r, samePage(r, "/requests"), "request-denied")
}

// notifyRequester tells the alert webhook a request was decided, so whoever asked doesn't have to keep
// checking. The requester also sees it on the version's page.
func (s *Server) notifyRequester(eco, name, version, requester, outcome, note string) {
	body := "Requested by " + requester + ". " + s.cfg.PublicURL + "/packages/" + eco + "/" + name + "?version=" + url.QueryEscape(version) + "#why"
	if note != "" {
		body = "Note: " + note + "\n" + body
	}
	s.notify(fmt.Sprintf("Pratique: exception request for %s@%s %s", name, version, outcome), body)
}

// versionRedirect returns to the version someone just acted on, with its explanation in view, or to the
// package for a whole-package change.
func versionRedirect(w http.ResponseWriter, r *http.Request, eco, name, version, notice string) {
	path := "/packages/" + eco + "/" + name
	if version == "" || version == "*" {
		noticeRedirect(w, r, path, notice)
		return
	}
	http.Redirect(w, r, path+"?version="+url.QueryEscape(version)+"&notice="+notice+"#why", http.StatusSeeOther)
}
