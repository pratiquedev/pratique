package server

import (
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/justpolidor/pratique/internal/policy"
)

type incident struct {
	Builds                           []buildUse
	Projects                         []projectUse
	ID                               int64
	TS                               time.Time
	Kind, Eco, Name, Version, Detail string
	Resolved                         bool
	ResolvedAt                       time.Time
	Pulled                           []puller
	Title                            string
}

type puller struct {
	Actor string
	Count int
	Last  time.Time
}

func incidentTitle(kind string) string {
	switch kind {
	case "malware-after-pull":
		return "Reported as malware after it was pulled"
	case "hash-changed":
		return "A published file changed upstream"
	case "hash-mismatch":
		return "A download didn't match its declared hash"
	case "backdated":
		return "A new release claims to be older than it is"
	case "goproxy-sumdb":
		return "The Go checksum database failed a check"
	case "malware-in-project":
		return "A project or build uses a package reported as malware"
	case "build-mismatch":
		return "A stored file isn't the one its build made"
	case policy.ManifestMismatch:
		return "A file doesn't match what the registry lists"
	case policy.ProvenanceInvalid:
		return "A release's build provenance doesn't verify"
	case policy.ProvenanceRepo:
		return "A release was built from an unexpected repository"
	}
	return kind
}

func (s *Server) uiIncidents(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var total int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM incidents`).Scan(&total); err != nil {
		s.serverError(w, r, err)
		return
	}
	page := newPager(r, total, incidentsPageSize)
	rows, err := s.db.QueryContext(ctx, `SELECT id, ts, kind, eco, name, version, detail, coalesce(resolved_at,0) FROM incidents ORDER BY resolved_at IS NOT NULL, id DESC LIMIT ? OFFSET ?`, page.Size, page.Offset())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var list []incident
	for rows.Next() {
		var in incident
		var ts, res int64
		if err := rows.Scan(&in.ID, &ts, &in.Kind, &in.Eco, &in.Name, &in.Version, &in.Detail, &res); err != nil {
			rows.Close()
			s.serverError(w, r, err)
			return
		}
		in.TS = time.Unix(ts, 0)
		in.Resolved = res > 0
		in.ResolvedAt = time.Unix(res, 0)
		in.Title = incidentTitle(in.Kind)
		list = append(list, in)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		s.serverError(w, r, err)
		return
	}
	for i := range list {
		in := &list[i]
		pr, err := s.db.QueryContext(ctx, `SELECT actor, count(*), max(ts) FROM events WHERE eco=? AND name=? AND version=? AND action='cleared' GROUP BY actor ORDER BY 3 DESC`, in.Eco, in.Name, in.Version)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		for pr.Next() {
			var p puller
			var ts int64
			if err := pr.Scan(&p.Actor, &p.Count, &ts); err != nil {
				pr.Close()
				s.serverError(w, r, err)
				return
			}
			p.Last = time.Unix(ts, 0)
			in.Pulled = append(in.Pulled, p)
		}
		pr.Close()
		uses, err := s.projectsUsing(ctx, in.Name, in.Version)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		for _, u := range uses {
			if u.Eco == in.Eco {
				in.Projects = append(in.Projects, u)
			}
		}
		if in.Builds, err = s.buildsTouching(ctx, in.Eco, in.Name, in.Version); err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	s.render(w, r, http.StatusOK, "incidents", "Incidents", map[string]any{"List": list, "Pager": page})
}

func (s *Server) uiResolveIncident(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if _, err := s.db.ExecContext(r.Context(), `UPDATE incidents SET resolved_at=? WHERE id=? AND resolved_at IS NULL`, s.now().Unix(), id); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.logEvent(r.Context(), event{Actor: actorOf(r), IP: s.clientIP(r), Action: "override", Rule: "resolved", Detail: fmt.Sprintf("incident %d resolved", id)})
	noticeRedirect(w, r, samePage(r, "/incidents"), "incident-resolved")
}
