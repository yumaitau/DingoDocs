// Package engagements is the engagements domain. Clients, engagements, engagement workspace (scope, assets, rules of engagement, team, notes, timeline, tasks, time), planning (schedule, programs, opportunities, SLA policies, saved views), runbooks, engagement health. Implements the app.EngagementWorkspace port.
//
// OWNERSHIP: only the engagements agent edits files in this directory. The
// route prefixes this package may register are listed in
// internal/server/ownership.go; the inventory to port is
// docs/rewrite/parity/engagements.md.
package engagements

import (
	"context"
	"fmt"
	"net/http"
	"regexp"

	"github.com/google/uuid"

	"dingodocs/internal/app"
)

type handlers struct {
	d *app.Deps
	s *Service
}

// Register installs this domain's routes and cross-domain ports. It is
// called once at startup by internal/server (domains.go) after shared deps
// exist. Register full paths on r.Root (/api/v1, /api/portal, ...) or r.App
// (/api/app/engagements/... JSON endpoints that replace server actions).
func Register(r app.Router, d *app.Deps) error {
	s := NewService(d)
	h := &handlers{d: d, s: s}
	d.Services.SetEngagementWorkspace(Port{S: s})

	// /api/v1 (src/app/api/v1/**)
	r.Root.Get("/api/v1/clients", h.listClientsV1)
	r.Root.Get("/api/v1/engagements", h.listEngagementsV1)
	r.Root.Post("/api/v1/engagements", detached(h.createEngagementV1))
	r.Root.Get("/api/v1/engagements/{id}", h.getEngagementV1)
	r.Root.Patch("/api/v1/engagements/{id}", detached(h.updateEngagementV1))
	r.Root.Get("/api/v1/engagements/{id}/assets", h.listAssetsV1)
	r.Root.Post("/api/v1/engagements/{id}/assets", detached(h.createAssetV1))
	r.Root.Get("/api/v1/engagements/{id}/notes", h.listNotesV1)
	r.Root.Post("/api/v1/engagements/{id}/notes", detached(h.createNoteV1))
	r.Root.Post("/api/v1/engagements/{id}/runbook-steps/{stepId}", detached(h.updateRunbookStepV1))
	r.Root.Get("/api/v1/engagements/{id}/scope", h.getScopeV1)
	r.Root.Post("/api/v1/engagements/{id}/time", detached(h.logTimeV1))
	r.Root.Get("/api/v1/engagements/{id}/timeline", h.listTimelineV1)
	r.Root.Post("/api/v1/engagements/{id}/timeline", detached(h.createTimelineV1))
	r.Root.Get("/api/v1/tasks", h.listTasksV1)
	r.Root.Post("/api/v1/tasks", detached(h.createTaskV1))
	r.Root.Patch("/api/v1/tasks/{id}", detached(h.updateTaskV1))

	// /api/app/engagements: page data (server components) and server actions.
	h.registerPages(r)
	h.registerActions(r)
	registerCleanup(r, h)
	return nil
}

// detached runs a mutation with a context that is not cancelled when the
// client disconnects (request values such as the request id and session
// cache are kept). A Next server action or route handler kept running after
// the browser navigated away; Go's request context would instead cancel the
// tenant transaction and roll the write back. The SPA's task Status select,
// for one, fires the action and the user (or the acceptance suite) may
// navigate immediately.
func detached(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h(w, r.WithContext(context.WithoutCancel(r.Context())))
	}
}

func mustRegexp(pattern string) *regexp.Regexp { return regexp.MustCompile(pattern) }

// uuidV7 mirrors `uuid`'s v7() (src/server/actions/{clients,engagements,
// planning}.ts): ids sort by creation time. github.com/google/uuid keeps a
// process-wide (ms<<12 | seq) counter and, when the clock stalls, goes
// backwards or more than 4096 ids are minted in one millisecond, carries the
// overflow into the timestamp, so ids stay strictly monotonic (like the npm
// package's v7 state handling). ARCHITECTURE.md §3 allows this dependency.
func uuidV7() string {
	id, err := uuid.NewV7()
	if err != nil {
		// Only fails when crypto/rand fails; never fall back to a
		// non-random id.
		panic(fmt.Sprintf("uuidv7: %v", err))
	}
	return id.String()
}
