// Package engagements is the engagements domain. Clients, engagements, engagement workspace (scope, assets, rules of engagement, team, notes, timeline, tasks, time), planning (schedule, programs, opportunities, SLA policies, saved views), runbooks, engagement health. Implements the app.EngagementWorkspace port.
//
// OWNERSHIP: only the engagements agent edits files in this directory. The
// route prefixes this package may register are listed in
// internal/server/ownership.go; the inventory to port is
// docs/rewrite/parity/engagements.md.
package engagements

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"regexp"
	"sync"
	"time"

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
	r.Root.Post("/api/v1/engagements", h.createEngagementV1)
	r.Root.Get("/api/v1/engagements/{id}", h.getEngagementV1)
	r.Root.Get("/api/v1/engagements/{id}/assets", h.listAssetsV1)
	r.Root.Post("/api/v1/engagements/{id}/assets", h.createAssetV1)
	r.Root.Get("/api/v1/engagements/{id}/notes", h.listNotesV1)
	r.Root.Post("/api/v1/engagements/{id}/notes", h.createNoteV1)
	r.Root.Post("/api/v1/engagements/{id}/runbook-steps/{stepId}", h.updateRunbookStepV1)
	r.Root.Get("/api/v1/engagements/{id}/scope", h.getScopeV1)
	r.Root.Post("/api/v1/engagements/{id}/time", h.logTimeV1)
	r.Root.Get("/api/v1/engagements/{id}/timeline", h.listTimelineV1)
	r.Root.Post("/api/v1/engagements/{id}/timeline", h.createTimelineV1)
	r.Root.Get("/api/v1/tasks", h.listTasksV1)
	r.Root.Post("/api/v1/tasks", h.createTaskV1)

	// /api/app/engagements: page data (server components) and server actions.
	h.registerPages(r)
	h.registerActions(r)
	return nil
}

func mustRegexp(pattern string) *regexp.Regexp { return regexp.MustCompile(pattern) }

var v7mu sync.Mutex
var v7last int64
var v7seq uint16

// uuidV7 mirrors `uuid`'s v7() (monotonic within a millisecond). The TS
// actions generated engagement/client ids with uuidv7 so they sort by
// creation time; keep that.
func uuidV7() string {
	v7mu.Lock()
	ms := time.Now().UnixMilli()
	if ms <= v7last {
		ms = v7last
		v7seq++
	} else {
		v7last = ms
		var b [2]byte
		_, _ = rand.Read(b[:])
		v7seq = binary.BigEndian.Uint16(b[:]) & 0x0fff >> 1
	}
	seq := v7seq & 0x0fff
	v7mu.Unlock()
	var b [16]byte
	_, _ = rand.Read(b[8:])
	b[0], b[1], b[2], b[3], b[4], b[5] = byte(ms>>40), byte(ms>>32), byte(ms>>24), byte(ms>>16), byte(ms>>8), byte(ms)
	b[6] = 0x70 | byte(seq>>8)
	b[7] = byte(seq)
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
