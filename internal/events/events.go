// Package events defines the domain-event emit contract (ports the
// interface of emitDomainEvent in src/server/services/domain-events.ts).
// Domains call Emitter.Emit after a successful change; integrations-ops
// provides the real implementation (inbox notifications, notification
// channel deliveries, webhook deliveries) and swaps it in at wiring time.
//
// Emit must never fail the caller's operation: implementations log and
// swallow errors (TS wrapped everything in try/catch + savepointIfScoped).
package events

import "context"

// Audience mirrors DomainEventAudience.
type Audience string

const (
	AudienceInternal Audience = "internal"
	AudienceClient   Audience = "client"
	AudienceAll      Audience = "all"
)

// ClientVisibleEventTypes mirrors CLIENT_VISIBLE_EVENT_TYPES.
var ClientVisibleEventTypes = []string{"report.published", "retest.completed", "comment.replied"}

// Event mirrors DomainEventInput.
type Event struct {
	OrganisationID string
	ActorUserID    string
	EventType      string // ^[a-z0-9_.-]{2,80}$
	Title          string // trimmed, <=160 chars
	ActionURL      string // safe internal path
	EngagementID   string
	Payload        map[string]any
	Audience       Audience // default internal
	// Recipients sends the event to these staff members' inboxes and nowhere
	// else: it is about them, so channels and webhooks do not carry it.
	Recipients []string
	// WebhookOnly keeps the event out of inboxes and chat channels, for when
	// another event already tells people the same thing.
	WebhookOnly bool
	// InboxOnly keeps the event out of chat channels and webhooks, for when an
	// earlier event already told them the same thing.
	InboxOnly bool
	// ClientSafe: nil = default; true/false explicit (see TS docs).
	ClientSafe *bool
}

// WithClientAudience mirrors withClientAudience.
func WithClientAudience(e Event) Event {
	t := true
	e.Audience, e.ClientSafe = AudienceAll, &t
	return e
}

// Emitter is implemented by integrations-ops (internal/app/integrationsops).
type Emitter interface {
	Emit(ctx context.Context, e Event)
}

// Noop discards events (default until integrations-ops wires the real one).
type Noop struct{}

func (Noop) Emit(context.Context, Event) {}

// Recorder captures events (tests).
type Recorder struct{ Events []Event }

func (r *Recorder) Emit(_ context.Context, e Event) { r.Events = append(r.Events, e) }
