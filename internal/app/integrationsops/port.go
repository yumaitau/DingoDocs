package integrationsops

import (
	"context"
	"time"

	"dingodocs/internal/app"
	"dingodocs/internal/app/integrationsops/objstore"
	"dingodocs/internal/authz"
	"dingodocs/internal/jobs"
	"dingodocs/internal/storage"
)

// JobsPort implements app.Jobs and is the integrations-ops port. Other
// domains that need integrations-ops behaviour beyond app.Jobs type-assert
// d.Services.Jobs() to Port (ARCHITECTURE.md §4: an owner may extend its
// port in its own port.go):
//
//	p, ok := d.Services.Jobs().(integrationsops.Port)
//
// Consumers: portal (pushFindingToJiraAction), platform
// (saveJiraConnectionAction / testJiraConnectionAction), findings
// (finding-assist actions, listCaptionImages), reports/findings/platform
// (job handlers), every domain via storageForRegion.
type Port interface {
	app.Jobs
	// pushFindingToJira (Jira errors keep their TS messages, e.g.
	// "Jira integration is not configured").
	PushFindingToJira(ctx context.Context, a authz.Actor, findingID string) (JiraPushResult, error)
	PullJiraStatus(ctx context.Context, a authz.Actor, findingID string) (JiraPullResult, error)
	// saveJiraConnection: call inside the actor's tenant scope.
	SaveJiraConnection(ctx context.Context, a authz.Actor, in JiraConfig, enabled *bool) error
	TestJiraConnection(ctx context.Context, a authz.Actor) (JiraTestResult, error)
	// requestFindingAssist / listCaptionImages (findings domain).
	RequestFindingAssist(ctx context.Context, a authz.Actor, findingID, action, evidenceID, confirmation string) (FindingAssistResult, error)
	ListCaptionImages(ctx context.Context, a authz.Actor, canViewRestricted bool, engagementID string) (map[string][]CaptionImage, error)
	// storageForRegion.
	StorageForRegion(ctx context.Context, region string) (storage.Provider, error)
	// queueNotification (inside the caller's transaction).
	QueueNotification(ctx context.Context, organisationID, channelID string, m NotificationMessage) (string, error)
	// enqueueWebhookEvent (inside the caller's transaction).
	EnqueueWebhookEvent(ctx context.Context, organisationID, eventType string, payload map[string]any) (EnqueueResult, error)
}

// JobsPort binds the registry and the service.
type JobsPort struct {
	*Service
	Registry *jobs.Registry
}

var _ Port = (*JobsPort)(nil)

// Enqueue inserts a background_jobs row through Q(ctx) (commits with the
// caller's transaction). A non-empty idempotency key conflicts silently,
// matching the .onConflictDoNothing() call sites (report.generate,
// retention); callers that relied on a unique-violation error had none.
func (p *JobsPort) Enqueue(ctx context.Context, organisationID, jobType string, payload map[string]any, idempotencyKey string) (string, error) {
	body, err := marshalJS(payload)
	if err != nil {
		return "", err
	}
	var key any
	if idempotencyKey != "" {
		key = idempotencyKey
	}
	var id string
	err = p.D.DB.Q(ctx).QueryRow(ctx, `insert into background_jobs (organisation_id, type, payload, idempotency_key)
values ($1, $2, $3, $4) on conflict do nothing returning id::text`, nullable(organisationID), jobType, body, key).Scan(&id)
	if isNoRows(err) {
		return "", nil
	}
	return id, err
}

// RegisterHandler installs a Go handler for a job type.
func (p *JobsPort) RegisterHandler(jobType string, h app.JobHandler) {
	p.Registry.Register(jobType, func(ctx context.Context, job jobs.Job) error {
		return h(ctx, job.OrganisationID, job.Payload)
	})
}

// StorageForRegion mirrors storageForRegion.
func (p *JobsPort) StorageForRegion(ctx context.Context, region string) (storage.Provider, error) {
	if region == "" {
		if p.D.Storage == nil {
			return objstore.New(ctx, p.D.Config.Get)
		}
		if u, ok := p.D.Storage.(objstore.Unavailable); ok {
			return nil, u.Err
		}
		return p.D.Storage, nil
	}
	return newStorageForRegion(ctx, p.D.Config.Get, region)
}

// jobTimeout bounds one in-process job (the lease).
func jobTimeout() time.Duration { return time.Duration(jobs.LeaseSeconds()) * time.Second }
