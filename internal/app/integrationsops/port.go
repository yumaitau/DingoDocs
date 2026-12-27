package integrationsops

import (
	"context"
	"strings"
	"time"

	"dingodocs/internal/app"
	"dingodocs/internal/app/integrationsops/objstore"
	"dingodocs/internal/apperr"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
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
	// EnqueueStrict is a plain insert: a duplicate idempotency key returns
	// the unique violation (SQLSTATE 23505) and aborts the caller's
	// transaction, like the TS call sites without .onConflictDoNothing()
	// (evidence.scan in evidence.ts, retention.delete in retention.ts).
	EnqueueStrict(ctx context.Context, organisationID, jobType string, payload map[string]any, idempotencyKey string) (string, error)
}

// JobsPort binds the registry and the service.
type JobsPort struct {
	*Service
	Registry *jobs.Registry
}

var _ Port = (*JobsPort)(nil)

// Enqueue inserts a background_jobs row through Q(ctx) (commits with the
// caller's transaction). A duplicate idempotency key is skipped and ""
// returned, matching the .onConflictDoNothing() call sites
// (report.generate in reports.ts, retention.process in retention.ts).
// Callers whose TS insert had no onConflictDoNothing use EnqueueStrict.
func (p *JobsPort) Enqueue(ctx context.Context, organisationID, jobType string, payload map[string]any, idempotencyKey string) (string, error) {
	return p.enqueue(ctx, organisationID, jobType, payload, idempotencyKey, true)
}

// EnqueueStrict: see Port.
func (p *JobsPort) EnqueueStrict(ctx context.Context, organisationID, jobType string, payload map[string]any, idempotencyKey string) (string, error) {
	return p.enqueue(ctx, organisationID, jobType, payload, idempotencyKey, false)
}

func (p *JobsPort) enqueue(ctx context.Context, organisationID, jobType string, payload map[string]any, idempotencyKey string, skipDuplicate bool) (string, error) {
	jobType = strings.TrimSpace(jobType)
	if jobType == "" {
		return "", apperr.Domain("Job type is required")
	}
	if organisationID != "" && !db.IsUUID(organisationID) {
		return "", apperr.Domain("Invalid organisation identifier")
	}
	if payload == nil {
		payload = map[string]any{}
	}
	body, err := marshalJS(payload)
	if err != nil {
		return "", err
	}
	var key any
	if idempotencyKey != "" {
		key = idempotencyKey
	}
	sql := `insert into background_jobs (organisation_id, type, payload, idempotency_key) values ($1, $2, $3, $4)`
	if skipDuplicate {
		sql += ` on conflict do nothing`
	}
	var id string
	err = p.D.DB.Q(ctx).QueryRow(ctx, sql+` returning id::text`, nullable(organisationID), jobType, body, key).Scan(&id)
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
