package findings

import (
	"context"
	"io"
	"time"

	"dingodocs/internal/app"
)

// EvidencePort extends app.Evidence (ARCHITECTURE.md §4: an owner may add
// methods to its port in its own port.go). Every method uses only app.* and
// standard types, so consumers never import this package: they declare the
// same method set locally and type-assert structurally, e.g. in
// imports-exchange (data-exchange.ts uploadEvidenceWith + onStored):
//
//	type evidenceUploader interface {
//		UploadWith(ctx context.Context, a app.EvidenceActor, in app.EvidenceUpload,
//			onStored func(ctx context.Context, row app.EvidenceRecord) error) (app.EvidenceRecord, error)
//	}
//	up, ok := d.Services.Evidence().(evidenceUploader)
//	if !ok { return apperr.ServerFault("Evidence service is not available") }
//
// The concrete *EvidenceService satisfies it.
type EvidencePort interface {
	app.Evidence
	// UploadWith mirrors uploadEvidenceWith(actor, input, onStored):
	// validation, a short tenant transaction, the storage write OUTSIDE any
	// transaction, then a second tenant transaction that inserts the
	// evidence row, asset links, the evidence.scan job and the
	// evidence.uploaded audit row and finally runs onStored (same
	// transaction; the tenant scope is on its ctx, use d.DB.Q(ctx)). If
	// onStored or any insert fails, the transaction rolls back and the
	// stored object is destroyed/deleted. Callers must not hold a tenant
	// scope. in.Body is read up to MAX_UPLOAD_BYTES (+1 to detect excess).
	UploadWith(ctx context.Context, a app.EvidenceActor, in app.EvidenceUpload,
		onStored func(ctx context.Context, row app.EvidenceRecord) error) (app.EvidenceRecord, error)
	// PeekUploadRateLimit reports whether the actor has at least one upload
	// slot available in the current 60-second window without consuming quota.
	PeekUploadRateLimit(organisationID, actorKey string) (allowed bool, retryAfter int, err error)
	// ConsumeUploadRateLimit reserves count upload slots in the current
	// 60-second window.
	ConsumeUploadRateLimit(organisationID, actorKey string, count int) (allowed bool, retryAfter int, err error)
}

var _ EvidencePort = (*EvidenceService)(nil)

func recordOf(row Evidence) app.EvidenceRecord {
	return app.EvidenceRecord{ID: row.ID, EngagementID: row.EngagementID, Filename: row.OriginalFilename,
		MediaType: row.MediaType, SHA256: row.SHA256, StorageKey: row.StorageKey, Classification: row.Classification,
		Size: row.SizeBytes}
}

// Upload mirrors uploadEvidence (app.Evidence port).
func (s *EvidenceService) Upload(ctx context.Context, a EvidenceActor, in app.EvidenceUpload) (app.EvidenceRecord, error) {
	return s.UploadWith(ctx, a, in, nil)
}

// UploadWith is the port form of uploadEvidenceWith (see EvidencePort).
func (s *EvidenceService) UploadWith(ctx context.Context, a EvidenceActor, in app.EvidenceUpload,
	onStored func(ctx context.Context, row app.EvidenceRecord) error) (app.EvidenceRecord, error) {
	max, err := MaxUploadBytes(s.getenv)
	if err != nil {
		return app.EvidenceRecord{}, err
	}
	var body []byte
	if in.Body != nil {
		if body, err = io.ReadAll(io.LimitReader(in.Body, max+1)); err != nil {
			return app.EvidenceRecord{}, err
		}
	}
	var retention *time.Time
	if in.RetentionUntil != nil {
		t := *in.RetentionUntil
		retention = &t
	}
	var hook func(ctx context.Context, row Evidence) error
	if onStored != nil {
		hook = func(ctx context.Context, row Evidence) error { return onStored(ctx, recordOf(row)) }
	}
	row, err := s.UploadBytes(ctx, a, UploadInput{
		EngagementID: in.EngagementID, Filename: in.Filename, MediaType: in.MediaType, Bytes: body,
		Classification: in.Classification, RestrictionReason: in.RestrictionReason, RestrictedUserIDs: in.RestrictedUserIDs,
		RetentionUntil: retention, ReplaceEvidenceID: in.ReplaceEvidenceID, AssetIDs: in.AssetIDs, AllowDuplicate: in.AllowDuplicate,
	}, hook)
	if err != nil {
		return app.EvidenceRecord{}, err
	}
	return recordOf(row), nil
}
