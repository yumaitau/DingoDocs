package findings

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"dingodocs/internal/storage"
)

func TestParseVerifyEvidenceArgs(t *testing.T) {
	opts, help, err := ParseVerifyEvidenceArgs(nil)
	if err != nil || help {
		t.Fatalf("default parse: err=%v help=%v", err, help)
	}
	if opts.OrganisationID != "" || opts.IncludeDeleted || opts.JSON {
		t.Fatalf("unexpected default opts: %+v", opts)
	}

	_, help, err = ParseVerifyEvidenceArgs([]string{"--help"})
	if err != nil || !help {
		t.Fatalf("--help: err=%v help=%v", err, help)
	}

	orgID := "11111111-2222-3333-4444-555555555555"
	opts, help, err = ParseVerifyEvidenceArgs([]string{"--org", orgID, "--include-deleted", "--json"})
	if err != nil || help {
		t.Fatalf("valid flags: err=%v help=%v", err, help)
	}
	if opts.OrganisationID != orgID || !opts.IncludeDeleted || !opts.JSON {
		t.Fatalf("unexpected opts: %+v", opts)
	}

	opts, _, err = ParseVerifyEvidenceArgs([]string{"--org=" + orgID})
	if err != nil || opts.OrganisationID != orgID {
		t.Fatalf("--org= parse failed: err=%v opts=%+v", err, opts)
	}

	for _, bad := range [][]string{
		{"--org"},
		{"--org", "--json"},
		{"--org", "not-a-uuid"},
		{"--org=not-a-uuid"},
		{"--bogus"},
	} {
		if _, _, err := ParseVerifyEvidenceArgs(bad); err == nil {
			t.Errorf("expected error for args %v", bad)
		}
	}
}

type readOnlyStorageProbe struct {
	storage.Provider
	readHealthCalled  bool
	writeHealthCalled bool
	getErrByKey       map[string]error
	existsErrByKey    map[string]error
	onGet             func(key string)
}

func (p *readOnlyStorageProbe) ReadHealthCheck(ctx context.Context) error {
	p.readHealthCalled = true
	return nil
}

func (p *readOnlyStorageProbe) HealthCheck(ctx context.Context) error {
	p.writeHealthCalled = true
	return errors.New("write health check must not be called by verify-evidence")
}

func (p *readOnlyStorageProbe) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	if p.onGet != nil {
		p.onGet(key)
	}
	if err, ok := p.getErrByKey[key]; ok {
		return nil, err
	}
	return p.Provider.Get(ctx, key)
}

func (p *readOnlyStorageProbe) Exists(ctx context.Context, key string) (bool, error) {
	if err, ok := p.existsErrByKey[key]; ok {
		return false, err
	}
	return p.Provider.Exists(ctx, key)
}

func TestVerifyEvidenceDB(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	orgA := f.org("Verify Evidence Org A")
	orgB := f.org("Verify Evidence Org B")
	userA := f.user("Verifier A")
	userB := f.user("Verifier B")
	f.member(orgA, userA, "organisation_owner")
	f.member(orgB, userB, "organisation_owner")
	clientA := f.client(orgA)
	clientB := f.client(orgB)
	engA := f.engagement(orgA, clientA)
	engB := f.engagement(orgB, clientB)

	actorA := EvidenceActor{OrganisationID: orgA, UserID: userA, CanViewRestricted: true}
	actorB := EvidenceActor{OrganisationID: orgB, UserID: userB, CanViewRestricted: true}

	evGood, err := f.ev.UploadBytes(ctx, actorA, UploadInput{
		EngagementID: engA, Filename: "good.txt", MediaType: "text/plain",
		Bytes: []byte("clean evidence payload\n"), Classification: "internal",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	evDestroyed, err := f.ev.UploadBytes(ctx, actorA, UploadInput{
		EngagementID: engA, Filename: "purged.txt", MediaType: "text/plain",
		Bytes: []byte("to be destroyed by retention\n"), Classification: "internal",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	evSoftDeleted, err := f.ev.UploadBytes(ctx, actorA, UploadInput{
		EngagementID: engA, Filename: "soft-deleted.txt", MediaType: "text/plain",
		Bytes: []byte("soft deleted row\n"), Classification: "internal",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	evOtherOrg, err := f.ev.UploadBytes(ctx, actorB, UploadInput{
		EngagementID: engB, Filename: "org-b.txt", MediaType: "text/plain",
		Bytes: []byte("other organisation evidence\n"), Classification: "internal",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}

	root := f.env["LOCAL_STORAGE_ROOT"]
	localStore := LocalStorage{Root: root}

	// Simulate retention purge: remove object and mark retention_status='destroyed'.
	if err := os.Remove(filepath.Join(root, filepath.FromSlash(evDestroyed.StorageKey))); err != nil {
		t.Fatal(err)
	}
	f.exec(`update evidence set retention_status = 'destroyed', deleted_at = now() where id = $1`, evDestroyed.ID)

	// Simulate soft-deleted row whose object is missing (skipped by default, caught by --include-deleted).
	if err := os.Remove(filepath.Join(root, filepath.FromSlash(evSoftDeleted.StorageKey))); err != nil {
		t.Fatal(err)
	}
	f.exec(`update evidence set deleted_at = now() where id = $1`, evSoftDeleted.ID)

	// 1. Clean run scoped to orgA uses ReadHealthCheck (never HealthCheck) and passes.
	probe := &readOnlyStorageProbe{Provider: localStore}
	var out bytes.Buffer
	rep, err := VerifyEvidence(ctx, f.deps.DB, probe, VerifyEvidenceOptions{OrganisationID: orgA}, &out)
	if err != nil {
		t.Fatalf("clean VerifyEvidence failed: %v", err)
	}
	if !probe.readHealthCalled || probe.writeHealthCalled {
		t.Fatalf("expected ReadHealthCheck only: read=%v write=%v", probe.readHealthCalled, probe.writeHealthCalled)
	}
	if rep.CheckedObjects != 1 || rep.IssueCount != 0 {
		t.Fatalf("expected 1 checked / 0 issues, got %+v\nout=%s", rep, out.String())
	}
	if !strings.Contains(out.String(), "OK: checked 1 evidence object(s); no discrepancies found.") {
		t.Fatalf("unexpected summary: %q", out.String())
	}

	// 2. --include-deleted catches the missing object on evSoftDeleted (still skips destroyed).
	out.Reset()
	rep, err = VerifyEvidence(ctx, f.deps.DB, probe, VerifyEvidenceOptions{
		OrganisationID: orgA,
		IncludeDeleted: true,
		JSON:           true,
	}, &out)
	if err != nil {
		t.Fatalf("--include-deleted failed: %v", err)
	}
	if rep.CheckedObjects != 2 || rep.IssueCount != 1 || rep.Issues[0].Code != "missing_object" || rep.Issues[0].EvidenceID != evSoftDeleted.ID {
		t.Fatalf("expected 1 missing_object on evSoftDeleted, got %+v", rep)
	}
	var decoded VerifyEvidenceReport
	if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON output: %v\n%s", err, out.String())
	}
	if decoded.IssueCount != 1 || decoded.Issues[0].Code != "missing_object" {
		t.Fatalf("unexpected JSON report: %+v", decoded)
	}

	// 3. Permission / S3 403 / 500 errors are reported as storage_error, not missing_object.
	permProbe := &readOnlyStorageProbe{
		Provider:    localStore,
		getErrByKey: map[string]error{evGood.StorageKey: os.ErrPermission},
	}
	rep, err = VerifyEvidence(ctx, f.deps.DB, permProbe, VerifyEvidenceOptions{OrganisationID: orgA}, nil)
	if err != nil {
		t.Fatalf("perm probe failed: %v", err)
	}
	if rep.IssueCount != 1 || rep.Issues[0].Code != "storage_error" {
		t.Fatalf("expected storage_error for os.ErrPermission, got %+v", rep)
	}
	for _, s3Err := range []error{
		errors.New("operation error S3: GetObject, StatusCode: 403, AccessDenied"),
		errors.New("operation error S3: GetObject, StatusCode: 500, InternalError: upstream not found"),
		errors.New("Storage path must not traverse symbolic links"),
	} {
		s3Probe := &readOnlyStorageProbe{
			Provider:       localStore,
			getErrByKey:    map[string]error{evGood.StorageKey: s3Err},
			existsErrByKey: map[string]error{evGood.StorageKey: s3Err},
		}
		rep, err = VerifyEvidence(ctx, f.deps.DB, s3Probe, VerifyEvidenceOptions{OrganisationID: orgA}, nil)
		if err != nil {
			t.Fatalf("s3 error probe failed: %v", err)
		}
		if rep.IssueCount != 1 || rep.Issues[0].Code != "storage_error" {
			t.Fatalf("expected storage_error for %v, got %+v", s3Err, rep)
		}
	}

	// 3b. A concurrent retention purge marking the row deletion_pending and
	// deleting the object after the batch query must not be reported as missing_object.
	evConcurrent, err := f.ev.UploadBytes(ctx, actorA, UploadInput{
		EngagementID: engA, Filename: "concurrent-purge.txt", MediaType: "text/plain",
		Bytes: []byte("purged mid-audit\n"), Classification: "internal",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	concurrentProbe := &readOnlyStorageProbe{
		Provider: localStore,
		onGet: func(key string) {
			if key == evConcurrent.StorageKey {
				f.exec(`update evidence set retention_status = 'deletion_pending', deleted_at = now() where id = $1`, evConcurrent.ID)
				_ = os.Remove(filepath.Join(root, filepath.FromSlash(evConcurrent.StorageKey)))
			}
		},
	}
	rep, err = VerifyEvidence(ctx, f.deps.DB, concurrentProbe, VerifyEvidenceOptions{OrganisationID: orgA}, nil)
	if err != nil {
		t.Fatalf("concurrent purge probe failed: %v", err)
	}
	if rep.IssueCount != 0 {
		t.Fatalf("expected concurrent purge not to report missing_object, got %+v", rep)
	}

	// 4. Corrupt object bytes on disk: caught as both size_mismatch and checksum_mismatch.
	goodPath := filepath.Join(root, filepath.FromSlash(evGood.StorageKey))
	if err := os.WriteFile(goodPath, []byte("corrupted"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	rep, err = VerifyEvidence(ctx, f.deps.DB, localStore, VerifyEvidenceOptions{OrganisationID: orgA}, &out)
	if err != nil {
		t.Fatalf("corrupt check failed: %v", err)
	}
	codes := map[string]bool{}
	for _, issue := range rep.Issues {
		codes[issue.Code] = true
	}
	if !codes["size_mismatch"] || !codes["checksum_mismatch"] {
		t.Fatalf("expected size_mismatch and checksum_mismatch, got %+v", rep.Issues)
	}
	if !strings.Contains(out.String(), "ISSUE [checksum_mismatch]") {
		t.Fatalf("expected ISSUE output, got %q", out.String())
	}

	// 5. Deleting orgB's object does not affect orgA filter, and is caught when checking orgB.
	if err := os.Remove(filepath.Join(root, filepath.FromSlash(evOtherOrg.StorageKey))); err != nil {
		t.Fatal(err)
	}
	rep, err = VerifyEvidence(ctx, f.deps.DB, localStore, VerifyEvidenceOptions{OrganisationID: orgB}, nil)
	if err != nil {
		t.Fatalf("orgB verify failed: %v", err)
	}
	if rep.CheckedObjects != 1 || rep.IssueCount != 1 || rep.Issues[0].Code != "missing_object" {
		t.Fatalf("expected 1 missing_object on orgB, got %+v", rep)
	}

	// 6. Cancelled context aborts cleanly.
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := VerifyEvidence(cancelCtx, f.deps.DB, probe, VerifyEvidenceOptions{OrganisationID: orgA}, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}
