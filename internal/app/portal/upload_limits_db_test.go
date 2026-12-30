package portal_test

import (
	"context"
	"net/http"
	"strconv"
	"testing"

	"dingodocs/internal/app"
	"dingodocs/internal/app/portal"
	"dingodocs/internal/apperr"
	"dingodocs/internal/config"
	"dingodocs/internal/server"
)

type rateLimitedFakeEvidence struct {
	*portal.FakeEvidence
	remaining int
	uploadErr error
}

func (e *rateLimitedFakeEvidence) ConsumeUploadRateLimit(_, _ string, count int) (bool, int, error) {
	if e.remaining < count {
		return false, 45, nil
	}
	e.remaining -= count
	return true, 0, nil
}

func (e *rateLimitedFakeEvidence) UploadWith(ctx context.Context, a app.EvidenceActor, in app.EvidenceUpload,
	onStored func(ctx context.Context, row app.EvidenceRecord) error) (app.EvidenceRecord, error) {
	if e.uploadErr != nil {
		return app.EvidenceRecord{}, e.uploadErr
	}
	return e.FakeEvidence.UploadWith(ctx, a, in, onStored)
}

func TestPortalUploadRateLimitAndQuotaHTTP(t *testing.T) {
	f := portal.SetupFixture(t)
	cfg, err := config.FromEnv(func(k string) string {
		return map[string]string{"BETTER_AUTH_SECRET": "portal-test-secret-0123456789abcdef"}[k]
	})
	if err != nil {
		t.Fatal(err)
	}
	deps := server.NewDeps(context.Background(), cfg, f.DB())
	deps.Events = f.Recorder
	f.UseDeps(deps)

	ev := &rateLimitedFakeEvidence{
		FakeEvidence: &portal.FakeEvidence{D: deps},
		remaining:    2,
	}
	h, err := server.New(deps, []server.Domain{
		{Name: "reportsstub", Register: func(_ app.Router, d *app.Deps) error { d.Services.SetReports(portal.FakeReports(d)); return nil }},
		{Name: "evidencestub", Register: func(_ app.Router, d *app.Deps) error { d.Services.SetEvidence(ev); return nil }},
		{Name: "portal", Register: portal.Register},
	})
	if err != nil {
		t.Fatal(err)
	}
	hf := &httpFixture{ids: f.IDs, d: deps, h: h, cookie: map[string]string{}, fx: f, secret: cfg.AuthSecret}
	hf.signIn(t, "client", f.IDs["clientUser"])

	path := "/api/app/portal/engagements/" + f.IDs["engagementA"] + "/upload-remediation-evidence"
	fields := map[string]string{"findingId": f.IDs["findingVisible"]}

	// 1. Storage quota exceeded returns 413 with clean error envelope.
	ev.uploadErr = &apperr.Error{
		Status:  http.StatusRequestEntityTooLarge,
		Code:    "storage_quota_exceeded",
		Message: "Evidence storage quota has been reached. Please contact the assessment team.",
		Name:    "StorageQuotaExceededError",
	}
	rec := hf.multipart("client", path, fields, []byte("quota test"))
	if code, msg := errorOf(t, rec); rec.Code != http.StatusRequestEntityTooLarge || code != "storage_quota_exceeded" || msg == "" {
		t.Fatalf("expected 413 storage_quota_exceeded, got status=%d code=%q msg=%q body=%s", rec.Code, code, msg, rec.Body.String())
	}

	// 2. Remaining slot succeeds, then burst hits 429 with Retry-After before reading body.
	ev.uploadErr = nil
	rec = hf.multipart("client", path, fields, []byte("allowed upload"))
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on allowed upload, got %d body=%s", rec.Code, rec.Body.String())
	}

	rec = hf.multipart("client", path, fields, []byte("rate limited upload"))
	if code, _ := errorOf(t, rec); rec.Code != http.StatusTooManyRequests || code != "upload_rate_limited" {
		t.Fatalf("expected 429 upload_rate_limited, got status=%d code=%q body=%s", rec.Code, code, rec.Body.String())
	}
	retry, err := strconv.Atoi(rec.Header().Get("Retry-After"))
	if err != nil || retry != 45 {
		t.Fatalf("expected Retry-After: 45, got %q", rec.Header().Get("Retry-After"))
	}

	// 3. Invalid requests also consume a slot up front before multipart buffering.
	ev.remaining = 1
	rec = hf.do("client", "POST", path, `not-multipart`, true)
	if rec.Code == http.StatusTooManyRequests {
		t.Fatalf("first invalid request should consume slot and fail validation, got 429")
	}
	rec = hf.do("client", "POST", path, `not-multipart`, true)
	if code, _ := errorOf(t, rec); rec.Code != http.StatusTooManyRequests || code != "upload_rate_limited" {
		t.Fatalf("second invalid request must hit 429 before buffering, got status=%d code=%q", rec.Code, code)
	}
}
