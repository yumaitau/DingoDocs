package integrationsops

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"dingodocs/internal/audit"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/authz"
)

func TestCreatePersonalAPIKeyRefusedWhileImpersonating(t *testing.T) {
	f := newFixture(t, nil)
	ctx := context.Background()
	adminID := f.user()
	expires := time.Now().Add(30 * 24 * time.Hour)

	in := CredentialInput{
		Name:      "Impersonated PAT",
		Kind:      "personal",
		Scopes:    []string{"findings:read"},
		ExpiresAt: expires,
	}

	// 1. Actor carrying ImpersonatedBy must be refused.
	impActor := f.actor()
	impActor.ImpersonatedBy = adminID
	if _, err := f.svc.CreateAPICredential(ctx, impActor, in); err == nil {
		t.Fatal("CreateAPICredential allowed personal key while actor.ImpersonatedBy was set")
	} else if ae := apiErr(err); ae == nil || ae.Status != 403 {
		t.Fatalf("CreateAPICredential err = %v, want 403 permission_denied", err)
	}

	// 2. Context carrying audit.Impersonation must also be refused even if actor.ImpersonatedBy was not set.
	impCtx := audit.WithImpersonation(ctx, audit.Impersonation{
		ImpersonatedBy:     adminID,
		ImpersonatedUserID: f.owner,
	})
	if _, err := f.svc.CreateAPICredential(impCtx, f.actor(), in); err == nil {
		t.Fatal("CreateAPICredential allowed personal key while audit impersonation context was set")
	} else if ae := apiErr(err); ae == nil || ae.Status != 403 {
		t.Fatalf("CreateAPICredential (ctx) err = %v, want 403 permission_denied", err)
	}

	// 3. End-to-end HTTP app endpoint with an impersonated session cookie must refuse personal API keys.
	h := f.handler()
	impTok := session.GenerateID(32)
	if _, err := f.pool.Exec(ctx, `insert into sessions (user_id, token, expires_at, absolute_expires_at, impersonated_by)
values ($1, $2, now() + interval '1 hour', now() + interval '1 hour', $3)`, f.owner, impTok, adminID); err != nil {
		t.Fatal(err)
	}
	impCookie := &http.Cookie{Name: f.deps.Sessions.Names.SessionToken, Value: session.SignCookieValue(impTok, f.deps.Config.AuthSecret)}
	res := do(h, "POST", "/api/app/integrationsops/create-api-key", map[string]any{
		"name":   "Impersonated PAT",
		"kind":   "personal",
		"scopes": []string{"findings:read"},
	}, func(r *http.Request) {
		r.Header.Set("Origin", testOrigin)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-DingoDocs-Action", "1")
		r.AddCookie(impCookie)
	})
	if !strings.Contains(res.body, "impersonating") || strings.Contains(res.body, "dd_pat_") {
		t.Fatalf("HTTP create-api-key during impersonation should refuse and omit secret, got status=%d body=%s", res.status, res.body)
	}

	// 4. Service API keys, webhook creation, and webhook secret rotation MUST ALSO be refused while impersonating.
	svcIn := CredentialInput{
		Name:               "Impersonated Service Key",
		Kind:               "service",
		ServiceAccountName: "Impersonated CI",
		Scopes:             []string{"findings:read"},
		ExpiresAt:          expires,
	}
	if _, err := f.svc.CreateAPICredential(ctx, impActor, svcIn); err == nil {
		t.Fatal("CreateAPICredential allowed service key while actor.ImpersonatedBy was set")
	} else if ae := apiErr(err); ae == nil || ae.Status != 403 || !strings.Contains(strings.ToLower(ae.Message), "stop impersonating") {
		t.Fatalf("CreateAPICredential (service) err = %v, want 403 with stop impersonating guidance", err)
	}
	if _, err := f.svc.CreateAPICredential(impCtx, f.actor(), svcIn); err == nil {
		t.Fatal("CreateAPICredential allowed service key while audit impersonation context was set")
	}
	resSvc := do(h, "POST", "/api/app/integrationsops/create-api-key", map[string]any{
		"name":               "Impersonated Service Key",
		"kind":               "service",
		"serviceAccountName": "Impersonated CI",
		"scopes":             []string{"findings:read"},
	}, func(r *http.Request) {
		r.Header.Set("Origin", testOrigin)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-DingoDocs-Action", "1")
		r.AddCookie(impCookie)
	})
	if !strings.Contains(strings.ToLower(resSvc.body), "stop impersonating") || strings.Contains(resSvc.body, "dd_svc_") {
		t.Fatalf("HTTP create-api-key (service) during impersonation should refuse and omit secret, got status=%d body=%s", resSvc.status, resSvc.body)
	}

	whIn := WebhookInput{Name: "Impersonated Hook", URL: "https://8.8.8.8/events", Events: []string{"finding.published"}}
	if _, err := f.svc.CreateWebhook(ctx, impActor, whIn); err == nil {
		t.Fatal("CreateWebhook allowed webhook creation while actor.ImpersonatedBy was set")
	} else if ae := apiErr(err); ae == nil || ae.Status != 403 || !strings.Contains(strings.ToLower(ae.Message), "stop impersonating") {
		t.Fatalf("CreateWebhook err = %v, want 403 with stop impersonating guidance", err)
	}
	if _, err := f.svc.CreateWebhook(impCtx, f.actor(), whIn); err == nil {
		t.Fatal("CreateWebhook allowed webhook creation while audit impersonation context was set")
	}
	resWH := do(h, "POST", "/api/app/integrationsops/create-webhook", map[string]any{
		"name":   "Impersonated Hook",
		"url":    "https://8.8.8.8/events",
		"events": []string{"finding.published"},
	}, func(r *http.Request) {
		r.Header.Set("Origin", testOrigin)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-DingoDocs-Action", "1")
		r.AddCookie(impCookie)
	})
	if !strings.Contains(strings.ToLower(resWH.body), "stop impersonating") || strings.Contains(resWH.body, "whsec_") {
		t.Fatalf("HTTP create-webhook during impersonation should refuse and omit secret, got status=%d body=%s", resWH.status, resWH.body)
	}

	// Create a normal webhook first, then confirm RotateWebhookSecret is refused while impersonating.
	createdWH, err := f.svc.CreateWebhook(ctx, f.actor(), WebhookInput{Name: "Normal Hook", URL: "https://8.8.8.8/normal", Events: []string{"finding.published"}})
	if err != nil {
		t.Fatalf("normal CreateWebhook failed: %v", err)
	}
	if _, err := f.svc.RotateWebhookSecret(ctx, impActor, createdWH.ID); err == nil {
		t.Fatal("RotateWebhookSecret allowed rotation while actor.ImpersonatedBy was set")
	} else if ae := apiErr(err); ae == nil || ae.Status != 403 || !strings.Contains(strings.ToLower(ae.Message), "stop impersonating") {
		t.Fatalf("RotateWebhookSecret err = %v, want 403 with stop impersonating guidance", err)
	}
	if _, err := f.svc.RotateWebhookSecret(impCtx, f.actor(), createdWH.ID); err == nil {
		t.Fatal("RotateWebhookSecret allowed rotation while audit impersonation context was set")
	}
	resRot := do(h, "POST", "/api/app/integrationsops/rotate-webhook", map[string]any{
		"webhookId": createdWH.ID,
	}, func(r *http.Request) {
		r.Header.Set("Origin", testOrigin)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-DingoDocs-Action", "1")
		r.AddCookie(impCookie)
	})
	if !strings.Contains(strings.ToLower(resRot.body), "stop impersonating") || strings.Contains(resRot.body, "whsec_") {
		t.Fatalf("HTTP rotate-webhook during impersonation should refuse and omit secret, got status=%d body=%s", resRot.status, resRot.body)
	}

	var keys int
	if err := f.pool.QueryRow(ctx, `select count(*) from api_keys where organisation_id = $1 and name in ('Impersonated PAT', 'Impersonated Service Key')`, f.org).Scan(&keys); err != nil {
		t.Fatal(err)
	}
	if keys != 0 {
		t.Fatalf("found %d api_keys created during impersonation, want 0", keys)
	}

	// HTTP-200 useActionState refusals (create-api-key, create-webhook, rotate-webhook)
	// must record access.refused with impersonation attribution.
	var stateRefusals int
	if err := f.pool.QueryRow(ctx, `select count(*) from audit_events
where organisation_id = $1 and actor_id = $2 and action = 'access.refused'
  and metadata->>'impersonatedBy' = $2::text and metadata->>'impersonatedUserId' = $3::text
  and (metadata->>'status')::int = 403`,
		f.org, adminID, f.owner).Scan(&stateRefusals); err != nil {
		t.Fatal(err)
	}
	if stateRefusals < 4 {
		t.Fatalf("integrationsops useActionState impersonation access.refused count = %d, want >= 4", stateRefusals)
	}

	// Non-regression: normal non-impersonated owner can still create a personal API key.
	cred, err := f.svc.CreateAPICredential(ctx, f.actor(), CredentialInput{
		Name:      "Normal PAT",
		Kind:      "personal",
		Scopes:    []string{"findings:read"},
		ExpiresAt: expires,
	})
	if err != nil {
		t.Fatalf("normal personal key creation failed: %v", err)
	}
	if cred.Plaintext == "" || cred.ID == "" {
		t.Fatalf("unexpected credential result: %+v", cred)
	}
	_ = authz.Actor{}
}
