package integrationsops

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"dingodocs/internal/app"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/authz"
	"dingodocs/internal/httpx"
	"dingodocs/internal/jobs"
)

const testOrigin = "http://localhost:3000"

// handler mounts this domain exactly like server.New does (request id,
// session cache, App = Root + SameOrigin).
func (f *fixture) handler() http.Handler {
	f.deps.Sessions = &session.Store{DB: f.deps.DB, Secret: f.deps.Config.AuthSecret, Names: session.Names(false)}
	f.deps.Auth.Sessions = f.deps.Sessions
	root := chi.NewRouter()
	root.Use(httpx.RequestIDMiddleware, authz.CacheMiddleware)
	if err := Register(app.Router{Root: root, App: root.With(httpx.SameOrigin([]string{testOrigin}))}, f.deps); err != nil {
		f.t.Fatal(err)
	}
	// Register binds the package state to f.deps; reuse the fixture's stubs.
	st := getState(f.deps)
	st.service.Lookup, st.service.HTTPClient = f.svc.Lookup, f.svc.HTTPClient
	f.svc = st.service
	return root
}

func (f *fixture) sessionCookie(userID string) *http.Cookie {
	s, err := f.deps.Sessions.Create(context.Background(), userID, "", "", false)
	if err != nil {
		f.t.Fatal(err)
	}
	return &http.Cookie{Name: f.deps.Sessions.Names.SessionToken, Value: session.SignCookieValue(s.Token, f.deps.Config.AuthSecret)}
}

type response struct {
	status int
	header http.Header
	body   string
}

func (r response) json(t *testing.T) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal([]byte(r.body), &out); err != nil {
		t.Fatalf("body %q: %v", r.body, err)
	}
	return out
}

func do(h http.Handler, method, path string, body any, mutate func(*http.Request)) response {
	var reader io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		reader = bytes.NewReader(raw)
	}
	r := httptest.NewRequest(method, path, reader)
	if mutate != nil {
		mutate(r)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return response{w.Code, w.Header(), w.Body.String()}
}

func bearer(token string) func(*http.Request) {
	return func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("x-request-id", "req-1")
	}
}

func browser(c *http.Cookie) func(*http.Request) {
	return func(r *http.Request) {
		r.AddCookie(c)
		r.Header.Set("Origin", testOrigin)
		r.Header.Set(httpx.ActionHeader, "1")
		r.Header.Set("Content-Type", "application/json")
	}
}

func (f *fixture) key(kind string, scopes ...string) string {
	in := CredentialInput{Name: "HTTP " + kind, Kind: kind, Scopes: scopes, ExpiresAt: time.Now().Add(time.Hour)}
	if kind == "service" {
		in.ServiceAccountName = "svc-" + uuid.NewString()[:8]
	}
	c, err := f.svc.CreateAPICredential(context.Background(), f.actor(), in)
	if err != nil {
		f.t.Fatal(err)
	}
	return c.Plaintext
}

var keyOrder = regexp.MustCompile(`"(\w+)":`)

func keys(s string) string {
	var out []string
	for _, m := range keyOrder.FindAllStringSubmatch(s, -1) {
		out = append(out, m[1])
	}
	return strings.Join(out, ",")
}

func TestV1WebhooksRoutes(t *testing.T) {
	f := newFixture(t, nil)
	f.stubServer(nil)
	h := f.handler()
	token := f.key("personal", "webhooks:manage")

	// 401 without credentials (no session) with the envelope.
	if r := do(h, "GET", "/api/v1/webhooks", nil, nil); r.status != 401 || r.json(t)["error"].(map[string]any)["code"] != "authentication_required" {
		t.Fatalf("anonymous %d %s", r.status, r.body)
	}
	// 403 insufficient scope.
	other := f.key("personal", "clients:read")
	if r := do(h, "GET", "/api/v1/webhooks", nil, bearer(other)); r.status != 403 || !strings.Contains(r.body, "insufficient_scope") {
		t.Fatalf("scope %d %s", r.status, r.body)
	}
	// Service keys are denied (integration:configure is human-only).
	svc := f.key("service", "webhooks:manage")
	if r := do(h, "GET", "/api/v1/webhooks", nil, bearer(svc)); r.status != 403 || !strings.Contains(r.body, "service_account_forbidden") {
		t.Fatalf("service %d %s", r.status, r.body)
	}
	// Validation.
	r := do(h, "POST", "/api/v1/webhooks", map[string]any{"name": "x", "url": "https://8.8.8.8/h", "events": []string{"a"}}, bearer(token))
	if r.status != 400 || !strings.Contains(r.body, `"validation_error"`) || !strings.Contains(r.body, `"path":["name"]`) {
		t.Fatalf("validation %d %s", r.status, r.body)
	}
	if r := do(h, "POST", "/api/v1/webhooks", nil, bearer(token)); r.status != 400 || !strings.Contains(r.body, "invalid_json") {
		t.Fatalf("empty body %d %s", r.status, r.body)
	}
	// Create: 201 {data:{id,secret},requestId}.
	r = do(h, "POST", "/api/v1/webhooks", map[string]any{"name": " Hook ", "url": "https://8.8.8.8/h", "events": []string{"finding.published", "finding.published"}}, bearer(token))
	if r.status != 201 || keys(r.body) != "data,id,secret,requestId" {
		t.Fatalf("create %d %s", r.status, r.body)
	}
	created := r.json(t)["data"].(map[string]any)
	if !strings.HasPrefix(created["secret"].(string), "whsec_") || r.json(t)["requestId"] != "req-1" {
		t.Fatalf("create body %s", r.body)
	}
	// Private destination refused, with the reason.
	if r := do(h, "POST", "/api/v1/webhooks", map[string]any{"name": "Hook", "url": "https://10.0.0.1/h", "events": []string{"a"}}, bearer(token)); r.status != 422 || !strings.Contains(r.body, "action_failed") {
		t.Fatalf("private %d %s", r.status, r.body)
	}
	// List: key order mirrors the drizzle select.
	r = do(h, "GET", "/api/v1/webhooks", nil, bearer(token))
	if r.status != 200 || keys(r.body) != "data,id,name,url,events,enabled,secretVersion,createdAt,rotatedAt,requestId" {
		t.Fatalf("list %d %s", r.status, r.body)
	}
	if !strings.Contains(r.body, `"name":"Hook"`) || !strings.Contains(r.body, `"events":["finding.published"]`) || !strings.Contains(r.body, `"rotatedAt":null`) {
		t.Fatalf("list body %s", r.body)
	}
	// Rotate.
	id := created["id"].(string)
	if r := do(h, "POST", "/api/v1/webhooks/not-a-uuid/rotate", nil, bearer(token)); r.status != 400 {
		t.Fatalf("bad id %d", r.status)
	}
	r = do(h, "POST", "/api/v1/webhooks/"+id+"/rotate", nil, bearer(token))
	if r.status != 200 || keys(r.body) != "data,id,secret,requestId" || r.json(t)["data"].(map[string]any)["secret"] == created["secret"] {
		t.Fatalf("rotate %d %s", r.status, r.body)
	}
	if r := do(h, "POST", "/api/v1/webhooks/"+uuid.NewString()+"/rotate", nil, bearer(token)); r.status != 404 || !strings.Contains(r.body, `"not_found"`) {
		t.Fatalf("rotate missing %d %s", r.status, r.body)
	}
	// requestId is null when the caller sent none (raw header echo).
	r = do(h, "GET", "/api/v1/webhooks", nil, func(req *http.Request) { req.Header.Set("Authorization", "Bearer "+token) })
	if !strings.HasSuffix(strings.TrimSpace(r.body), `"requestId":null}`) {
		t.Fatalf("requestId %s", r.body)
	}
}

func TestV1NotificationChannelRoutes(t *testing.T) {
	f := newFixture(t, nil)
	f.stubServer(nil)
	h := f.handler()
	token := f.key("personal", "notifications:manage")
	r := do(h, "POST", "/api/v1/notification-channels", map[string]any{"name": "Inbox", "provider": "in_app"}, bearer(token))
	if r.status != 400 || !strings.Contains(r.body, "in_app channels require userId") {
		t.Fatalf("superRefine %d %s", r.status, r.body)
	}
	r = do(h, "POST", "/api/v1/notification-channels", map[string]any{"name": "Mail", "provider": "smtp"}, bearer(token))
	if r.status != 400 || !strings.Contains(r.body, "smtp channels require to") {
		t.Fatalf("smtp %d %s", r.status, r.body)
	}
	r = do(h, "POST", "/api/v1/notification-channels", map[string]any{"name": "Pigeon", "provider": "pigeon"}, bearer(token))
	if r.status != 400 || !strings.Contains(r.body, `"path":["provider"]`) {
		t.Fatalf("enum %d %s", r.status, r.body)
	}
	r = do(h, "POST", "/api/v1/notification-channels", map[string]any{"name": "Slack", "provider": "slack", "url": "https://8.8.8.8/s"}, bearer(token))
	if r.status != 201 || keys(r.body) != "data,id,requestId" {
		t.Fatalf("create %d %s", r.status, r.body)
	}
	r = do(h, "POST", "/api/v1/notification-channels", map[string]any{"name": "Inbox", "provider": "in_app", "userId": f.owner}, bearer(token))
	if r.status != 201 {
		t.Fatalf("in_app %d %s", r.status, r.body)
	}
	r = do(h, "GET", "/api/v1/notification-channels", nil, bearer(token))
	if r.status != 200 || !strings.HasPrefix(keys(r.body), "data,id,name,provider,enabled,createdAt,id,") {
		t.Fatalf("list %d %s", r.status, r.body)
	}
	// Newest first.
	if !strings.Contains(r.body, `"name":"Inbox"`) || strings.Index(r.body, "Inbox") > strings.Index(r.body, "Slack") {
		t.Fatalf("order %s", r.body)
	}
	var decoded map[string]any
	json.Unmarshal([]byte(r.body), &decoded)
	if len(decoded["data"].([]any)) != 2 {
		t.Fatal("list length")
	}
}

func TestIntegrationsActionsAndPageData(t *testing.T) {
	f := newFixture(t, nil)
	f.stubServer(nil)
	h := f.handler()
	cookie := f.sessionCookie(f.owner)
	b := browser(cookie)

	// CSRF: missing action header -> 403.
	if r := do(h, "POST", "/api/app/integrationsops/create-api-key", map[string]any{}, func(r *http.Request) { r.AddCookie(cookie) }); r.status != 403 {
		t.Fatalf("csrf %d %s", r.status, r.body)
	}
	// Validation failures come back as {ok:true,data:{error}} (useActionState).
	r := do(h, "POST", "/api/app/integrationsops/create-api-key", map[string]any{"kind": "personal", "name": "Browser API", "scopes": []string{}}, b)
	if r.status != 200 || r.json(t)["data"].(map[string]any)["error"] != "Too small: expected array to have >=1 items" || keys(r.body) != "ok,data,error" {
		t.Fatalf("scopes %d %s", r.status, r.body)
	}
	r = do(h, "POST", "/api/app/integrationsops/create-api-key", map[string]any{"kind": "service", "name": "Svc key", "scopes": "clients:read"}, b)
	if !strings.Contains(r.body, "Invalid input: expected string, received null") {
		t.Fatalf("service name %s", r.body)
	}
	// A single checkbox arrives as a string (formObject); it is one scope.
	r = do(h, "POST", "/api/app/integrationsops/create-api-key", map[string]any{"kind": "personal", "name": "Browser API", "scopes": "clients:read", "expiresAt": ""}, b)
	state := r.json(t)["data"].(map[string]any)
	token, _ := state["secret"].(string)
	if r.status != 200 || !strings.HasPrefix(token, "dd_pat_") || state["message"] != "Copy this API key now. It cannot be shown again." {
		t.Fatalf("create %d %s", r.status, r.body)
	}
	// The token works for the scope and nothing else.
	actor, err := authz.AuthenticateAPIKey(context.Background(), f.deps.DB, bearerRequest(token), "clients:read")
	if err != nil || actor.UserID != f.owner {
		t.Fatalf("token %v", err)
	}
	// Page data lists it.
	r = do(h, "GET", "/api/app/integrationsops/integrations", nil, b)
	if r.status != 200 || !strings.Contains(r.body, `"name":"Browser API"`) || !strings.Contains(r.body, `"aiConfirmation"`) {
		t.Fatalf("page %d %s", r.status, r.body)
	}
	page := r.json(t)
	keyID := page["keys"].([]any)[0].(map[string]any)["id"].(string)
	// Revoke (plain action).
	if r := do(h, "POST", "/api/app/integrationsops/revoke-api-key", map[string]any{"apiKeyId": keyID}, b); r.status != 200 || r.body != `{"ok":true}`+"\n" {
		t.Fatalf("revoke %d %s", r.status, r.body)
	}
	if r := do(h, "POST", "/api/app/integrationsops/revoke-api-key", map[string]any{"apiKeyId": keyID}, b); r.status != 422 || !strings.Contains(r.body, "Active API key was not found") {
		t.Fatalf("revoke twice %d %s", r.status, r.body)
	}
	// Webhook + rotate + channel + AI config actions.
	r = do(h, "POST", "/api/app/integrationsops/create-webhook", map[string]any{"name": "Hook", "url": "https://8.8.8.8/h", "events": "*"}, b)
	if !strings.Contains(r.body, `"message":"Copy the signing secret now."`) || !strings.Contains(r.body, `"secret":"whsec_`) {
		t.Fatalf("webhook %s", r.body)
	}
	r = do(h, "POST", "/api/app/integrationsops/create-webhook", map[string]any{"name": "Hook", "url": "http://localhost/h", "events": "*"}, b)
	if !strings.Contains(r.body, `"error":"URL cannot target a private network"`) {
		t.Fatalf("webhook private %s", r.body)
	}
	page = do(h, "GET", "/api/app/integrationsops/integrations", nil, b).json(t)
	hookID := page["hooks"].([]any)[0].(map[string]any)["id"].(string)
	r = do(h, "POST", "/api/app/integrationsops/rotate-webhook", map[string]any{"webhookId": hookID}, b)
	if !strings.Contains(r.body, "The previous secret remains valid for 24 hours.") {
		t.Fatalf("rotate %s", r.body)
	}
	r = do(h, "POST", "/api/app/integrationsops/create-notification-channel", map[string]any{"name": "Team inbox", "provider": "in_app", "url": "", "to": "", "userId": f.owner}, b)
	if r.body != `{"ok":true,"data":{"message":"Notification channel created."}}`+"\n" {
		t.Fatalf("channel %s", r.body)
	}
	r = do(h, "POST", "/api/app/integrationsops/configure-ai", map[string]any{"provider": "ollama", "model": "llama3", "baseUrl": "", "apiKey": "", "enabled": "on"}, b)
	if !strings.Contains(r.body, "AI provider configuration saved.") {
		t.Fatalf("ai %s", r.body)
	}
	r = do(h, "POST", "/api/app/integrationsops/request-ai-draft", map[string]any{"purpose": "wording", "prompt": "Rewrite the remediation.", "confirmation": AIConfirmation}, b)
	if !strings.Contains(r.body, `"error":"AI features are disabled at the deployment level"`) {
		t.Fatalf("draft %s", r.body)
	}
	page = do(h, "GET", "/api/app/integrationsops/integrations", nil, b).json(t)
	if ai := page["ai"].(map[string]any); ai["provider"] != "ollama" || ai["enabled"] != true || ai["baseUrl"] != "http://127.0.0.1:11434" || ai["hasApiKey"] != false || len(page["channels"].([]any)) != 1 {
		t.Fatalf("page after actions %v", page)
	}
	// Configuring a cloud provider with an API key exposes baseUrl and hasApiKey (never the raw key).
	r = do(h, "POST", "/api/app/integrationsops/configure-ai", map[string]any{"provider": "openai", "model": "gpt-4.1-mini", "baseUrl": "https://8.8.8.8/v1", "apiKey": "sk-test-1234", "enabled": "on"}, b)
	if !strings.Contains(r.body, "AI provider configuration saved.") {
		t.Fatalf("openai ai %s", r.body)
	}
	page = do(h, "GET", "/api/app/integrationsops/integrations", nil, b).json(t)
	if ai := page["ai"].(map[string]any); ai["provider"] != "openai" || ai["model"] != "gpt-4.1-mini" || ai["baseUrl"] != "https://8.8.8.8/v1" || ai["hasApiKey"] != true || ai["enabled"] != true {
		t.Fatalf("page after openai config %v", page["ai"])
	}
	// Permission: a consultant cannot open the page or run actions.
	consultant := f.user()
	f.member(f.org, consultant, "consultant")
	cc := f.sessionCookie(consultant)
	if r := do(h, "GET", "/api/app/integrationsops/integrations", nil, browser(cc)); r.status != 403 || !strings.Contains(r.body, "permission_denied") {
		t.Fatalf("consultant page %d %s", r.status, r.body)
	}
	r = do(h, "POST", "/api/app/integrationsops/create-webhook", map[string]any{"name": "Hook", "url": "https://8.8.8.8/h", "events": "*"}, browser(cc))
	if !strings.Contains(r.body, `"error":"Permission denied for integration:configure`) {
		t.Fatalf("consultant action %s", r.body)
	}
	tooManyEvents := make([]string, 51)
	for i := range tooManyEvents {
		tooManyEvents[i] = "finding.published"
	}
	r = do(h, "POST", "/api/app/integrationsops/create-webhook", map[string]any{"name": "Hook", "url": "https://8.8.8.8/h", "events": tooManyEvents}, b)
	if got := r.json(t)["data"].(map[string]any)["error"]; got != "Too big: expected array to have <=50 items" {
		t.Fatalf("webhook event cap %d %s", r.status, r.body)
	}
	// Signed out: 401 envelope so the SPA guard redirects.
	if r := do(h, "POST", "/api/app/integrationsops/create-webhook", map[string]any{}, func(r *http.Request) {
		r.Header.Set("Origin", testOrigin)
		r.Header.Set(httpx.ActionHeader, "1")
	}); r.status != 401 {
		t.Fatalf("anonymous action %d %s", r.status, r.body)
	}
}

func TestWebhookAndChannelLifecycleActions(t *testing.T) {
	f := newFixture(t, nil)
	f.stubServer(nil)
	h := f.handler()
	cookie := f.sessionCookie(f.owner)
	b := browser(cookie)

	// Create a webhook and a notification channel.
	if r := do(h, "POST", "/api/app/integrationsops/create-webhook", map[string]any{"name": "SIEM relay", "url": "https://8.8.8.8/siem", "events": "*"}, b); r.status != 200 || !strings.Contains(r.body, "whsec_") {
		t.Fatalf("create webhook %d %s", r.status, r.body)
	}
	if r := do(h, "POST", "/api/app/integrationsops/create-notification-channel", map[string]any{"name": "Ops inbox", "provider": "in_app", "userId": f.owner}, b); r.status != 200 || !strings.Contains(r.body, "Notification channel created.") {
		t.Fatalf("create channel %d %s", r.status, r.body)
	}
	page := do(h, "GET", "/api/app/integrationsops/integrations", nil, b).json(t)
	hook := page["hooks"].([]any)[0].(map[string]any)
	hookID := hook["id"].(string)
	if hook["enabled"] != true {
		t.Fatalf("expected webhook enabled=true, got %v", hook["enabled"])
	}
	channel := page["channels"].([]any)[0].(map[string]any)
	channelID := channel["id"].(string)
	if channel["enabled"] != true {
		t.Fatalf("expected channel enabled=true, got %v", channel["enabled"])
	}

	// Pause webhook: reflected on page data and skips event enqueue.
	if r := do(h, "POST", "/api/app/integrationsops/toggle-webhook", map[string]any{"webhookId": hookID, "enabled": false}, b); r.status != 200 || r.body != `{"ok":true}`+"\n" {
		t.Fatalf("pause webhook %d %s", r.status, r.body)
	}
	page = do(h, "GET", "/api/app/integrationsops/integrations", nil, b).json(t)
	if page["hooks"].([]any)[0].(map[string]any)["enabled"] != false {
		t.Fatalf("expected webhook enabled=false, got %v", page["hooks"])
	}
	pausedEnqueue, err := f.svc.EnqueueWebhookEvent(context.Background(), f.org, "finding.published", map[string]any{"id": "1"})
	if err != nil || pausedEnqueue.Deliveries != 0 {
		t.Fatalf("paused webhook should skip enqueue, got %+v err=%v", pausedEnqueue, err)
	}

	// Resume webhook: events enqueue again, and record a failed delivery to test cascade cleanup.
	if r := do(h, "POST", "/api/app/integrationsops/toggle-webhook", map[string]any{"webhookId": hookID, "enabled": true}, b); r.status != 200 {
		t.Fatalf("resume webhook %d %s", r.status, r.body)
	}
	resumedEnqueue, err := f.svc.EnqueueWebhookEvent(context.Background(), f.org, "finding.published", map[string]any{"id": "2"})
	if err != nil || resumedEnqueue.Deliveries != 1 {
		t.Fatalf("resumed webhook should enqueue 1 delivery, got %+v err=%v", resumedEnqueue, err)
	}
	if _, err := f.deps.DB.Pool.Exec(context.Background(), `update webhook_deliveries set status = 'failed', last_error = 'timeout' where webhook_id = $1`, hookID); err != nil {
		t.Fatalf("mark delivery failed: %v", err)
	}
	page = do(h, "GET", "/api/app/integrationsops/integrations", nil, b).json(t)
	if len(page["failures"].([]any)) != 1 {
		t.Fatalf("expected 1 failure before delete, got %v", page["failures"])
	}

	// Validation & permission checks.
	if r := do(h, "POST", "/api/app/integrationsops/toggle-webhook", map[string]any{"webhookId": hookID, "enabled": "maybe"}, b); r.status != 400 {
		t.Fatalf("invalid enabled %d %s", r.status, r.body)
	}
	consultant := f.user()
	f.member(f.org, consultant, "consultant")
	cb := browser(f.sessionCookie(consultant))
	for _, ep := range []struct {
		path string
		body map[string]any
	}{
		{"/api/app/integrationsops/toggle-webhook", map[string]any{"webhookId": hookID, "enabled": false}},
		{"/api/app/integrationsops/delete-webhook", map[string]any{"webhookId": hookID}},
		{"/api/app/integrationsops/toggle-notification-channel", map[string]any{"channelId": channelID, "enabled": false}},
		{"/api/app/integrationsops/delete-notification-channel", map[string]any{"channelId": channelID}},
	} {
		if r := do(h, "POST", ep.path, ep.body, cb); r.status != 403 {
			t.Fatalf("consultant %s expected 403, got %d %s", ep.path, r.status, r.body)
		}
	}

	// Cross-tenant isolation: another org owner cannot toggle or delete this org's webhook or channel.
	_, otherOwner := f.organisation("organisation_owner")
	ob := browser(f.sessionCookie(otherOwner))
	if r := do(h, "POST", "/api/app/integrationsops/toggle-webhook", map[string]any{"webhookId": hookID, "enabled": false}, ob); r.status != 404 {
		t.Fatalf("cross-tenant toggle webhook %d %s", r.status, r.body)
	}
	if r := do(h, "POST", "/api/app/integrationsops/delete-webhook", map[string]any{"webhookId": hookID}, ob); r.status != 404 {
		t.Fatalf("cross-tenant delete webhook %d %s", r.status, r.body)
	}
	if r := do(h, "POST", "/api/app/integrationsops/toggle-notification-channel", map[string]any{"channelId": channelID, "enabled": false}, ob); r.status != 404 {
		t.Fatalf("cross-tenant toggle channel %d %s", r.status, r.body)
	}
	if r := do(h, "POST", "/api/app/integrationsops/delete-notification-channel", map[string]any{"channelId": channelID}, ob); r.status != 404 {
		t.Fatalf("cross-tenant delete channel %d %s", r.status, r.body)
	}

	// Delete webhook: removes hook and cascades stale failures; second delete is 404.
	if r := do(h, "POST", "/api/app/integrationsops/delete-webhook", map[string]any{"webhookId": hookID}, b); r.status != 200 || r.body != `{"ok":true}`+"\n" {
		t.Fatalf("delete webhook %d %s", r.status, r.body)
	}
	if r := do(h, "POST", "/api/app/integrationsops/delete-webhook", map[string]any{"webhookId": hookID}, b); r.status != 404 {
		t.Fatalf("delete webhook twice %d %s", r.status, r.body)
	}
	page = do(h, "GET", "/api/app/integrationsops/integrations", nil, b).json(t)
	if len(page["hooks"].([]any)) != 0 || len(page["failures"].([]any)) != 0 {
		t.Fatalf("expected hooks and failures cleared, got hooks=%v failures=%v", page["hooks"], page["failures"])
	}

	// Pause, resume, and delete notification channel.
	if r := do(h, "POST", "/api/app/integrationsops/toggle-notification-channel", map[string]any{"channelId": channelID, "enabled": false}, b); r.status != 200 {
		t.Fatalf("pause channel %d %s", r.status, r.body)
	}
	page = do(h, "GET", "/api/app/integrationsops/integrations", nil, b).json(t)
	if page["channels"].([]any)[0].(map[string]any)["enabled"] != false {
		t.Fatalf("expected channel enabled=false, got %v", page["channels"])
	}
	if _, err := f.svc.QueueNotification(context.Background(), f.org, channelID, NotificationMessage{EventType: "finding.published", Title: "Finding published"}); err == nil {
		t.Fatal("expected paused notification channel to refuse QueueNotification")
	}
	if r := do(h, "POST", "/api/app/integrationsops/toggle-notification-channel", map[string]any{"channelId": channelID, "enabled": true}, b); r.status != 200 {
		t.Fatalf("resume channel %d %s", r.status, r.body)
	}
	if _, err := f.svc.QueueNotification(context.Background(), f.org, channelID, NotificationMessage{EventType: "finding.published", Title: "Finding published"}); err != nil {
		t.Fatalf("resumed notification channel should queue: %v", err)
	}
	if r := do(h, "POST", "/api/app/integrationsops/delete-notification-channel", map[string]any{"channelId": channelID}, b); r.status != 200 || r.body != `{"ok":true}`+"\n" {
		t.Fatalf("delete channel %d %s", r.status, r.body)
	}
	if r := do(h, "POST", "/api/app/integrationsops/delete-notification-channel", map[string]any{"channelId": channelID}, b); r.status != 404 {
		t.Fatalf("delete channel twice %d %s", r.status, r.body)
	}
	page = do(h, "GET", "/api/app/integrationsops/integrations", nil, b).json(t)
	if len(page["channels"].([]any)) != 0 {
		t.Fatalf("expected channels empty, got %v", page["channels"])
	}

	// Verify audit trail captured lifecycle actions without leaking secrets.
	var auditCount int
	if err := f.deps.DB.Pool.QueryRow(context.Background(), `select count(*) from audit_events
where organisation_id = $1 and action in ('webhook.updated', 'webhook.deleted', 'notification_channel.updated', 'notification_channel.deleted')`, f.org).Scan(&auditCount); err != nil {
		t.Fatalf("count audit events: %v", err)
	}
	if auditCount != 6 {
		t.Fatalf("expected 6 lifecycle audit entries, got %d", auditCount)
	}
}

func TestInternalJobRoutes(t *testing.T) {
	f := newFixture(t, nil)
	h := f.handler()
	token := jobs.InternalJobToken(f.deps.Config.AuthSecret)
	auth := func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token) }
	if r := do(h, "POST", "/api/internal/jobs/run", map[string]any{}, nil); r.status != 401 || r.body != `{"error":"Unauthorized"}`+"\n" {
		t.Fatalf("unauth %d %s", r.status, r.body)
	}
	if r := do(h, "POST", "/api/internal/jobs/run", map[string]any{"id": "x"}, auth); r.status != 400 || r.body != `{"error":"Invalid job"}`+"\n" {
		t.Fatalf("invalid %d %s", r.status, r.body)
	}
	job := map[string]any{"id": uuid.NewString(), "type": "health.noop", "payload": map[string]any{}, "attempt": 1}
	if r := do(h, "POST", "/api/internal/jobs/run", job, auth); r.status != 204 {
		t.Fatalf("noop %d %s", r.status, r.body)
	}
	job["type"] = "unknown.type"
	if r := do(h, "POST", "/api/internal/jobs/run", job, auth); r.status != 500 || !strings.Contains(r.body, "No handler registered for job type unknown.type") {
		t.Fatalf("unknown %d %s", r.status, r.body)
	}
	// start: route.go's body and callback-origin contract.
	raw := func(body string) func(*http.Request) {
		return func(r *http.Request) {
			auth(r)
			r.Body = io.NopCloser(strings.NewReader(body))
		}
	}
	if r := do(h, "POST", "/api/internal/jobs/start", nil, nil); r.status != 401 || r.body != `{"error":"Unauthorized"}`+"\n" {
		t.Fatalf("start unauth %d %s", r.status, r.body)
	}
	if r := do(h, "POST", "/api/internal/jobs/start", nil, raw("not json")); r.status != 400 || r.body != `{"error":"Invalid request body"}`+"\n" {
		t.Fatalf("start body %d %s", r.status, r.body)
	}
	for _, origin := range []string{"", "https://evil.example", "http://127.0.0.1:3000/path", "http://u:p@127.0.0.1:3000", "ftp://127.0.0.1"} {
		if r := do(h, "POST", "/api/internal/jobs/start", map[string]any{"callbackOrigin": origin}, auth); r.status != 400 ||
			r.body != `{"error":"Callback origin must be loopback or INTERNAL_APP_ORIGIN"}`+"\n" {
			t.Fatalf("start origin %q: %d %s", origin, r.status, r.body)
		}
	}
	// No dispatcher yet (this test never called Start, as with
	// JOB_RUNTIME=disabled): the first call starts it, the next reports it.
	first := do(h, "POST", "/api/internal/jobs/start", map[string]any{"callbackOrigin": "http://127.0.0.1:3000"}, auth)
	second := do(h, "POST", "/api/internal/jobs/start", map[string]any{"callbackOrigin": "http://localhost:3000/"}, auth)
	t.Cleanup(func() {
		if rt, _ := getState(f.deps).ensureRuntime(f.deps); rt != nil {
			rt.Stop(5 * time.Second)
		}
	})
	if first.status != 200 || first.header.Get("Cache-Control") != "no-store" || first.json(t)["started"] != true || first.json(t)["running"] != true {
		t.Fatalf("start first %d %s", first.status, first.body)
	}
	if second.status != 200 || second.json(t)["started"] != false || second.json(t)["since"] != first.json(t)["since"] {
		t.Fatalf("start second %d %s", second.status, second.body)
	}
	f.setEnv("INTERNAL_APP_ORIGIN", "https://app.internal.example/")
	if r := do(h, "POST", "/api/internal/jobs/start", map[string]any{"callbackOrigin": "http://127.0.0.1:3000"}, auth); r.status != 400 {
		t.Fatalf("configured origin must be exact: %d %s", r.status, r.body)
	}
	if r := do(h, "POST", "/api/internal/jobs/start", map[string]any{"callbackOrigin": "https://app.internal.example"}, auth); r.status != 200 {
		t.Fatalf("configured origin %d %s", r.status, r.body)
	}
}
