package audit

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
)

// Impersonation identifies an active platform-administrator impersonation
// session so audit writers record both the administrator who acted and the
// account they acted as.
type Impersonation struct {
	ImpersonatedBy     string
	ImpersonatedUserID string
}

// APIKeyAttribution identifies an API key (personal or service account) used
// to authenticate a request so audit writers record key and service account
// metadata beside actor_id.
type APIKeyAttribution struct {
	APIKeyID           string
	APIKeyKind         string
	APIKeyPrefix       string
	ServiceAccountID   string
	ServiceAccountName string
}

// Principal identifies the authenticated caller for refusal auditing.
type Principal struct {
	OrganisationID   string
	ActorID          string
	ServiceAccountID string
}

type requestContextHolder struct {
	mu             sync.RWMutex
	meta           RequestMeta
	imp            Impersonation
	apiKey         APIKeyAttribution
	principal      Principal
	refusalAudited bool
}

type requestContextKey struct{}

// EnsureContext attaches a per-request audit context holder to ctx if one is
// not already present.
func EnsureContext(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, ok := ctx.Value(requestContextKey{}).(*requestContextHolder); ok {
		return ctx
	}
	return context.WithValue(ctx, requestContextKey{}, &requestContextHolder{})
}

func holderFrom(ctx context.Context) *requestContextHolder {
	if ctx == nil {
		return nil
	}
	h, _ := ctx.Value(requestContextKey{}).(*requestContextHolder)
	return h
}

// ContextMiddleware installs a per-request audit context holder populated with
// the request's IP address, User-Agent and Request-ID so downstream audit
// writes automatically inherit request metadata, impersonation, API key
// attribution and refusal tracking.
func ContextMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := EnsureContext(r.Context())
		SetRequestMeta(ctx, MetaFrom(r))
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// WithRequestMeta returns a child context carrying request metadata for direct
// service calls and tests.
func WithRequestMeta(ctx context.Context, meta RequestMeta) context.Context {
	h := cloneHolder(holderFrom(ctx))
	h.meta = meta
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, requestContextKey{}, h)
}

// SetRequestMeta stores request metadata into the per-request holder.
func SetRequestMeta(ctx context.Context, meta RequestMeta) {
	h := holderFrom(ctx)
	if h == nil {
		return
	}
	h.mu.Lock()
	h.meta = meta
	h.mu.Unlock()
}

// MetaFromContext reads any request metadata stored on ctx.
func MetaFromContext(ctx context.Context) RequestMeta {
	h := holderFrom(ctx)
	if h == nil {
		return RequestMeta{}
	}
	h.mu.RLock()
	meta := h.meta
	h.mu.RUnlock()
	return meta
}

func cloneHolder(src *requestContextHolder) *requestContextHolder {
	if src == nil {
		return &requestContextHolder{}
	}
	src.mu.RLock()
	defer src.mu.RUnlock()
	return &requestContextHolder{
		meta:           src.meta,
		imp:            src.imp,
		apiKey:         src.apiKey,
		principal:      src.principal,
		refusalAudited: src.refusalAudited,
	}
}

// WithImpersonation returns a child context carrying impersonation attribution
// for direct service calls and tests.
func WithImpersonation(ctx context.Context, imp Impersonation) context.Context {
	if imp.ImpersonatedBy == "" || imp.ImpersonatedUserID == "" {
		return ctx
	}
	h := cloneHolder(holderFrom(ctx))
	h.imp = imp
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, requestContextKey{}, h)
}

// WithoutImpersonation returns a child context with impersonation attribution
// cleared while preserving request metadata and API key attribution. Use only
// when impersonation metadata has already been captured and the acting user no
// longer exists in users (for example async retention cleanup after account
// removal).
func WithoutImpersonation(ctx context.Context) context.Context {
	h := cloneHolder(holderFrom(ctx))
	h.imp = Impersonation{}
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, requestContextKey{}, h)
}

// SetImpersonation stores impersonation attribution into the holder attached
// by ContextMiddleware / EnsureContext.
func SetImpersonation(ctx context.Context, imp Impersonation) {
	if imp.ImpersonatedBy == "" || imp.ImpersonatedUserID == "" {
		return
	}
	if h := holderFrom(ctx); h != nil {
		h.mu.Lock()
		h.imp = imp
		h.mu.Unlock()
	}
}

// ImpersonationFrom reads any active impersonation attribution from ctx.
func ImpersonationFrom(ctx context.Context) (Impersonation, bool) {
	h := holderFrom(ctx)
	if h == nil {
		return Impersonation{}, false
	}
	h.mu.RLock()
	imp := h.imp
	h.mu.RUnlock()
	if imp.ImpersonatedBy == "" || imp.ImpersonatedUserID == "" {
		return Impersonation{}, false
	}
	return imp, true
}

// IsImpersonating reports whether ctx carries an active impersonation session.
func IsImpersonating(ctx context.Context) bool {
	_, ok := ImpersonationFrom(ctx)
	return ok
}

// ImpersonationRefusalMessage returns the standard user-facing refusal message
// for actions that are disallowed during an impersonation session.
func ImpersonationRefusalMessage(action string) string {
	return "Cannot " + action + " while impersonating another user. Stop impersonating first."
}

// ApplyImpersonation rewrites actorID to the impersonating administrator and
// returns a shallow copy of metadata containing both impersonatedBy and
// impersonatedUserId whenever ctx carries an active impersonation session.
func ApplyImpersonation(ctx context.Context, actorID *string, metadata map[string]any) map[string]any {
	imp, ok := ImpersonationFrom(ctx)
	if !ok {
		return metadata
	}
	if actorID != nil {
		*actorID = imp.ImpersonatedBy
	}
	out := make(map[string]any, len(metadata)+2)
	for k, v := range metadata {
		out[k] = v
	}
	out["impersonatedBy"] = imp.ImpersonatedBy
	out["impersonatedUserId"] = imp.ImpersonatedUserID
	return out
}

// ApplyImpersonationAny behaves like ApplyImpersonation for callers whose
// metadata may be either map[string]any or another JSON-serialisable value.
func ApplyImpersonationAny(ctx context.Context, actorID *string, metadata any) any {
	imp, ok := ImpersonationFrom(ctx)
	if !ok {
		return metadata
	}
	if actorID != nil {
		*actorID = imp.ImpersonatedBy
	}
	if m, ok := metadata.(map[string]any); ok {
		return ApplyImpersonation(ctx, nil, m)
	}
	var m map[string]any
	if metadata != nil {
		if b, err := json.Marshal(metadata); err == nil {
			_ = json.Unmarshal(b, &m)
		}
	}
	if m == nil {
		m = map[string]any{}
	}
	m["impersonatedBy"] = imp.ImpersonatedBy
	m["impersonatedUserId"] = imp.ImpersonatedUserID
	return m
}

// WithAPIKey returns a child context carrying API key attribution for direct
// service calls and tests.
func WithAPIKey(ctx context.Context, key APIKeyAttribution) context.Context {
	if key.APIKeyID == "" && key.ServiceAccountID == "" {
		return ctx
	}
	h := cloneHolder(holderFrom(ctx))
	h.apiKey = key
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, requestContextKey{}, h)
}

// SetAPIKey stores API key attribution into the per-request holder.
func SetAPIKey(ctx context.Context, key APIKeyAttribution) {
	if key.APIKeyID == "" && key.ServiceAccountID == "" {
		return
	}
	if h := holderFrom(ctx); h != nil {
		h.mu.Lock()
		h.apiKey = key
		h.mu.Unlock()
	}
}

// APIKeyFrom reads any API key attribution from ctx.
func APIKeyFrom(ctx context.Context) (APIKeyAttribution, bool) {
	h := holderFrom(ctx)
	if h == nil {
		return APIKeyAttribution{}, false
	}
	h.mu.RLock()
	k := h.apiKey
	h.mu.RUnlock()
	if k.APIKeyID == "" && k.ServiceAccountID == "" {
		return APIKeyAttribution{}, false
	}
	return k, true
}

// ApplyAPIKey returns a shallow copy of metadata containing service API key
// and service account attribution whenever ctx carries a service-key principal
// (dd_svc_), keeping the key creator in actor_id alongside the key metadata.
func ApplyAPIKey(ctx context.Context, metadata map[string]any) map[string]any {
	key, ok := APIKeyFrom(ctx)
	if !ok {
		return metadata
	}
	if key.APIKeyKind != "service" && key.ServiceAccountID == "" {
		return metadata
	}
	out := make(map[string]any, len(metadata)+5)
	for k, v := range metadata {
		out[k] = v
	}
	if key.APIKeyID != "" {
		out["apiKeyId"] = key.APIKeyID
	}
	out["apiKeyKind"] = "service"
	if key.APIKeyPrefix != "" {
		out["apiKeyPrefix"] = key.APIKeyPrefix
	}
	if key.ServiceAccountID != "" {
		out["serviceAccountId"] = key.ServiceAccountID
	}
	if key.ServiceAccountName != "" {
		out["serviceAccountName"] = key.ServiceAccountName
	}
	return out
}

// SetPrincipal stores the resolved principal into the per-request holder so
// refusal auditing can record the actor and organisation when a request is
// denied with 401/403/404.
func SetPrincipal(ctx context.Context, p Principal) {
	h := holderFrom(ctx)
	if h == nil {
		return
	}
	h.mu.Lock()
	if p.OrganisationID != "" {
		h.principal.OrganisationID = p.OrganisationID
	}
	if p.ActorID != "" {
		h.principal.ActorID = p.ActorID
	}
	if p.ServiceAccountID != "" {
		h.principal.ServiceAccountID = p.ServiceAccountID
	}
	h.mu.Unlock()
}

// PrincipalFrom reads the resolved principal stored on ctx.
func PrincipalFrom(ctx context.Context) Principal {
	h := holderFrom(ctx)
	if h == nil {
		return Principal{}
	}
	h.mu.RLock()
	p := h.principal
	h.mu.RUnlock()
	return p
}

// MarkRefusalAudited records that the current request's refusal has already
// been written to audit_events by an authentication, SAML or SCIM handler so
// the HTTP refusal middleware does not write a duplicate access.refused row.
func MarkRefusalAudited(ctx context.Context) {
	h := holderFrom(ctx)
	if h == nil {
		return
	}
	h.mu.Lock()
	h.refusalAudited = true
	h.mu.Unlock()
}

// IsRefusalAudited reports whether MarkRefusalAudited was called for ctx.
func IsRefusalAudited(ctx context.Context) bool {
	h := holderFrom(ctx)
	if h == nil {
		return false
	}
	h.mu.RLock()
	v := h.refusalAudited
	h.mu.RUnlock()
	return v
}
