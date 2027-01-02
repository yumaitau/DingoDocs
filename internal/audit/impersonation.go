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

type impersonationHolder struct {
	mu  sync.RWMutex
	imp Impersonation
}

type impersonationKey struct{}

// EnsureContext attaches a per-request impersonation holder to ctx if one is
// not already present.
func EnsureContext(ctx context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, ok := ctx.Value(impersonationKey{}).(*impersonationHolder); ok {
		return ctx
	}
	return context.WithValue(ctx, impersonationKey{}, &impersonationHolder{})
}

// ContextMiddleware installs a per-request impersonation holder so that once
// session resolution loads an impersonated session, every downstream audit
// writer sharing r.Context() records both people.
func ContextMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(EnsureContext(r.Context())))
	})
}

// WithImpersonation returns a child context carrying impersonation attribution
// for direct service calls and tests.
func WithImpersonation(ctx context.Context, imp Impersonation) context.Context {
	if imp.ImpersonatedBy == "" || imp.ImpersonatedUserID == "" {
		return ctx
	}
	return context.WithValue(ctx, impersonationKey{}, &impersonationHolder{imp: imp})
}

// SetImpersonation stores impersonation attribution into the holder attached
// by ContextMiddleware / EnsureContext.
func SetImpersonation(ctx context.Context, imp Impersonation) {
	if ctx == nil || imp.ImpersonatedBy == "" || imp.ImpersonatedUserID == "" {
		return
	}
	if h, ok := ctx.Value(impersonationKey{}).(*impersonationHolder); ok && h != nil {
		h.mu.Lock()
		h.imp = imp
		h.mu.Unlock()
	}
}

// ImpersonationFrom reads any active impersonation attribution from ctx.
func ImpersonationFrom(ctx context.Context) (Impersonation, bool) {
	if ctx == nil {
		return Impersonation{}, false
	}
	h, ok := ctx.Value(impersonationKey{}).(*impersonationHolder)
	if !ok || h == nil {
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
