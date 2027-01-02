// Package server assembles the single Go HTTP server: global middleware,
// /api/health and /api/ready, every domain's routes, and the SPA.
package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"dingodocs/internal/app"
	"dingodocs/internal/audit"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/authz"
	"dingodocs/internal/httpx"
	"dingodocs/internal/logx"
	"dingodocs/internal/webui"
)

// Domain is one registered domain (see domains.go).
type Domain struct {
	Name     string
	Register func(r app.Router, d *app.Deps) error
}

// New builds the root handler.
func New(d *app.Deps, domains []Domain) (http.Handler, error) {
	root := chi.NewRouter()
	root.Use(httpx.RequestIDMiddleware)
	root.Use(recoverer)
	root.Use(httpx.SecurityHeaders(d.Config.Env == "development"))
	root.Use(httpx.ForwardedFor)
	root.Use(audit.ContextMiddleware)
	root.Use(auditRefusedMiddleware(d))
	root.Use(authz.CacheMiddleware)
	root.Use(nextPathRedirects)
	root.Use(nextRouteMethods(root))
	var allowed []string
	if origin := d.Config.AuthOrigin(); origin != "" {
		allowed = append(allowed, origin)
	}
	allowed = append(allowed, d.Config.TrustedOrigins...)
	if d.Sessions != nil {
		root.Use(httpx.CrossOriginCookie(allowed, d.Sessions.Names.SessionToken))
	}
	root.Use(pageIdentity(d))

	root.Get("/api/health", health)
	root.Head("/api/health", health)
	root.Get("/api/ready", ready(d))

	sameOrigin := httpx.SameOrigin(allowed)
	// One barrier across domains: a page's data GET may belong to another
	// domain than the action that is still running.
	barrier := &httpx.WriteBarrier{Key: sessionKey(d), MaxWait: httpx.DefaultWriteBarrierWait}
	for _, dom := range domains {
		rootRec, rootPatterns := newRecorder(root)
		appRec, appPatterns := newRecorder(root.With(sameOrigin, barrier.Middleware))
		if err := dom.Register(app.Router{Root: rootRec, App: appRec}, d); err != nil {
			return nil, fmt.Errorf("register %s: %w", dom.Name, err)
		}
		if err := checkOwnership(dom.Name, append(*rootPatterns, *appPatterns...)); err != nil {
			return nil, err
		}
		for _, p := range *appPatterns {
			if !strings.HasPrefix(p, "/api/app/") {
				return nil, fmt.Errorf("%s registered %q on App; App is only for /api/app/*", dom.Name, p)
			}
		}
	}

	spa, err := webui.New()
	if err != nil {
		return nil, err
	}
	// Unknown /api/* paths get the JSON 404 envelope, never the SPA. This is
	// a NotFound branch rather than a "/api/*" catch-all route so chi still
	// sees which methods a known /api path has (nextRouteMethods).
	root.NotFound(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			httpx.NoStore(w)
			httpx.WriteNotFound(w, r, "")
			return
		}
		spa.ServeHTTP(w, r)
	})
	// nextRouteMethods answers every /api path that exists for some method,
	// so an /api path here is unknown (or used a method chi cannot route).
	root.MethodNotAllowed(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			httpx.NoStore(w)
			httpx.WriteNotFound(w, r, "")
			return
		}
		spa.ServeHTTP(w, r)
	})
	return root, nil
}

// sessionKey identifies a browser session for the write barrier by its raw
// (signed) session cookie value; no cookie means no barrier.
func sessionKey(d *app.Deps) func(*http.Request) string {
	name := session.Names(d.Config.SecureCookies).SessionToken
	if d.Sessions != nil {
		name = d.Sessions.Names.SessionToken
	}
	return func(r *http.Request) string {
		if c, err := r.Cookie(name); err == nil {
			return c.Value
		}
		return ""
	}
}

type headerTracker struct {
	http.ResponseWriter
	wroteHeader bool
}

func (t *headerTracker) WriteHeader(code int) {
	t.wroteHeader = true
	t.ResponseWriter.WriteHeader(code)
}

func (t *headerTracker) Write(b []byte) (int, error) {
	t.wroteHeader = true
	return t.ResponseWriter.Write(b)
}

func (t *headerTracker) Unwrap() http.ResponseWriter { return t.ResponseWriter }

func recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rw := &headerTracker{ResponseWriter: w}
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					panic(v)
				}
				logx.Error("http.panic", map[string]any{"requestId": httpx.RequestID(r), "path": r.URL.Path, "errorType": fmt.Sprintf("%T", v)})
				if rw.wroteHeader {
					return
				}
				httpx.NoStore(w)
				httpx.WriteJSON(w, http.StatusInternalServerError, map[string]any{
					"error":     map[string]string{"code": "internal_error", "message": "An unexpected error occurred"},
					"requestId": httpx.RequestID(r),
				})
			}
		}()
		next.ServeHTTP(rw, r)
	})
}

// health mirrors src/app/api/health/route.ts.
func health(w http.ResponseWriter, r *http.Request) {
	httpx.NoStore(w)
	// Struct (not map) keeps the TS key order: status, service, timestamp.
	httpx.WriteJSON(w, http.StatusOK, struct {
		Status    string `json:"status"`
		Service   string `json:"service"`
		Timestamp string `json:"timestamp"`
	}{"ok", "dingodocs", time.Now().UTC().Format("2006-01-02T15:04:05.000Z")})
}

// ready mirrors src/app/api/ready/route.ts: database, storage health and
// background job counts. Storage is required once integrations-ops provides
// it; until then (d.Storage == nil) readiness reports storage "ok" only when
// STORAGE_PROVIDER is local and LOCAL_STORAGE_ROOT is creatable.
func ready(d *app.Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		httpx.NoStore(w)
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		jobs, failedDep, err := readiness(ctx, d)
		if err != nil {
			errorType := fmt.Sprintf("%T", err)
			logx.Error("readiness.failed", map[string]any{"dependency": failedDep, "errorType": errorType})
			httpx.WriteJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "not_ready"})
			return
		}
		type jobCounts struct {
			Queued     int `json:"queued"`
			Running    int `json:"running"`
			Retrying   int `json:"retrying"`
			DeadLetter int `json:"deadLetter"`
		}
		var siem *audit.SIEMStatus
		if d.Audit != nil {
			if status, err := d.Audit.SIEMStatus(ctx); err == nil {
				siem = &status
			}
		}
		body, _ := json.Marshal(struct {
			Status   string            `json:"status"`
			Database string            `json:"database"`
			Storage  string            `json:"storage"`
			Jobs     jobCounts         `json:"jobs"`
			SIEM     *audit.SIEMStatus `json:"siem,omitempty"`
		}{"ready", "ok", "ok", jobCounts{jobs["queued"], jobs["running"], jobs["retrying"], jobs["dead_letter"]}, siem})
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(append(body, '\n'))
	}
}

func readiness(ctx context.Context, d *app.Deps) (map[string]int, string, error) {
	var one int
	if err := d.DB.System().QueryRow(ctx, "select 1").Scan(&one); err != nil {
		return nil, "database", err
	}
	if d.Storage != nil {
		if err := d.Storage.HealthCheck(ctx); err != nil {
			return nil, "storage", err
		}
	} else if err := localStorageHealth(d); err != nil {
		return nil, "storage", err
	}
	// background_jobs: no RLS (system path), retentionJobMetrics().
	rows, err := d.DB.System().Query(ctx, "select status, count(*)::int as count from background_jobs group by status")
	if err != nil {
		return nil, "jobs", err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var status string
		var count int
		if err := rows.Scan(&status, &count); err != nil {
			return nil, "jobs", err
		}
		out[status] = count
	}
	if err := rows.Err(); err != nil {
		return nil, "jobs", err
	}
	return out, "", nil
}
