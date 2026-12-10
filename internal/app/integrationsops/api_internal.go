package integrationsops

import (
	"context"
	"crypto/subtle"
	"net/http"
	"os"
	"regexp"

	"dingodocs/internal/httpx"
	"dingodocs/internal/jobs"
	"dingodocs/internal/logx"
)

// /api/internal/jobs/{start,run}. In the Next stack these glued the Go
// dispatcher to Node. The Go server runs every job in-process, so:
//   - start reports the in-process dispatcher (idempotent, never restarts
//     anything) with the same auth and response shape;
//   - run executes one already-claimed job through the registry, with the
//     same auth, body validation and status codes (204 / 400 / 401 / 500).
// Both stay token-protected (HMAC of the auth secret) and are kept only for
// compatibility with external supervisors; nothing in the app calls them.

var bearerHex = regexp.MustCompile(`^Bearer ([0-9a-f]{64})$`)

func (s *Service) verifyInternalToken(authorization string) bool {
	secret := s.D.Config.AuthSecret
	m := bearerHex.FindStringSubmatch(authorization)
	if secret == "" || m == nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(m[1]), []byte(jobs.InternalJobToken(secret))) == 1
}

type internalHandlers struct {
	s       *Service
	runtime func() *jobs.Runtime
	reg     *jobs.Registry
}

func (h internalHandlers) start(w http.ResponseWriter, r *http.Request) {
	httpx.NoStore(w)
	if h.s.D.Config.AuthSecret == "" {
		httpx.WriteJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "Job worker is not configured"})
		return
	}
	if !h.s.verifyInternalToken(r.Header.Get("Authorization")) {
		httpx.WriteJSON(w, http.StatusUnauthorized, map[string]string{"error": "Unauthorized"})
		return
	}
	rt := h.runtime()
	if rt == nil {
		httpx.WriteJSON(w, http.StatusInternalServerError, map[string]string{"error": "Job worker failed to start"})
		return
	}
	httpx.WriteJSON(w, http.StatusOK, struct {
		Running bool   `json:"running"`
		Started bool   `json:"started"`
		Since   string `json:"since"`
		PID     int    `json:"pid"`
	}{true, false, rt.Since().UTC().Format("2006-01-02T15:04:05Z"), os.Getpid()})
}

func (h internalHandlers) run(w http.ResponseWriter, r *http.Request) {
	if !h.s.verifyInternalToken(r.Header.Get("Authorization")) {
		httpx.WriteJSON(w, http.StatusUnauthorized, map[string]string{"error": "Unauthorized"})
		return
	}
	var body map[string]any
	invalid := func() { httpx.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid job"}) }
	if err := httpx.DecodeJSON(r, httpx.DefaultJSONBodyLimit, &body); err != nil {
		invalid()
		return
	}
	id, _ := body["id"].(string)
	jobType, _ := body["type"].(string)
	payload, okPayload := body["payload"].(map[string]any)
	attempt, okAttempt := body["attempt"].(float64)
	if len(body) != 4 || !uuidPattern.MatchString(id) || jobType == "" || len(jobType) > 80 || !okPayload ||
		!okAttempt || attempt < 0 || attempt != float64(int(attempt)) {
		invalid()
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), jobTimeout())
	defer cancel()
	err := h.reg.Handle(ctx, jobs.Job{ID: id, Type: jobType, Payload: payload, Attempts: int(attempt), MaxAttempts: int(attempt)})
	if err != nil {
		message := err.Error()
		if len(message) > 2000 {
			message = message[:2000]
		}
		httpx.WriteJSON(w, http.StatusInternalServerError, map[string]string{"error": message})
		return
	}
	logx.Info("job.node_handler_completed", map[string]any{"jobId": id, "jobType": jobType, "attempt": int(attempt)})
	w.WriteHeader(http.StatusNoContent)
}
