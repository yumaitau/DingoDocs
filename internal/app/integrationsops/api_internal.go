package integrationsops

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"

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
	secrets := s.D.Config.AuthSecrets()
	m := bearerHex.FindStringSubmatch(authorization)
	if len(secrets) == 0 || m == nil {
		return false
	}
	got := []byte(m[1])
	matched := 0
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		matched |= subtle.ConstantTimeCompare(got, []byte(jobs.InternalJobToken(secret)))
	}
	return matched == 1
}

type internalHandlers struct {
	s   *Service
	reg *jobs.Registry
	// ensureRuntime returns the running dispatcher, starting it if needed
	// (started reports whether this call started it); nil = cannot start.
	ensureRuntime func() (rt *jobs.Runtime, started bool)
}

// start keeps route.go's contract: same auth (503 / 401), the JSON body
// {callbackOrigin} (400 "Invalid request body"), the loopback /
// INTERNAL_APP_ORIGIN rule (400 "Callback origin must be ..."), then
// {running, started, since, pid}. The in-process dispatcher replaces the
// Go-to-Node callback, so callbackOrigin is validated but unused:
//   - JOB_RUNTIME=disabled: the dispatcher is started here on first call
//     (started:true), as the old route started its dispatcher on demand;
//   - otherwise Start already launched it (started:false, idempotent).
//
// 500 "Job worker failed to start" remains for a missing database.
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
	var input struct {
		CallbackOrigin string `json:"callbackOrigin"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		httpx.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid request body"})
		return
	}
	if !allowedCallback(input.CallbackOrigin, h.s.env("INTERNAL_APP_ORIGIN")) {
		httpx.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": "Callback origin must be loopback or INTERNAL_APP_ORIGIN"})
		return
	}
	rt, started := h.ensureRuntime()
	if rt == nil {
		jobs.Log("error", "job.worker_start_failed", map[string]any{"errorMessage": "database is not available"})
		httpx.WriteJSON(w, http.StatusInternalServerError, map[string]string{"error": "Job worker failed to start"})
		return
	}
	httpx.WriteJSON(w, http.StatusOK, struct {
		Running bool   `json:"running"`
		Started bool   `json:"started"`
		Since   string `json:"since"`
		PID     int    `json:"pid"`
	}{true, started, rt.Since().UTC().Format("2006-01-02T15:04:05Z"), os.Getpid()})
}

// allowedCallback is route.go's rule: an http(s) origin (no credentials,
// path, query or fragment) that is loopback, or exactly INTERNAL_APP_ORIGIN
// when that is set.
func allowedCallback(origin, configured string) bool {
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
		u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	if configured != "" {
		return strings.TrimRight(configured, "/") == strings.TrimRight(origin, "/")
	}
	host := u.Hostname()
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (h internalHandlers) run(w http.ResponseWriter, r *http.Request) {
	httpx.NoStore(w)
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
		!okAttempt || attempt < 0 || attempt > 1_000_000 || math.Trunc(attempt) != attempt {
		invalid()
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), jobTimeout())
	defer cancel()
	err := h.reg.Handle(ctx, jobs.Job{ID: id, Type: jobType, Payload: payload, Attempts: int(attempt), MaxAttempts: int(attempt)})
	if err != nil {
		message := truncateUTF8(err.Error(), 2000)
		httpx.WriteJSON(w, http.StatusInternalServerError, map[string]string{"error": message})
		return
	}
	logx.Info("job.node_handler_completed", map[string]any{"jobId": id, "jobType": jobType, "attempt": int(attempt)})
	w.WriteHeader(http.StatusNoContent)
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	for maxBytes > 0 && s[maxBytes]&0xc0 == 0x80 {
		maxBytes--
	}
	return s[:maxBytes]
}
