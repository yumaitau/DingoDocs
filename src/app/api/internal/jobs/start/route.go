package route

import (
	"crypto/subtle"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"

	"dingodocs/internal/jobs"
)

const MaxDuration = 30

// POST starts the Go job dispatcher in this process (idempotent).
//
// Go route processes only start on their first request, so the Node.js
// server calls this from instrumentation.ts at boot and again periodically;
// the periodic call also restarts the dispatcher if the Go process was
// replaced. The caller must present the internal job token.
func POST(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	secret, err := jobs.AuthSecret()
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "Job worker is not configured"})
		return
	}
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	expected := jobs.InternalJobToken(secret)
	if subtle.ConstantTimeCompare([]byte(token), []byte(expected)) != 1 {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Unauthorized"})
		return
	}
	var input struct {
		CallbackOrigin string `json:"callbackOrigin"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Invalid request body"})
		return
	}
	if !allowedCallback(input.CallbackOrigin) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "Callback origin must be loopback or INTERNAL_APP_ORIGIN"})
		return
	}
	started, err := jobs.Start(jobs.StartOptions{CallbackOrigin: input.CallbackOrigin})
	if err != nil {
		jobs.Log("error", "job.worker_start_failed", map[string]any{"errorMessage": err.Error()})
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "Job worker failed to start"})
		return
	}
	_, since := jobs.Status()
	writeJSON(w, http.StatusOK, map[string]any{
		"running": true,
		"started": started,
		"since":   since.UTC().Format("2006-01-02T15:04:05Z"),
		"pid":     os.Getpid(),
	})
}

// allowedCallback keeps job payloads on this host: the origin must be an
// http(s) loopback address or exactly the configured INTERNAL_APP_ORIGIN.
func allowedCallback(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
		u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	if configured := os.Getenv("INTERNAL_APP_ORIGIN"); configured != "" {
		return strings.TrimRight(configured, "/") == strings.TrimRight(origin, "/")
	}
	host := u.Hostname()
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
