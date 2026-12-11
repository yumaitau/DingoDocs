// Package httpx holds the HTTP plumbing shared by every domain: request ids,
// security headers, JSON responses, the error envelope, bounded body reading,
// same-origin (CSRF) checks and client IP resolution.
package httpx

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"dingodocs/internal/apperr"
	"dingodocs/internal/logx"
)

type ctxKey int

const (
	requestIDKey ctxKey = iota
	incomingRequestIDKey
)

// RequestIDHeader is the correlation header (proxy.ts / responses.ts).
const RequestIDHeader = "X-Request-Id"

// NewUUID returns a random RFC 4122 v4 UUID (crypto.randomUUID()).
func NewUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// RequestIDMiddleware stores the incoming x-request-id (or a new UUID) in the
// context and echoes it on the response, like src/proxy.ts does for pages.
func RequestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		incoming := r.Header.Get(RequestIDHeader)
		id := incoming
		if id == "" {
			id = NewUUID()
		}
		ctx := context.WithValue(r.Context(), requestIDKey, id)
		ctx = context.WithValue(ctx, incomingRequestIDKey, incoming)
		w.Header().Set(RequestIDHeader, id)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// RequestID is the resolved id (incoming or generated): resolveRequestId().
func RequestID(r *http.Request) string {
	if v, ok := r.Context().Value(requestIDKey).(string); ok && v != "" {
		return v
	}
	if v := r.Header.Get(RequestIDHeader); v != "" {
		return v
	}
	return NewUUID()
}

// IncomingRequestID is the raw header value ("" when absent). TS success
// bodies that echo `requestId` used the raw header (null when absent); use
// RequestIDOrNil for those fields to keep the JSON identical.
func IncomingRequestID(r *http.Request) string {
	if v, ok := r.Context().Value(incomingRequestIDKey).(string); ok {
		return v
	}
	return r.Header.Get(RequestIDHeader)
}

// RequestIDOrNil returns the raw incoming id or nil (JSON null).
func RequestIDOrNil(r *http.Request) any {
	if v := IncomingRequestID(r); v != "" {
		return v
	}
	return nil
}

// WriteJSON writes value as JSON with the given status.
func WriteJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

// NoStore sets cache-control: no-store.
func NoStore(w http.ResponseWriter) { w.Header().Set("Cache-Control", "no-store") }

type envelopeError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Details any    `json:"details,omitempty"`
}

type envelope struct {
	Error     envelopeError `json:"error"`
	RequestID string        `json:"requestId"`
}

// WriteError writes the apiError() envelope for err. Untyped errors (and
// apperr.Domain) become 500 internal_error and are logged as api.error.
func WriteError(w http.ResponseWriter, r *http.Request, err error) {
	requestID := RequestID(r)
	e, ok := apperr.As(err)
	if !ok && errors.Is(err, context.Canceled) && r.Context().Err() != nil {
		// The client went away (navigation, abort) and Go cancelled the
		// request's queries; nobody reads this response, so it is not an
		// api.error. Node kept running the query instead.
		w.WriteHeader(499)
		return
	}
	if !ok || e.Status >= 500 {
		name := "UnknownError"
		if ok {
			name = e.Name
		} else if err != nil {
			name = fmt.Sprintf("%T", err)
		}
		logx.Error("api.error", map[string]any{"requestId": requestID, "errorType": name})
		WriteJSON(w, 500, envelope{Error: envelopeError{Code: "internal_error", Message: "An unexpected error occurred"}, RequestID: requestID})
		return
	}
	for k, v := range e.Header {
		w.Header().Set(k, v)
	}
	WriteJSON(w, e.Status, envelope{Error: envelopeError{Code: e.Code, Message: e.Message, Details: e.Details}, RequestID: requestID})
}

// WriteNotFound mirrors apiNotFound().
func WriteNotFound(w http.ResponseWriter, r *http.Request, message string) {
	WriteError(w, r, apperr.NotFound(message))
}

// ActionError is the /api/app/* (server-action replacement) error shape:
// the same envelope, but domain errors keep their message (userFacingError
// semantics) with status 422 code "action_failed", and database errors
// collapse to `fallback`.
func WriteActionError(w http.ResponseWriter, r *http.Request, err error, fallback string) {
	if e, ok := apperr.As(err); ok && e.Status < 500 {
		WriteError(w, r, err)
		return
	}
	message := fallback
	if e, ok := apperr.As(err); ok && e.Message != "" && !IsDatabaseError(err) {
		message = e.Message
	}
	if message == "" {
		message = "The action could not be completed"
	}
	// errorType tells a truncated upload, a domain error and a database
	// error apart in the log (the class name, never the message).
	errorType := "UnknownError"
	if e, ok := apperr.As(err); ok && e.Name != "" {
		errorType = e.Name
	} else if err != nil {
		errorType = fmt.Sprintf("%T", err)
	}
	logx.Warn("action.failed", map[string]any{"requestId": RequestID(r), "errorType": errorType})
	WriteJSON(w, 422, envelope{Error: envelopeError{Code: "action_failed", Message: message}, RequestID: RequestID(r)})
}

// IsDatabaseError reports pgx/pgconn errors (SQLSTATE-bearing), which must
// never reach clients (src/lib/errors.ts).
func IsDatabaseError(err error) bool {
	var coded interface{ SQLState() string }
	return errors.As(err, &coded)
}

// DefaultJSONBodyLimit is 1 MiB (defaultJsonBodyLimit).
const DefaultJSONBodyLimit int64 = 1_048_576

// ReadBody reads at most limit bytes; a larger declared or actual body is
// apperr.PayloadTooLarge.
func ReadBody(r *http.Request, limit int64) ([]byte, error) {
	if declared := r.Header.Get("Content-Length"); declared != "" {
		if n, err := strconv.ParseInt(declared, 10, 64); err == nil && n > limit {
			return nil, apperr.PayloadTooLarge(limit)
		}
	}
	if r.Body == nil {
		return []byte{}, nil
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > limit {
		return nil, apperr.PayloadTooLarge(limit)
	}
	return body, nil
}

// DecodeJSON mirrors jsonWithLimit: size cap, strict UTF-8, valid JSON
// (an empty body is invalid_json).
func DecodeJSON(r *http.Request, limit int64, into any) error {
	body, err := ReadBody(r, limit)
	if err != nil {
		return err
	}
	if !utf8.Valid(body) || len(strings.TrimSpace(string(body))) == 0 {
		return apperr.InvalidJSON()
	}
	if err := json.Unmarshal(body, into); err != nil {
		return apperr.InvalidJSON()
	}
	return nil
}

// DecodeOptionalJSON mirrors optionalJsonWithLimit (empty body = {}).
func DecodeOptionalJSON(r *http.Request, limit int64, into any) error {
	body, err := ReadBody(r, limit)
	if err != nil {
		return err
	}
	if !utf8.Valid(body) {
		return apperr.InvalidJSON()
	}
	if strings.TrimSpace(string(body)) == "" {
		body = []byte("{}")
	}
	if err := json.Unmarshal(body, into); err != nil {
		return apperr.InvalidJSON()
	}
	return nil
}

// ClientIP is the first x-forwarded-for entry (recordAudit / auth route).
func ClientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		return strings.TrimSpace(strings.Split(xff, ",")[0])
	}
	return ""
}

// MediaType returns the lower-case media type of Content-Type.
func MediaType(r *http.Request) string {
	mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return strings.ToLower(mt)
}
