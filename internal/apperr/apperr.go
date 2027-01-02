// Package apperr defines the typed errors every domain returns and maps them
// to the JSON error envelope of src/lib/api/responses.ts:
//
//	{"error":{"code":"...","message":"...","details":...?},"requestId":"..."}
//
// Status/code mapping (identical to apiError):
//
//	Validation       400 validation_error  (message "Request validation failed", details = issues)
//	InvalidJSON      400 invalid_json
//	PayloadTooLarge  413 payload_too_large
//	Unauthenticated  401 authentication_required
//	APIAuth          401/403 <code> (+ WWW-Authenticate: Bearer realm="DingoDocs API" on 401)
//	MFARequired      403 mfa_required
//	PermissionDenied 403 permission_denied
//	NotFound         404 not_found  (ExchangeScope/WorkspaceScope/ReportScope/EngagementAccess)
//	Conflict         409 conflict   (WorkspaceTransitionError, EngagementReadOnlyError)
//	Domain           422 action_failed  (the message explains what to change)
//	anything else    500 internal_error "An unexpected error occurred" (logged as api.error)
//
// Domains must never write ad-hoc error JSON for /api/v1 routes; return one of
// these (wrapped errors are fine — errors.As is used) and call
// httpx.WriteError.
package apperr

import (
	"errors"
	"fmt"
	"strconv"
)

// Error is a typed application error carrying HTTP semantics.
type Error struct {
	Status  int
	Code    string
	Message string
	Details any // optional (validation issues)
	// Header is extra response headers (e.g. WWW-Authenticate).
	Header map[string]string
	// Name mirrors the TS error class name for logs/tests
	// (e.g. "PermissionDeniedError").
	Name  string
	cause error
}

func (e *Error) Error() string { return e.Message }
func (e *Error) Unwrap() error { return e.cause }

// WithCause attaches an underlying error (not exposed to clients).
func (e *Error) WithCause(err error) *Error { c := *e; c.cause = err; return &c }

// Issue is one validation problem, serialised exactly like a zod 4 issue in
// JSON.stringify(error.issues) (src/lib/api/responses.ts returned
// details: error.issues verbatim). Code, Path and Message are always
// written. The other keys are zod's per-code extras; see zodissue.go for
// how they are filled in and ordered.
type Issue struct {
	Code    string
	Path    []any
	Message string

	Origin    string // too_big/too_small/invalid_format: "string", "number", "int", "array"
	Expected  string // invalid_type
	Received  string // invalid_type on numbers: "NaN", "Infinity", "-Infinity"
	Format    string // invalid_format ("uuid", "date", ...) and int invalid_type ("safeint")
	Pattern   string // invalid_format: RegExp#toString() of zod's pattern
	Values    []any  // invalid_value
	Keys      []string
	Minimum   *int64
	Maximum   *int64
	Inclusive *bool
	Note      string // safe-integer range note on origin "int"
}

// Validation mirrors a ZodError: 400 validation_error with details.
func Validation(issues ...Issue) *Error {
	if issues == nil {
		issues = []Issue{}
	}
	return &Error{Status: 400, Code: "validation_error", Message: "Request validation failed", Details: issues, Name: "ZodError"}
}

// ValidationField is a convenience for a single custom issue on one field.
func ValidationField(field, message string) *Error {
	return Validation(Issue{Code: "custom", Path: []any{field}, Message: message})
}

// InvalidJSON mirrors InvalidJsonBodyError.
func InvalidJSON() *Error {
	return &Error{Status: 400, Code: "invalid_json", Message: "Request body is not valid JSON", Name: "InvalidJsonBodyError"}
}

// PayloadTooLarge mirrors RequestBodyTooLargeError.
func PayloadTooLarge(limit int64) *Error {
	return &Error{Status: 413, Code: "payload_too_large", Message: fmt.Sprintf("Request body exceeds %d bytes", limit), Name: "RequestBodyTooLargeError"}
}

// Unauthenticated mirrors AuthenticationRequiredError.
func Unauthenticated() *Error {
	return &Error{Status: 401, Code: "authentication_required", Message: "Authentication required", Name: "AuthenticationRequiredError"}
}

// SessionRevoked mirrors OrganisationSessionRevokedError (a 401).
func SessionRevoked() *Error {
	return &Error{Status: 401, Code: "authentication_required", Message: "Sign in again to continue", Name: "OrganisationSessionRevokedError"}
}

// APIAuth mirrors ApiAuthenticationError(message, status, code).
// Defaults: status 401, code invalid_api_key.
func APIAuth(message string, status int, code string) *Error {
	if status == 0 {
		status = 401
	}
	if code == "" {
		code = "invalid_api_key"
	}
	e := &Error{Status: status, Code: code, Message: message, Name: "ApiAuthenticationError"}
	if status == 401 {
		e.Header = map[string]string{"WWW-Authenticate": `Bearer realm="DingoDocs API"`}
	}
	return e
}

// MFARequired mirrors MfaRequiredError. detail (optional) tells the person
// what to do next.
func MFARequired(detail ...string) *Error {
	message := "Multi-factor authentication is required"
	if len(detail) > 0 && detail[0] != "" {
		message += ". " + detail[0]
	}
	return &Error{Status: 403, Code: "mfa_required", Message: message, Name: "MfaRequiredError"}
}

// PermissionDenied mirrors PermissionDeniedError(permission, reason).
func PermissionDenied(permission, reason string) *Error {
	return &Error{Status: 403, Code: "permission_denied", Message: fmt.Sprintf("Permission denied for %s: %s", permission, reason), Name: "PermissionDeniedError"}
}

// NotFound maps every *ScopeError and EngagementAccessError.
func NotFound(message string) *Error {
	if message == "" {
		message = "Not found"
	}
	return &Error{Status: 404, Code: "not_found", Message: message, Name: "NotFoundError"}
}

// EngagementAccess mirrors EngagementAccessError.
func EngagementAccess() *Error {
	e := NotFound("The requested engagement was not found")
	e.Name = "EngagementAccessError"
	return e
}

// Conflict mirrors WorkspaceTransitionError (and EngagementReadOnlyError).
func Conflict(message string) *Error {
	return &Error{Status: 409, Code: "conflict", Message: message, Name: "WorkspaceTransitionError"}
}

// EngagementReadOnly mirrors EngagementReadOnlyError.
func EngagementReadOnly() *Error {
	e := Conflict("The engagement is archived or cancelled and is read-only")
	e.Name = "EngagementReadOnlyError"
	return e
}

// TooManyRequests answers 429 with an optional Retry-After header (seconds).
func TooManyRequests(code, message string, retryAfterSeconds int) *Error {
	if code == "" {
		code = "too_many_requests"
	}
	if message == "" {
		message = "Too many requests. Please try again later."
	}
	e := &Error{Status: 429, Code: code, Message: message, Name: "TooManyRequestsError"}
	if retryAfterSeconds > 0 {
		e.Header = map[string]string{"Retry-After": strconv.Itoa(retryAfterSeconds)}
	}
	return e
}

const serverFaultName = "ServerFaultError"

// Domain is a user-facing domain error that is NOT one of the mapped classes:
// a request the caller can correct. Both /api/v1 and /api/app answer 422
// action_failed with its Message. Status stays 500 so that code which only
// inspects the error still treats it as unmapped; httpx decides the response.
func Domain(message string) *Error {
	return &Error{Status: 500, Code: "internal_error", Message: message, Name: "Error"}
}

// IsDomain reports whether e is a Domain error or one of its named variants
// (FindingScopeError, RunbookTransitionError, ...).
func (e *Error) IsDomain() bool {
	return e.Status == 500 && e.Name != serverFaultName && e.Message != ""
}

// ServerFault is a failure the caller cannot correct, such as a storage
// provider that is not configured. /api/v1 answers a generic 500; /api/app
// still shows Message to the signed-in user.
func ServerFault(message string) *Error {
	return &Error{Status: 500, Code: "internal_error", Message: message, Name: serverFaultName}
}

// As extracts an *Error from err.
func As(err error) (*Error, bool) {
	var e *Error
	if errors.As(err, &e) {
		return e, true
	}
	return nil, false
}
