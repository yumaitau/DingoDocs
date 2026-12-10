package engagements

import "dingodocs/internal/apperr"

// Error constructors mirroring the TS error classes this domain throws.
// apiError (src/lib/api/responses.ts) maps WorkspaceScopeError to 404,
// WorkspaceTransitionError/EngagementReadOnlyError to 409 and everything
// else (RunbookScopeError, RunbookTransitionError, plain Error) to 500; in
// server actions userFacingError() returns their message.

const defaultScopeMessage = "Record is not available in the active organisation"

// errScope mirrors WorkspaceScopeError (404 not_found).
func errScope(message string) *apperr.Error {
	if message == "" {
		message = defaultScopeMessage
	}
	e := apperr.NotFound(message)
	e.Name = "WorkspaceScopeError"
	return e
}

// errTransition mirrors WorkspaceTransitionError (409 conflict).
func errTransition(message string) *apperr.Error { return apperr.Conflict(message) }

// errRunbookScope mirrors RunbookScopeError (unmapped: 500 in /api/v1,
// message in actions).
func errRunbookScope(message string) *apperr.Error {
	if message == "" {
		message = "Runbook is not available in the active organisation"
	}
	return &apperr.Error{Status: 500, Code: "internal_error", Message: message, Name: "RunbookScopeError"}
}

// errRunbookTransition mirrors RunbookTransitionError (unmapped).
func errRunbookTransition(message string) *apperr.Error {
	return &apperr.Error{Status: 500, Code: "internal_error", Message: message, Name: "RunbookTransitionError"}
}

// errPlain mirrors `throw new Error(message)`.
func errPlain(message string) *apperr.Error { return apperr.Domain(message) }
