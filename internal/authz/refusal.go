package authz

import (
	"net/http"

	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
)

// RecordInBandRefusal records err as one access.refused audit entry when it is
// a permission refusal (403) that the handler answers with another status: 200
// with an error text (useActionState endpoints) or 422. The refusal middleware
// only sees the status, so such a handler calls this before it writes the
// response. Any other error is ignored, and a request that already has its
// entry does not get a second one.
//
// a may be the zero Actor when the check itself failed: organisation, person
// and service key then come from the principal resolved for the request.
func RecordInBandRefusal(logger *audit.Logger, r *http.Request, a Actor, err error) {
	e, ok := apperr.As(err)
	if !ok || e.Status != http.StatusForbidden || audit.IsRefusalAudited(r.Context()) {
		return
	}
	refReq := r
	if a.ImpersonatedBy != "" && !audit.IsImpersonating(r.Context()) {
		refReq = r.WithContext(audit.WithImpersonation(r.Context(), audit.Impersonation{
			ImpersonatedBy:     a.ImpersonatedBy,
			ImpersonatedUserID: a.UserID,
		}))
		// The child context has its own holder; the middleware reads r's.
		audit.MarkRefusalAudited(r.Context())
	}
	audit.RecordInBandRefusal(logger, refReq, a.OrganisationID, a.UserID, a.ServiceAccountID, "http_endpoint", "", http.StatusForbidden, nil)
}
