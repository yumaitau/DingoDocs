package server

import (
	"dingodocs/internal/app"
	"dingodocs/internal/app/authcore"
	"dingodocs/internal/app/authfederation"
	"dingodocs/internal/app/engagements"
	"dingodocs/internal/app/findings"
	"dingodocs/internal/app/importsexchange"
	"dingodocs/internal/app/integrationsops"
	"dingodocs/internal/app/platform"
	"dingodocs/internal/app/portal"
	"dingodocs/internal/app/reports"
	"dingodocs/internal/app/tooling"
)

// Domains is the fixed registration order. authfederation registers before
// authcore so its more specific /api/auth/* routes exist before authcore
// adds its own (chi resolves static segments first anyway; order only
// matters for Mount, which domains must not use on /api/auth).
// Foundation owns this file; domain agents do not edit it.
var Domains = []Domain{
	{"integrationsops", integrationsops.Register},
	{"authfederation", authfederation.Register},
	{"authcore", authcore.Register},
	{"engagements", engagements.Register},
	{"findings", findings.Register},
	{"reports", reports.Register},
	{"portal", portal.Register},
	{"importsexchange", importsexchange.Register},
	{"platform", platform.Register},
	{"tooling", tooling.Register},
}

// Provide runs provider hooks before registration.
func Provide(d *app.Deps) error { return integrationsops.Provide(d) }
