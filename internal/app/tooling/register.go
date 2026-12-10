// Package tooling is the tooling domain. CLI subcommands (export-findings, import-findings, export-templates, gate, seed, mcp stdio), HTTP MCP endpoint, seeds, Docker/Helm/compose packaging, e2e harness wiring.
//
// OWNERSHIP: only the tooling agent edits files in this directory. The
// route prefixes this package may register are listed in
// internal/server/ownership.go; the inventory to port is
// docs/rewrite/parity/tooling.md.
package tooling

import (
	"context"

	"dingodocs/internal/app"
)

// Register installs this domain's routes and cross-domain ports. It is
// called once at startup by internal/server (domains.go) after shared deps
// exist. Register full paths on r.Root (/api/v1, /api/portal, ...) or r.App
// (/api/app/tooling/... JSON endpoints that replace server actions).
func Register(r app.Router, d *app.Deps) error {
	_ = r
	_ = d
	return nil
}

// Command is a CLI subcommand of cmd/dingodocs.
type Command struct {
	Name    string
	Summary string
	Run     func(ctx context.Context, args []string) error
}

// Commands lists tooling subcommands (export-findings, import-findings,
// export-templates, gate, seed, mcp). cmd/dingodocs dispatches to these;
// names must match scripts/dingodocs.mjs.
func Commands() []Command { return nil }
