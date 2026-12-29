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

// Register installs this domain's routes: GET/POST /api/mcp (HTTP JSON-RPC
// MCP, src/app/api/mcp/route.ts). The tooling domain has no pages and no
// /api/app/tooling endpoints (it had no server actions).
func Register(r app.Router, d *app.Deps) error {
	h := newMCPHandler(d)
	r.Root.Get("/api/mcp", mcpGet)
	r.Root.Head("/api/mcp", mcpGet)
	r.Root.Options("/api/mcp", mcpOptions)
	r.Root.Post("/api/mcp", h.post)
	// Next's auto-implemented methods for a GET+POST route handler: the
	// other HTTP_METHODS get 405 with an empty body (no Allow header).
	r.Root.Put("/api/mcp", mcpMethodNotAllowed)
	r.Root.Patch("/api/mcp", mcpMethodNotAllowed)
	r.Root.Delete("/api/mcp", mcpMethodNotAllowed)
	// Methods outside Next's HTTP_METHODS get 400 (resolveHandler's
	// isHTTPMethod guard). Non-standard method names still reach the
	// foundation's 405 handler; chi only routes the methods it knows.
	r.Root.Trace("/api/mcp", mcpUnknownMethod)
	r.Root.Connect("/api/mcp", mcpUnknownMethod)
	return nil
}

// Command is a CLI subcommand of cmd/dingodocs.
type Command struct {
	Name    string
	Summary string
	Run     func(ctx context.Context, args []string) error
}

// Commands lists tooling subcommands (export-findings, import-findings,
// export-templates, gate, seed, seed-testerarmy, mcp, healthcheck). cmd/dingodocs
// dispatches to these; the first four match scripts/dingodocs.mjs.
func Commands() []Command {
	return []Command{
		{Name: "export-findings", Summary: "Export an engagement's findings as YAML documents", Run: cliCommand(exportFindings)},
		{Name: "import-findings", Summary: "Create draft findings from YAML documents over /api/v1", Run: cliCommand(importFindings)},
		{Name: "export-templates", Summary: "Export the finding template library as YAML documents", Run: cliCommand(exportTemplates)},
		{Name: "gate", Summary: "Fail when a YAML findings file has findings above a severity", Run: cliCommand(gate)},
		{Name: "seed", Summary: "Seed the demo organisation (admin@dingodocs.local)", Run: runSeed},
		{Name: "seed-testerarmy", Summary: "Seed Tester Army identities into a disposable _e2e database", Run: runSeedTesterArmy},
		{Name: "seed-homelab-e2e", Summary: "Reset dummy E2E admin/reviewer identities and demo fixtures (E2E_ADMIN_*, E2E_REVIEWER_*)", Run: runSeedHomelabE2E},
		{Name: "mcp", Summary: "Serve MCP over stdio (DINGODOCS_URL + DINGODOCS_API_KEY)", Run: runStdioMCP},
		{Name: "healthcheck", Summary: "Exit 0 when GET 127.0.0.1:$PORT/api/health (or the given path) is 2xx", Run: runHealthcheck},
		{Name: "fix-restricted-evidence", Summary: "Audit or reclassify pre-Round-6 default-restricted evidence files (dry-run by default; --apply updates)", Run: runFixRestrictedEvidence},
	}
}
