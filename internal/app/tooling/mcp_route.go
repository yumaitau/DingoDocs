package tooling

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"unicode/utf8"

	"dingodocs/internal/app"
	"dingodocs/internal/app/tooling/jsonv"
	"dingodocs/internal/app/tooling/mcp"
	"dingodocs/internal/apperr"
	"dingodocs/internal/audit"
	"dingodocs/internal/authz"
	"dingodocs/internal/db"
	"dingodocs/internal/httpx"
)

// Port of src/app/api/mcp/route.ts.

// maxScannerImportBytes mirrors src/lib/imports/adapters.ts;
// ScannerImportEnvelopeBytes mirrors scannerImportEnvelopeBytes in
// src/lib/security/request-body.ts: JSON escaping can roughly double the
// source, so allow twice the decoded limit plus 64 KiB.
const (
	maxScannerImportBytes      = 2_000_000
	ScannerImportEnvelopeBytes = 2*maxScannerImportBytes + 65_536
)

// mcpInfo mirrors GET /api/mcp ({...MCP_SERVER_INFO, transport, ...}).
type mcpInfo struct {
	Name            string `json:"name"`
	Version         string `json:"version"`
	Transport       string `json:"transport"`
	ProtocolVersion string `json:"protocolVersion"`
	Endpoint        string `json:"endpoint"`
	Authentication  string `json:"authentication"`
}

func mcpGet(w http.ResponseWriter, _ *http.Request) {
	httpx.WriteJSON(w, http.StatusOK, mcpInfo{
		Name:            mcp.ServerName,
		Version:         mcp.ServerVersion,
		Transport:       "jsonrpc",
		ProtocolVersion: mcp.ProtocolVersion,
		Endpoint:        "/api/mcp",
		Authentication:  "Bearer dd_pat_ or dd_svc_ API key",
	})
}

// mcpOptions mirrors Next's automatic OPTIONS for a GET+POST route.
func mcpOptions(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Allow", "GET, HEAD, OPTIONS, POST")
	w.WriteHeader(http.StatusNoContent)
}

// mcpMethodNotAllowed mirrors handleMethodNotAllowedResponse in Next's
// auto-implement-methods.js: `new Response(null, {status: 405})`.
func mcpMethodNotAllowed(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusMethodNotAllowed)
}

// mcpUnknownMethod mirrors AppRouteRouteModule.resolveHandler for a method
// outside HTTP_METHODS: `new Response(null, {status: 400})`.
func mcpUnknownMethod(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusBadRequest)
}

// apiFactory builds the loopback /api/v1 client for one request. Tests
// replace it.
type apiFactory func(r *http.Request, token string) mcp.API

func loopbackAPI(port string) apiFactory {
	return func(r *http.Request, token string) mcp.API {
		// Deliberate hardening over TS: forward to the port this request
		// actually arrived on (the connection's local address), never a
		// port named by the client. TS took an explicit loopback port from
		// the Host header, so a key holder could aim its bearer at any
		// 127.0.0.1 port and use the differing errors as a port probe; it
		// also broke behind port mapping (-p 8080:3000 + Host
		// localhost:8080).
		if addr, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
			if _, local, err := net.SplitHostPort(addr.String()); err == nil && local != "" && local != "0" {
				return mcp.NewClient(mcp.InternalLoopbackOrigin("", local), token)
			}
		}
		// No listener (handler called directly): TS behaviour. Host and
		// X-Forwarded-Host are never trusted for the host, only for an
		// explicit loopback port.
		requestURL := "http://" + r.Host + r.URL.RequestURI()
		return mcp.NewClient(mcp.InternalLoopbackOrigin(requestURL, port), token)
	}
}

type mcpHandler struct {
	authenticate func(r *http.Request) (authz.Actor, error)
	api          apiFactory
	audit        *audit.Logger
	db           *db.DB
}

func newMCPHandler(d *app.Deps) *mcpHandler {
	return &mcpHandler{
		authenticate: d.Auth.RequireBearer,
		api:          loopbackAPI(d.Config.Port),
		audit:        d.Audit,
		db:           d.DB,
	}
}

func (h *mcpHandler) auditLogger() *audit.Logger {
	if h.audit != nil {
		return h.audit
	}
	if h.db != nil {
		return &audit.Logger{DB: h.db}
	}
	return nil
}

func (h *mcpHandler) post(w http.ResponseWriter, r *http.Request) {
	httpx.NoStore(w)
	principal, err := h.authenticate(r)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	token := authz.BearerToken(r)
	if token == "" {
		httpx.WriteError(w, r, apperr.APIAuth("Bearer API key is required", http.StatusUnauthorized, ""))
		return
	}
	// Not wrapped in a tenant scope: tools call /api/v1 over HTTP, and those
	// handlers scope their own work. A transaction here would be held open
	// across the loopback requests.
	api := h.api(r, token)
	body, err := httpx.ReadBody(r, ScannerImportEnvelopeBytes)
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	// TextDecoder("utf-8", {fatal: true}) strips one leading BOM.
	body = bytes.TrimPrefix(body, []byte("\xef\xbb\xbf"))
	if !utf8.Valid(body) {
		httpx.WriteError(w, r, apperr.InvalidJSON())
		return
	}
	payload, err := jsonv.Decode(body)
	if err != nil {
		httpx.WriteError(w, r, apperr.InvalidJSON())
		return
	}
	response, err := mcp.Handle(r.Context(), payload, api, mcp.Principal{Scopes: principal.Scopes}, mcp.Options{
		AllowFilePath: false,
		OnRefusal: func(_ context.Context, toolName, reason string) {
			audit.RecordInBandRefusal(
				h.auditLogger(),
				r,
				principal.OrganisationID,
				principal.UserID,
				principal.ServiceAccountID,
				"mcp_tool",
				toolName,
				http.StatusForbidden,
				map[string]any{"tool": toolName, "reason": reason},
			)
		},
	})
	if err != nil {
		httpx.WriteError(w, r, err)
		return
	}
	if response == nil || mcp.IsNotification(payload) {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(jsonv.Stringify(response, "")))
}
