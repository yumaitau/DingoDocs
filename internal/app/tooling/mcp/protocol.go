package mcp

import (
	"context"
	"errors"
	"strings"

	"dingodocs/internal/app/tooling/jsonv"
)

// Port of src/mcp/protocol.ts: the HTTP JSON-RPC handler used by /api/mcp.

// ProtocolVersion / ServerName / ServerVersion mirror MCP_PROTOCOL_VERSION
// and MCP_SERVER_INFO.
const (
	ProtocolVersion = "2024-11-05"
	ServerName      = "dingodocs"
	ServerVersion   = "0.1.0"
)

// Instructions is the initialize instructions text (HTTP only).
const Instructions = "DingoDocs MCP is a facade over the tenant-scoped REST API. Scanner ingest creates draft findings, testing-journal notes, and timeline events. Findings are never auto-published. Approval and publication are human decisions; use the DingoDocs UI."

// Principal mirrors McpPrincipal.
type Principal struct{ Scopes []string }

// Options mirrors the handleMcpJsonRpc options.
type Options struct {
	AllowFilePath bool
	// OnRefusal is invoked when an authenticated MCP tool call is rejected for
	// missing scopes or a forbidden agent workflow transition.
	OnRefusal func(ctx context.Context, tool, reason string)
}

// ErrNullRequest is the TypeError TS throws reading `request.id` of a JSON
// `null` body; the route maps it to a 500 envelope.
var ErrNullRequest = errors.New("Cannot read properties of null (reading 'id')")

// IsNotification mirrors isJsonRpcNotification (value.id === undefined):
// true for any decoded value without an "id" property.
func IsNotification(request any) bool {
	obj, ok := request.(*jsonv.Object)
	if !ok {
		return true
	}
	_, has := obj.Get("id")
	return !has
}

func prop(v any, key string) (any, bool) {
	obj, ok := v.(*jsonv.Object)
	if !ok {
		return nil, false
	}
	return obj.Get(key)
}

// Handle mirrors handleMcpJsonRpc. It returns nil for notifications. The
// returned value is ready for jsonv.Stringify.
func Handle(ctx context.Context, request any, api API, principal Principal, opts Options) (*jsonv.Object, error) {
	if request == nil {
		return nil, ErrNullRequest
	}
	id, hasID := prop(request, "id")
	if !hasID || id == nil {
		id = nil
	}
	version, _ := prop(request, "jsonrpc")
	method, hasMethod := prop(request, "method")
	if version != "2.0" || !hasMethod || !jsonv.Truthy(method) {
		return rpcError(id, -32600, "Invalid Request"), nil
	}
	if IsNotification(request) {
		return nil, nil
	}
	methodName := jsonv.JSString(method)
	switch method {
	case "initialize":
		return rpcResult(id, jsonv.NewObject(
			"protocolVersion", ProtocolVersion,
			"capabilities", jsonv.NewObject("tools", jsonv.NewObject("listChanged", false)),
			"serverInfo", jsonv.NewObject("name", ServerName, "version", ServerVersion),
			"instructions", Instructions,
		)), nil
	case "ping":
		return rpcResult(id, &jsonv.Object{}), nil
	case "tools/list":
		tools := []any{}
		for _, t := range Tools {
			if len(hasScopes(principal.Scopes, t.RequiredScopes)) > 0 {
				continue
			}
			tools = append(tools, jsonv.NewObject(
				"name", t.Name,
				"title", t.Title,
				"description", t.Description,
				"inputSchema", t.InputSchema.JSONSchema(SchemaHTTP),
				"annotations", t.Annotations.object(),
			))
		}
		return rpcResult(id, jsonv.NewObject("tools", tools)), nil
	case "tools/call":
		params, _ := prop(request, "params")
		name := ""
		if v, has := prop(params, "name"); has && v != nil {
			name = jsonv.JSString(v)
		}
		tool := GetTool(name)
		if tool == nil {
			return rpcError(id, -32601, "Unknown tool: "+name), nil
		}
		return rpcResult(id, callTool(ctx, tool, params, api, principal, opts)), nil
	}
	return rpcError(id, -32601, "Method not found: "+methodName), nil
}

func callTool(ctx context.Context, tool *Tool, params any, api API, principal Principal, opts Options) *jsonv.Object {
	if missing := hasScopes(principal.Scopes, tool.RequiredScopes); len(missing) > 0 {
		reason := "API key does not grant " + strings.Join(missing, ", ")
		if opts.OnRefusal != nil {
			opts.OnRefusal(ctx, tool.Name, reason)
		}
		return TextResult(reason, true)
	}
	var rawArgs any = &jsonv.Object{}
	if args, ok := prop(params, "arguments"); ok && jsonv.Truthy(args) {
		switch args.(type) {
		case *jsonv.Object, []any:
			rawArgs = args
		}
	}
	filePath, _ := prop(rawArgs, "filePath")
	if _, isString := filePath.(string); !opts.AllowFilePath && isString {
		return TextResult("filePath is only supported on the stdio MCP server running beside the scanner", true)
	}
	status, _ := prop(rawArgs, "status")
	if err := AssertAgentTransitionTarget(tool.Name, status); err != nil {
		if opts.OnRefusal != nil {
			opts.OnRefusal(ctx, tool.Name, err.Error())
		}
		return TextResult(err.Error(), true)
	}
	parsed, issues := tool.InputSchema.Parse(rawArgs)
	if issues != nil {
		messages := make([]string, len(issues))
		for i, is := range issues {
			messages[i] = is.Message
		}
		msg := strings.Join(messages, "; ")
		if msg == "" {
			msg = "Invalid tool arguments"
		}
		return TextResult(msg, true)
	}
	data, err := tool.Call(ctx, api, parsed.(*jsonv.Object))
	if err != nil {
		return TextResult(errorMessage(err), true)
	}
	return TextResult(data, false)
}

func errorMessage(err error) string {
	if err == nil || err.Error() == "" {
		return "DingoDocs MCP request failed"
	}
	return err.Error()
}

// TextResult mirrors textResult(data, isError).
func TextResult(data any, isError bool) *jsonv.Object {
	text, ok := data.(string)
	if !ok {
		text = jsonv.Stringify(data, "  ")
	}
	return jsonv.NewObject(
		"content", []any{jsonv.NewObject("type", "text", "text", text)},
		"isError", isError,
	)
}

func rpcResult(id any, value any) *jsonv.Object {
	return jsonv.NewObject("jsonrpc", "2.0", "id", id, "result", value)
}

func rpcError(id any, code int, message string) *jsonv.Object {
	return jsonv.NewObject("jsonrpc", "2.0", "id", id, "error", jsonv.NewObject("code", code, "message", message))
}
