package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"

	"dingodocs/internal/app/tooling/jsonv"
)

// Port of src/mcp/server.ts: the stdio MCP server (`pnpm mcp`, now
// `dingodocs mcp`). The TS server used @modelcontextprotocol/sdk 1.32's
// McpServer + StdioServerTransport; this reproduces the wire behaviour that
// matters to clients (captured from the TS server, see stdio_test.go):
//
//   - newline-delimited JSON-RPC on stdin/stdout; lines that are not a valid
//     JSON-RPC request/notification are ignored (the SDK only reports them
//     to an unset onerror);
//   - initialize negotiates the protocol version (requested version when
//     supported, else 2025-11-25); capabilities {tools:{listChanged:true}};
//     no instructions;
//   - tools/list returns every tool (no scope filtering: the REST API
//     enforces scopes) with the SDK's draft-07 input schemas and
//     execution.taskSupport "forbidden";
//   - tools/call validates arguments ("MCP error -32602: ..." tool errors),
//     allows filePath (the server runs beside the scanner) and returns
//     JSON.stringify(data, null, 2) text;
//   - unknown methods are -32601 "Method not found"; malformed params are
//     -32603 with the zod issue list as the message.

// LatestProtocolVersion / SupportedProtocolVersions mirror the SDK.
const LatestProtocolVersion = "2025-11-25"

var SupportedProtocolVersions = []string{LatestProtocolVersion, "2025-06-18", "2025-03-26", "2024-11-05", "2024-10-07"}

// StdioServer serves MCP over a reader/writer pair.
type StdioServer struct {
	API API
	// Stderr receives one line per failed tool call, as withErrors in
	// src/mcp/server.ts did with console.error(error). nil discards.
	Stderr io.Writer

	mu      sync.Mutex
	wg      sync.WaitGroup
	semOnce sync.Once
	sem     chan struct{}
}

// maxStdioLineBytes caps a single newline-delimited JSON-RPC frame on stdio.
const (
	maxStdioLineBytes       = 16 << 20
	maxStdioConcurrentTools = 16
)

func (s *StdioServer) toolSemaphore() chan struct{} {
	s.semOnce.Do(func() {
		s.sem = make(chan struct{}, maxStdioConcurrentTools)
	})
	return s.sem
}

// ErrStdioLineTooLong is returned when a stdio frame exceeds maxStdioLineBytes.
var ErrStdioLineTooLong = errors.New("stdio message exceeded size limit")

func readLineLimited(r *bufio.Reader, limit int) (string, error) {
	var buf []byte
	for {
		chunk, err := r.ReadSlice('\n')
		if len(buf)+len(chunk) > limit {
			return "", ErrStdioLineTooLong
		}
		buf = append(buf, chunk...)
		if err == bufio.ErrBufferFull {
			continue
		}
		return string(buf), err
	}
}

// Serve reads requests until in is exhausted or ctx is done, then waits
// for in-flight tool calls.
func (s *StdioServer) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	reader := bufio.NewReaderSize(in, 1<<20)
	defer s.wg.Wait()
	for {
		line, err := readLineLimited(reader, maxStdioLineBytes)
		if len(line) > 0 && (err == nil || err == io.EOF) {
			if err == io.EOF && !strings.HasSuffix(line, "\n") {
				// The SDK only processes newline-terminated messages.
				return nil
			}
			s.dispatch(ctx, strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r"), out)
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		if ctx.Err() != nil {
			return nil
		}
	}
}

func (s *StdioServer) write(out io.Writer, msg *jsonv.Object) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _ = io.WriteString(out, jsonv.Stringify(msg, "")+"\n")
}

func validRequestID(v any) bool {
	switch t := v.(type) {
	case string:
		return true
	case json.Number:
		_, err := t.Int64()
		return err == nil
	}
	return false
}

// jsonrpcEnvelope reports whether msg matches the SDK's strict
// JSONRPCRequestSchema (isRequest) or JSONRPCNotificationSchema.
func jsonrpcEnvelope(msg any) (obj *jsonv.Object, isRequest, ok bool) {
	obj, isObj := msg.(*jsonv.Object)
	if !isObj {
		return nil, false, false
	}
	allowed := map[string]bool{"jsonrpc": true, "id": true, "method": true, "params": true}
	for _, m := range obj.Members {
		if !allowed[m.Key] {
			return nil, false, false
		}
	}
	if v, _ := obj.Get("jsonrpc"); v != "2.0" {
		return nil, false, false
	}
	if _, isString := mustGet(obj, "method").(string); !isString {
		return nil, false, false
	}
	if p, has := obj.Get("params"); has {
		if _, isObj := p.(*jsonv.Object); !isObj {
			return nil, false, false
		}
	}
	id, hasID := obj.Get("id")
	if hasID && !validRequestID(id) {
		return nil, false, false
	}
	return obj, hasID, true
}

func mustGet(o *jsonv.Object, key string) any {
	v, _ := o.Get(key)
	return v
}

func (s *StdioServer) dispatch(ctx context.Context, line string, out io.Writer) {
	decoded, err := jsonv.Decode([]byte(line))
	if err != nil {
		return
	}
	msg, isRequest, ok := jsonrpcEnvelope(decoded)
	if !ok || !isRequest {
		return // invalid lines and notifications get no response
	}
	id := mustGet(msg, "id")
	method := mustGet(msg, "method").(string)
	params, _ := mustGet(msg, "params").(*jsonv.Object)
	switch method {
	case "initialize":
		s.write(out, s.initialize(id, params))
	case "ping":
		s.write(out, stdioResult(id, &jsonv.Object{}))
	case "tools/list":
		s.write(out, stdioResult(id, jsonv.NewObject("tools", stdioToolList())))
	case "tools/call":
		if issues := callParamIssues(params); issues != nil {
			s.write(out, rpcError(id, -32603, zodIssuesJSON(issues)))
			return
		}
		sem := s.toolSemaphore()
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			return
		}
		s.wg.Add(1)
		go func() {
			defer func() {
				<-sem
				s.wg.Done()
			}()
			res := func() (result *jsonv.Object) {
				defer func() {
					if recover() != nil {
						result = stdioToolError("DingoDocs MCP request failed")
					}
				}()
				return s.callTool(ctx, params)
			}()
			s.write(out, stdioResult(id, res))
		}()
	default:
		s.write(out, rpcError(id, -32601, "Method not found"))
	}
}

// stdioResult mirrors the SDK's response key order: result, jsonrpc, id.
func stdioResult(id any, value any) *jsonv.Object {
	return jsonv.NewObject("result", value, "jsonrpc", "2.0", "id", id)
}

func (s *StdioServer) initialize(id any, params *jsonv.Object) *jsonv.Object {
	if issues := initializeParamIssues(params); issues != nil {
		return rpcError(id, -32603, zodIssuesJSON(issues))
	}
	requested, _ := params.Get("protocolVersion")
	version := LatestProtocolVersion
	if rs, ok := requested.(string); ok && contains(SupportedProtocolVersions, rs) {
		version = rs
	}
	return stdioResult(id, jsonv.NewObject(
		"protocolVersion", version,
		"capabilities", jsonv.NewObject("tools", jsonv.NewObject("listChanged", true)),
		"serverInfo", jsonv.NewObject("name", ServerName, "version", ServerVersion),
	))
}

func initializeParamIssues(params *jsonv.Object) []Issue {
	if params == nil {
		return []Issue{typeIssue("object", nil, false, []any{"params"})}
	}
	var issues []Issue
	if v, has := params.Get("protocolVersion"); !has || !isString(v) {
		issues = append(issues, typeIssue("string", v, has, []any{"params", "protocolVersion"}))
	}
	if v, has := params.Get("capabilities"); !has || !isObject(v) {
		issues = append(issues, typeIssue("object", v, has, []any{"params", "capabilities"}))
	}
	info, has := params.Get("clientInfo")
	if !has || !isObject(info) {
		issues = append(issues, typeIssue("object", info, has, []any{"params", "clientInfo"}))
	} else {
		for _, key := range []string{"name", "version"} {
			if v, has := info.(*jsonv.Object).Get(key); !has || !isString(v) {
				issues = append(issues, typeIssue("string", v, has, []any{"params", "clientInfo", key}))
			}
		}
	}
	return issues
}

func callParamIssues(params *jsonv.Object) []Issue {
	if params == nil {
		return []Issue{typeIssue("object", nil, false, []any{"params"})}
	}
	var issues []Issue
	if v, has := params.Get("name"); !has || !isString(v) {
		issues = append(issues, typeIssue("string", v, has, []any{"params", "name"}))
	}
	if v, has := params.Get("arguments"); has && !isObject(v) {
		issue := typeIssue("record", v, true, []any{"params", "arguments"})
		issues = append(issues, issue)
	}
	return issues
}

func isString(v any) bool { _, ok := v.(string); return ok }
func isObject(v any) bool { _, ok := v.(*jsonv.Object); return ok }

func stdioToolList() []any {
	tools := make([]any, 0, len(Tools))
	for _, t := range Tools {
		tools = append(tools, jsonv.NewObject(
			"name", t.Name,
			"title", t.Title,
			"description", t.Description,
			"inputSchema", t.InputSchema.JSONSchema(SchemaStdio),
			"annotations", t.Annotations.object(),
			"execution", jsonv.NewObject("taskSupport", "forbidden"),
		))
	}
	return tools
}

// logToolError mirrors console.error(error) for an Error: Node prints
// "<name>: <message>" followed by the stack, which Go cannot reproduce.
// Input-validation errors never reached withErrors (the SDK rejected them
// first), so they are not logged here either.
func (s *StdioServer) logToolError(err error) {
	if s.Stderr == nil {
		return
	}
	name := "Error"
	var human *HumanDecisionRequiredError
	if errors.As(err, &human) {
		name = "HumanDecisionRequiredError"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _ = fmt.Fprintf(s.Stderr, "%s: %s\n", name, errorMessage(err))
}

func stdioToolError(message string) *jsonv.Object {
	return jsonv.NewObject(
		"content", []any{jsonv.NewObject("type", "text", "text", message)},
		"isError", true,
	)
}

func (s *StdioServer) callTool(ctx context.Context, params *jsonv.Object) *jsonv.Object {
	name := mustGet(params, "name").(string)
	tool := GetTool(name)
	if tool == nil {
		return stdioToolError("MCP error -32602: Tool " + name + " not found")
	}
	var args any = &jsonv.Object{}
	if v, has := params.Get("arguments"); has {
		args = v
	}
	parsed, issues := tool.InputSchema.Parse(args)
	if issues != nil {
		lines := make([]string, len(issues))
		for i, is := range issues {
			if len(is.Path) == 0 {
				lines[i] = is.Message
			} else {
				lines[i] = is.Message + " at " + DotPath(is.Path)
			}
		}
		return stdioToolError("MCP error -32602: Input validation error: Invalid arguments for tool " + name + ": " + strings.Join(lines, "\n"))
	}
	data, err := tool.Call(ctx, s.API, parsed.(*jsonv.Object))
	if err != nil {
		s.logToolError(err)
		return stdioToolError(errorMessage(err))
	}
	text := jsonv.Stringify(data, "  ")
	if data == jsonv.Undefined {
		text = "undefined"
	}
	return jsonv.NewObject("content", []any{jsonv.NewObject("type", "text", "text", text)})
}
