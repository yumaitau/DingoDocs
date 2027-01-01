package mcp

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"dingodocs/internal/app/tooling/jsonv"
)

// Port of src/mcp/client.ts: DingoDocsApiClient, a thin /api/v1 client used
// by both MCP transports. Responses keep the REST body's key order because
// tool results are JSON.stringify(data, null, 2) of the `data` field.

// API is what the tool catalog calls. *Client implements it; tests use fakes.
type API interface {
	ListEngagements(ctx context.Context, page string) (any, error)
	GetEngagement(ctx context.Context, engagementID string) (any, error)
	UpdateEngagement(ctx context.Context, engagementID string, patch *jsonv.Object) (any, error)
	ListFindings(ctx context.Context, engagementID, page string) (any, error)
	GetFinding(ctx context.Context, findingID string) (any, error)
	CreateFinding(ctx context.Context, input *jsonv.Object) (any, error)
	UpdateFinding(ctx context.Context, findingID string, patch *jsonv.Object) (any, error)
	ListNotes(ctx context.Context, engagementID, page string) (any, error)
	AddNote(ctx context.Context, input *jsonv.Object) (any, error)
	ListTimeline(ctx context.Context, input *jsonv.Object) (any, error)
	AddTimelineEntry(ctx context.Context, input *jsonv.Object) (any, error)
	ListAssets(ctx context.Context, engagementID, page string) (any, error)
	CreateAsset(ctx context.Context, input *jsonv.Object) (any, error)
	ListScope(ctx context.Context, engagementID string) (any, error)
	IngestScannerResults(ctx context.Context, input *jsonv.Object, mode string) (any, error)
	CaptureEvidence(ctx context.Context, input *jsonv.Object) (any, error)
	LinkEvidence(ctx context.Context, findingID string, evidenceIDs []any) (any, error)
	ListTemplates(ctx context.Context, q string, approvedOnly bool, page string) (any, error)
	GetTemplate(ctx context.Context, templateID string) (any, error)
	CreateFindingFromTemplate(ctx context.Context, input *jsonv.Object) (any, error)
	CreateReport(ctx context.Context, input *jsonv.Object) (any, error)
	TransitionReport(ctx context.Context, reportID, status string) (any, error)
	ExportReport(ctx context.Context, reportID, format string) (any, error)
	ListTasks(ctx context.Context, engagementID, page string) (any, error)
	CreateTask(ctx context.Context, input *jsonv.Object) (any, error)
	UpdateTask(ctx context.Context, taskID string, patch *jsonv.Object) (any, error)
	TransitionFinding(ctx context.Context, findingID, status string, reason any) (any, error)
	RequestRetest(ctx context.Context, findingID, notes string) (any, error)
	CompleteRunbookStep(ctx context.Context, input *jsonv.Object) (any, error)
	LogTime(ctx context.Context, input *jsonv.Object) (any, error)
}

// Client is DingoDocsApiClient.
type Client struct {
	BaseURL string
	APIKey  string
	HTTP    *http.Client
	// ReadFile reads local files for filePath arguments (stdio only).
	ReadFile func(path string) ([]byte, error)
}

var _ API = (*Client)(nil)

var loopbackHosts = map[string]bool{"127.0.0.1": true, "localhost": true, "::1": true, "[::1]": true}

var digitsOnly = regexp.MustCompile(`^\d+$`)

func isValidPort(raw string) bool {
	if !digitsOnly.MatchString(raw) {
		return false
	}
	n, err := strconv.Atoi(raw)
	return err == nil && n >= 1 && n <= 65535
}

// InternalLoopbackOrigin mirrors internalLoopbackOrigin(requestUrl, envPort):
// the trusted origin for in-process /api/mcp -> /api/v1 forwarding. It never
// trusts an external Host header (SSRF / bearer-token forwarding).
func InternalLoopbackOrigin(requestURL, envPort string) string {
	port := "3000"
	if isValidPort(envPort) {
		port = envPort
	}
	if parsed, err := url.Parse(requestURL); err == nil && parsed.Scheme != "" {
		if loopbackHosts[strings.ToLower(parsed.Hostname())] && isValidPort(parsed.Port()) {
			port = parsed.Port()
		}
	}
	return "http://127.0.0.1:" + port
}

// ErrMissingURL / ErrMissingKey mirror fromEnvironment's errors.
var (
	ErrMissingURL = errors.New("DINGODOCS_URL (or DINGODOCS_API_URL) is required")
	ErrMissingKey = errors.New("DINGODOCS_API_KEY is required")
)

var trailingSlashes = regexp.MustCompile(`/+$`)

// FromEnvironment mirrors DingoDocsApiClient.fromEnvironment().
func FromEnvironment(getenv func(string) string) (*Client, error) {
	base := getenv("DINGODOCS_URL")
	if base == "" {
		base = getenv("DINGODOCS_API_URL")
	}
	base = trailingSlashes.ReplaceAllString(base, "")
	key := getenv("DINGODOCS_API_KEY")
	if base == "" {
		return nil, ErrMissingURL
	}
	if key == "" {
		return nil, ErrMissingKey
	}
	return NewClient(base, key), nil
}

// maxAPIResponseBytes caps REST responses buffered by the MCP client.
const (
	maxAPIResponseBytes   = 32 << 20
	maxLocalEvidenceBytes = 104_857_600
)

func newMCPHTTPTransport() *http.Transport {
	var tr *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		tr = base.Clone()
	} else {
		tr = &http.Transport{}
	}
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	} else {
		tr.TLSClientConfig = tr.TLSClientConfig.Clone()
		if tr.TLSClientConfig.MinVersion < tls.VersionTLS12 {
			tr.TLSClientConfig.MinVersion = tls.VersionTLS12
		}
	}
	return tr
}

var defaultMCPHTTPClient = &http.Client{
	Timeout:   30 * time.Second,
	Transport: newMCPHTTPTransport(),
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

// NewClient builds a client with a 30 s per-request timeout
// (AbortSignal.timeout(30_000)).
func NewClient(baseURL, apiKey string) *Client {
	return &Client{BaseURL: trailingSlashes.ReplaceAllString(baseURL, ""), APIKey: apiKey, HTTP: defaultMCPHTTPClient}
}

func withoutKey(o *jsonv.Object, keys ...string) *jsonv.Object {
	out := &jsonv.Object{}
	for _, m := range o.Members {
		skip := false
		for _, k := range keys {
			if m.Key == k {
				skip = true
			}
		}
		if !skip {
			out.Members = append(out.Members, m)
		}
	}
	return out
}

func str(o *jsonv.Object, key string) string {
	v, _ := o.Get(key)
	s, _ := v.(string)
	return s
}

func (c *Client) ListEngagements(ctx context.Context, page string) (any, error) {
	return c.requestPage(ctx, "engagements?"+listQuery("", page))
}

func (c *Client) GetEngagement(ctx context.Context, id string) (any, error) {
	return c.request(ctx, "engagements/"+url.PathEscape(id), "GET", nil, "")
}

func (c *Client) UpdateEngagement(ctx context.Context, id string, patch *jsonv.Object) (any, error) {
	return c.jsonRequest(ctx, "engagements/"+url.PathEscape(id), "PATCH", patch)
}

// The list calls return {data, pagination}; page "" asks for the first page.
func pageQuery(page string) string {
	if page == "" {
		return ""
	}
	return "?page=" + url.QueryEscape(page)
}

func listQuery(engagementID, page string) string {
	q := "pageSize=100"
	if engagementID != "" {
		q += "&engagementId=" + url.QueryEscape(engagementID)
	}
	if page != "" {
		q += "&page=" + url.QueryEscape(page)
	}
	return q
}

func (c *Client) ListFindings(ctx context.Context, engagementID, page string) (any, error) {
	return c.requestPage(ctx, "findings?"+listQuery(engagementID, page))
}

func (c *Client) GetFinding(ctx context.Context, id string) (any, error) {
	return c.request(ctx, "findings/"+url.PathEscape(id), "GET", nil, "")
}

func (c *Client) CreateFinding(ctx context.Context, input *jsonv.Object) (any, error) {
	return c.jsonRequest(ctx, "findings", "POST", input)
}

func (c *Client) UpdateFinding(ctx context.Context, id string, patch *jsonv.Object) (any, error) {
	return c.jsonRequest(ctx, "findings/"+url.PathEscape(id), "PATCH", patch)
}

func (c *Client) ListNotes(ctx context.Context, engagementID, page string) (any, error) {
	return c.requestPage(ctx, "engagements/"+url.PathEscape(engagementID)+"/notes"+pageQuery(page))
}

// AddNote sends {kind:"testing_journal", visibility:"team", ...body}.
func (c *Client) AddNote(ctx context.Context, input *jsonv.Object) (any, error) {
	body := jsonv.NewObject("kind", "testing_journal", "visibility", "team")
	for _, m := range withoutKey(input, "engagementId").Members {
		body.Set(m.Key, m.Value)
	}
	return c.jsonRequest(ctx, "engagements/"+url.PathEscape(str(input, "engagementId"))+"/notes", "POST", body)
}

func (c *Client) ListTimeline(ctx context.Context, input *jsonv.Object) (any, error) {
	query := url.Values{}
	for _, key := range []string{"operator", "sourceHost", "destinationHost", "tool", "page", "pageSize"} {
		if value, ok := input.Get(key); ok {
			query.Set(key, jsonv.JSString(value))
		}
	}
	path := "engagements/" + url.PathEscape(str(input, "engagementId")) + "/timeline"
	if len(query) > 0 {
		path += "?" + query.Encode()
	}
	return c.requestPage(ctx, path)
}

func (c *Client) AddTimelineEntry(ctx context.Context, input *jsonv.Object) (any, error) {
	return c.jsonRequest(ctx, "engagements/"+url.PathEscape(str(input, "engagementId"))+"/timeline", "POST", withoutKey(input, "engagementId"))
}

func (c *Client) ListAssets(ctx context.Context, engagementID, page string) (any, error) {
	return c.requestPage(ctx, "engagements/"+url.PathEscape(engagementID)+"/assets"+pageQuery(page))
}

func (c *Client) CreateAsset(ctx context.Context, input *jsonv.Object) (any, error) {
	return c.jsonRequest(ctx, "engagements/"+url.PathEscape(str(input, "engagementId"))+"/assets", "POST", withoutKey(input, "engagementId"))
}

func (c *Client) ListScope(ctx context.Context, engagementID string) (any, error) {
	return c.request(ctx, "engagements/"+url.PathEscape(engagementID)+"/scope", "GET", nil, "")
}

// errExactlyOne mirrors "Provide exactly one of content or filePath".
var errExactlyOne = errors.New("Provide exactly one of content or filePath")

func readFileBounded(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st, err := f.Stat(); err == nil && st.IsDir() {
		return nil, &os.PathError{Op: "open", Path: path, Err: errors.New("is a directory")}
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	return data, nil
}

func (c *Client) readLocal(path string, maxBytes int64) ([]byte, error) {
	var (
		data []byte
		err  error
	)
	if c.ReadFile != nil {
		data, err = c.ReadFile(path)
	} else {
		data, err = readFileBounded(path, maxBytes)
	}
	if err != nil {
		// Node: "ENOENT: no such file or directory, open '<path>'".
		var pe *os.PathError
		if errors.As(err, &pe) {
			return nil, fmt.Errorf("%s, open '%s'", nodeErrno(pe.Err), path)
		}
		return nil, err
	}
	if maxBytes > 0 && int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("File exceeds maximum allowed size (%d bytes)", maxBytes)
	}
	return data, nil
}

func nodeErrno(err error) string {
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "ENOENT: no such file or directory"
	case errors.Is(err, os.ErrPermission):
		return "EACCES: permission denied"
	}
	if strings.Contains(err.Error(), "is a directory") {
		return "EISDIR: illegal operation on a directory"
	}
	return err.Error()
}

// IngestScannerResults mirrors ingestScannerResults({...input, mode}).
func (c *Client) IngestScannerResults(ctx context.Context, input *jsonv.Object, mode string) (any, error) {
	content, filePath := str(input, "content"), str(input, "filePath")
	if (content != "") == (filePath != "") {
		return nil, errExactlyOne
	}
	if filePath != "" {
		data, err := c.readLocal(filePath, maxScannerImportBytes)
		if err != nil {
			return nil, err
		}
		content = decodeUTF8(data)
	}
	filename := str(input, "filename")
	if _, has := input.Get("filename"); !has {
		if filePath != "" {
			filename = filepath.Base(filePath)
		} else {
			filename = "scanner-output.txt"
		}
	}
	if mode == "" {
		mode = "ingest"
	}
	attempt, _ := input.Get("attemptId")
	if attempt == nil {
		attempt = jsonv.Undefined
	}
	body := jsonv.NewObject(
		"adapter", str(input, "adapter"),
		"attemptId", attempt,
		"filename", filename,
		"content", content,
		"mode", mode,
	)
	if combine, has := input.Get("combine"); has {
		body.Set("combine", combine)
	}
	return c.jsonRequest(ctx, "engagements/"+url.PathEscape(str(input, "engagementId"))+"/imports", "POST", body)
}

// CaptureEvidence uploads one file as multipart `files`.
func (c *Client) CaptureEvidence(ctx context.Context, input *jsonv.Object) (any, error) {
	content, filePath := str(input, "content"), str(input, "filePath")
	if (content != "") == (filePath != "") {
		return nil, errExactlyOne
	}
	filename := str(input, "filename")
	if _, has := input.Get("filename"); !has {
		if filePath != "" {
			filename = filepath.Base(filePath)
		} else {
			filename = "terminal-output.txt"
		}
	}
	mediaType := str(input, "mediaType")
	if _, has := input.Get("mediaType"); !has {
		mediaType = "text/plain"
	}
	data := []byte(content)
	if filePath != "" {
		var err error
		if data, err = c.readLocal(filePath, maxLocalEvidenceBytes); err != nil {
			return nil, err
		}
	}
	// new File([bytes], filename, {type: mediaType}) appended to FormData,
	// encoded by undici.
	form := newUndiciForm()
	if err := form.file("files", filename, mediaType, data); err != nil {
		return nil, err
	}
	cls := str(input, "classification")
	reason := strings.TrimSpace(str(input, "restrictionReason"))
	if cls == "" {
		if reason != "" {
			cls = "restricted"
		} else {
			cls = "internal"
		}
	}
	_ = form.field("classification", cls)
	if rawReason := str(input, "restrictionReason"); rawReason != "" {
		_ = form.field("restrictionReason", rawReason)
	}
	body, contentType, err := form.close()
	if err != nil {
		return nil, err
	}
	status, parsed, err := c.requestRaw(ctx, "engagements/"+url.PathEscape(str(input, "engagementId"))+"/evidence", "POST", body, contentType)
	if err != nil {
		return nil, err
	}
	obj, isObj := parsed.(*jsonv.Object)
	if status < 200 || status >= 300 {
		if isObj {
			if msg := apiErrorMessage(obj); msg != "" {
				return nil, errors.New(msg)
			}
			if msg := uploadResultError(obj); msg != "" {
				return nil, errors.New(msg)
			}
		}
		return nil, fmt.Errorf("DingoDocs API request failed with %d", status)
	}
	if !isObj {
		return nil, errors.New("DingoDocs API returned an invalid response")
	}
	if data, has := obj.Get("data"); has {
		return data, nil
	}
	if results, has := obj.Get("results"); has {
		if arr, isArr := results.([]any); isArr && len(arr) == 1 {
			if item, isItem := arr[0].(*jsonv.Object); isItem {
				if okVal, hasOK := item.Get("ok"); hasOK && !jsonv.Truthy(okVal) {
					if msg, _ := item.Get("error"); jsonv.Truthy(msg) {
						return nil, errors.New(jsonv.JSString(msg))
					}
					return nil, errors.New("Evidence upload failed")
				}
				return item, nil
			}
		}
		return results, nil
	}
	return nil, errors.New("DingoDocs API returned an invalid response")
}

func (c *Client) LinkEvidence(ctx context.Context, findingID string, evidenceIDs []any) (any, error) {
	return c.jsonRequest(ctx, "findings/"+url.PathEscape(findingID)+"/evidence", "POST", jsonv.NewObject("evidenceIds", evidenceIDs))
}

func (c *Client) ListTemplates(ctx context.Context, q string, approvedOnly bool, page string) (any, error) {
	var parts []string
	if q != "" {
		parts = append(parts, "q="+formEscape(q))
	}
	if approvedOnly {
		parts = append(parts, "approvedOnly=true")
	}
	if page != "" {
		parts = append(parts, "page="+url.QueryEscape(page))
	}
	suffix := ""
	if len(parts) > 0 {
		suffix = "?" + strings.Join(parts, "&")
	}
	return c.requestPage(ctx, "templates"+suffix)
}

// formEscape mirrors URLSearchParams serialisation (application/x-www-form-urlencoded).
func formEscape(s string) string { return url.QueryEscape(s) }

func (c *Client) GetTemplate(ctx context.Context, id string) (any, error) {
	return c.request(ctx, "templates/"+url.PathEscape(id), "GET", nil, "")
}

func (c *Client) CreateFindingFromTemplate(ctx context.Context, input *jsonv.Object) (any, error) {
	return c.jsonRequest(ctx, "findings/from-template", "POST", input)
}

func (c *Client) CreateReport(ctx context.Context, input *jsonv.Object) (any, error) {
	return c.jsonRequest(ctx, "reports", "POST", input)
}

func (c *Client) TransitionReport(ctx context.Context, id, status string) (any, error) {
	return c.jsonRequest(ctx, "reports/"+url.PathEscape(id)+"/transition", "POST", jsonv.NewObject("status", status))
}

func (c *Client) ExportReport(ctx context.Context, id, format string) (any, error) {
	return c.jsonRequest(ctx, "reports/"+url.PathEscape(id)+"/export", "POST", jsonv.NewObject("format", format))
}

func (c *Client) ListTasks(ctx context.Context, engagementID, page string) (any, error) {
	return c.requestPage(ctx, "tasks?"+listQuery(engagementID, page))
}

func (c *Client) CreateTask(ctx context.Context, input *jsonv.Object) (any, error) {
	return c.jsonRequest(ctx, "tasks", "POST", input)
}

func (c *Client) UpdateTask(ctx context.Context, id string, patch *jsonv.Object) (any, error) {
	return c.jsonRequest(ctx, "tasks/"+url.PathEscape(id), "PATCH", patch)
}

// TransitionFinding sends {status, reason}; reason may be jsonv.Undefined
// (omitted, like JSON.stringify of undefined).
func (c *Client) TransitionFinding(ctx context.Context, id, status string, reason any) (any, error) {
	if reason == nil {
		reason = jsonv.Undefined
	}
	return c.jsonRequest(ctx, "findings/"+url.PathEscape(id)+"/transition", "POST", jsonv.NewObject("status", status, "reason", reason))
}

func (c *Client) RequestRetest(ctx context.Context, id, notes string) (any, error) {
	body := &jsonv.Object{}
	if notes != "" {
		body.Set("notes", notes)
	}
	return c.jsonRequest(ctx, "findings/"+url.PathEscape(id)+"/retest", "POST", body)
}

func (c *Client) CompleteRunbookStep(ctx context.Context, input *jsonv.Object) (any, error) {
	path := "engagements/" + url.PathEscape(str(input, "engagementId")) + "/runbook-steps/" + url.PathEscape(str(input, "stepId"))
	return c.jsonRequest(ctx, path, "POST", withoutKey(input, "engagementId", "stepId"))
}

func (c *Client) LogTime(ctx context.Context, input *jsonv.Object) (any, error) {
	return c.jsonRequest(ctx, "engagements/"+url.PathEscape(str(input, "engagementId"))+"/time", "POST", withoutKey(input, "engagementId"))
}

func (c *Client) jsonRequest(ctx context.Context, path, method string, body *jsonv.Object) (any, error) {
	return c.request(ctx, path, method, []byte(jsonv.Stringify(body, "")), "application/json")
}

func apiErrorMessage(obj *jsonv.Object) string {
	if e, has := obj.Get("error"); has {
		if eo, isEO := e.(*jsonv.Object); isEO {
			if msg, _ := eo.Get("message"); jsonv.Truthy(msg) {
				return jsonv.JSString(msg)
			}
		}
	}
	return ""
}

func uploadResultError(obj *jsonv.Object) string {
	results, has := obj.Get("results")
	if !has {
		return ""
	}
	arr, isArr := results.([]any)
	if !isArr || len(arr) == 0 {
		return ""
	}
	item, isItem := arr[0].(*jsonv.Object)
	if !isItem {
		return ""
	}
	if msg, _ := item.Get("error"); jsonv.Truthy(msg) {
		return jsonv.JSString(msg)
	}
	return ""
}

func (c *Client) requestRaw(ctx context.Context, path, method string, body []byte, contentType string) (int, any, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	base := trailingSlashes.ReplaceAllString(c.BaseURL, "")
	req, err := http.NewRequestWithContext(ctx, method, base+"/api/v1/"+path, reader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.APIKey)
	req.Header.Set("X-DingoDocs-Source", "mcp")
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	client := c.HTTP
	if client == nil {
		client = defaultMCPHTTPClient
	}
	res, err := client.Do(req)
	if err != nil {
		var ue *url.Error
		var ne net.Error
		if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ue) && ue.Timeout()) || (errors.As(err, &ne) && ne.Timeout()) {
			return 0, nil, errors.New("The operation was aborted due to timeout")
		}
		return 0, nil, errors.New("fetch failed")
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxAPIResponseBytes+1))
	if err != nil {
		return 0, nil, errors.New("fetch failed")
	}
	if len(raw) > maxAPIResponseBytes {
		return 0, nil, errors.New("DingoDocs API response exceeded size limit")
	}
	parsed, perr := jsonv.Decode(raw)
	if perr != nil {
		parsed = nil
	}
	return res.StatusCode, parsed, nil
}

func (c *Client) request(ctx context.Context, path, method string, body []byte, contentType string) (any, error) {
	obj, err := c.requestObject(ctx, path, method, body, contentType)
	if err != nil {
		return nil, err
	}
	data, _ := obj.Get("data")
	return data, nil
}

// requestPage keeps the pagination beside the data, so that a caller can see
// when it holds only part of a list.
func (c *Client) requestPage(ctx context.Context, path string) (any, error) {
	obj, err := c.requestObject(ctx, path, "GET", nil, "")
	if err != nil {
		return nil, err
	}
	data, _ := obj.Get("data")
	if pagination, ok := obj.Get("pagination"); ok {
		return jsonv.NewObject("data", data, "pagination", pagination), nil
	}
	// Servers before January 2027 cut assets, notes and templates without a
	// word, and some of them ignore page.
	if u, err := url.Parse(path); err == nil && u.Query().Has("page") {
		return nil, errors.New("This DingoDocs server can't return further pages of this list. Update the server")
	}
	if _, isList := data.([]any); isList {
		return jsonv.NewObject("data", data, "notice", "This DingoDocs server does not say how long the list is, so entries may be missing. Update the server"), nil
	}
	return data, nil
}

func (c *Client) requestObject(ctx context.Context, path, method string, body []byte, contentType string) (*jsonv.Object, error) {
	status, parsed, err := c.requestRaw(ctx, path, method, body, contentType)
	if err != nil {
		return nil, err
	}
	ok := status >= 200 && status < 300
	obj, isObj := parsed.(*jsonv.Object)
	if !ok {
		if isObj {
			if msg := apiErrorMessage(obj); msg != "" {
				return nil, errors.New(msg)
			}
		}
		return nil, fmt.Errorf("DingoDocs API request failed with %d", status)
	}
	if !isObj {
		return nil, errors.New("DingoDocs API returned an invalid response")
	}
	if _, has := obj.Get("data"); !has {
		return nil, errors.New("DingoDocs API returned an invalid response")
	}
	return obj, nil
}
