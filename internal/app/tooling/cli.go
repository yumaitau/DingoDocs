package tooling

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"dingodocs/internal/app/tooling/jsonv"
)

// Port of scripts/dingodocs.mjs: findings/templates YAML export-import and
// severity gates. HTTP (DINGODOCS_API_URL or DINGODOCS_URL + DINGODOCS_API_KEY)
// against /api/v1 is preferred; DATABASE_URL is the fallback. Output text,
// exit codes and the YAML dialect (key: value docs separated by ---) match
// the Node script.

var severityRank = map[string]int{"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

var findingFields = []string{
	"id", "engagementId", "identifier", "title", "severity", "status", "likelihood", "impact",
	"cvssVector", "cvssScore", "executiveSummary", "technicalDetail", "reproductionSteps",
	"proofOfConcept", "businessImpact", "technicalImpact", "remediation", "verificationGuidance",
	"cwe", "owasp", "cve",
}

var templateFields = []string{
	"id", "stableKey", "version", "title", "summary", "severity", "technicalDescription", "remediation", "reviewStatus",
}

const cliUsage = `dingodocs — findings YAML tooling for CI and agents

Usage:
  dingodocs export-findings --engagement <id> --out <file.yaml>
  dingodocs import-findings --file <file.yaml>
  dingodocs export-templates --out <file.yaml>
  dingodocs gate --file <file.yaml> --max-severity <level>

Severity order: informational < low < medium < high < critical

Transport (pick one):
  DINGODOCS_API_URL + DINGODOCS_API_KEY  → HTTP /api/v1 (preferred)
  DATABASE_URL                          → direct postgres
`

// cliEnv is the process surface a CLI command uses (injectable for tests).
type cliEnv struct {
	Getenv func(string) string
	Stdout io.Writer
	Stderr io.Writer
	Cwd    string
	HTTP   *http.Client
}

// exitCode ends a command with a status (process.exit).
type exitCode int

func (e exitCode) Error() string { return "exit status " + strconv.Itoa(int(e)) }

func (c *cliEnv) usage(code int) error {
	_, _ = io.WriteString(c.Stderr, cliUsage)
	return exitCode(code)
}

func (c *cliEnv) die(message string) error {
	_, _ = io.WriteString(c.Stderr, "error: "+message+"\n")
	return exitCode(1)
}

type cliArgs struct {
	values     map[string]string
	flags      map[string]bool // value-less flags (JS `true`)
	positional []string
}

// parseCLIArgs mirrors parseArgs(): "--key value" pairs; a flag without a
// value (or followed by another --flag) is `true`.
func parseCLIArgs(argv []string) cliArgs {
	a := cliArgs{values: map[string]string{}, flags: map[string]bool{}}
	for i := 0; i < len(argv); i++ {
		token := argv[i]
		if strings.HasPrefix(token, "--") {
			key := token[2:]
			if i+1 >= len(argv) || argv[i+1] == "" || strings.HasPrefix(argv[i+1], "--") {
				a.values[key] = "true"
				a.flags[key] = true
			} else {
				a.values[key] = argv[i+1]
				delete(a.flags, key)
				i++
			}
		} else {
			a.positional = append(a.positional, token)
		}
	}
	return a
}

// get is String(args[key]) for present keys ("" when absent).
func (a cliArgs) get(key string) string { return a.values[key] }

// path returns args[key] for fs calls; a boolean flag fails like Node's
// path.resolve(true).
func (a cliArgs) path(key string) (string, error) {
	if a.flags[key] {
		return "", errors.New(`The "paths[0]" argument must be of type string. Received type boolean (true)`)
	}
	return a.values[key], nil
}

const maxCLIResponseBytes = 64 << 20

func newCLIHTTPTransport() *http.Transport {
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

var defaultCLIHTTPClient = &http.Client{
	Timeout:   30 * time.Second,
	Transport: newCLIHTTPTransport(),
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

// cliCommand adapts a CLI function to Command.Run. Non-zero exits call
// os.Exit after the command wrote its own stderr (like process.exit).
func cliCommand(fn func(ctx context.Context, env *cliEnv, args cliArgs) error) func(ctx context.Context, args []string) error {
	return func(ctx context.Context, argv []string) error {
		cwd, _ := os.Getwd()
		env := &cliEnv{Getenv: os.Getenv, Stdout: os.Stdout, Stderr: os.Stderr, Cwd: cwd, HTTP: defaultCLIHTTPClient}
		code := runCLI(ctx, env, fn, argv)
		if code != 0 {
			os.Exit(code)
		}
		return nil
	}
}

// runCLI runs fn and maps errors to exit codes (main().catch → die).
func runCLI(ctx context.Context, env *cliEnv, fn func(ctx context.Context, env *cliEnv, args cliArgs) error, argv []string) int {
	args := parseCLIArgs(argv)
	var err error
	if args.values["help"] != "" || args.values["h"] != "" {
		err = env.usage(1)
	} else {
		err = fn(ctx, env, args)
	}
	if err == nil {
		return 0
	}
	var code exitCode
	if errors.As(err, &code) {
		return int(code)
	}
	var ec exitCode
	if errors.As(env.die(err.Error()), &ec) {
		return int(ec)
	}
	return 1
}

func (c *cliEnv) resolve(path string) string {
	if filepath.IsAbs(path) {
		return filepath.Clean(path)
	}
	return filepath.Join(c.Cwd, path)
}

// nodeFSError mirrors Node's fs error message ("ENOENT: no such file or
// directory, open '<path>'").
func nodeFSError(err error, path string) error {
	var pe *fs.PathError
	if !errors.As(err, &pe) {
		return err
	}
	code := pe.Err.Error()
	switch {
	case errors.Is(err, fs.ErrNotExist):
		code = "ENOENT: no such file or directory"
	case errors.Is(err, fs.ErrPermission):
		code = "EACCES: permission denied"
	case strings.Contains(code, "is a directory"):
		code = "EISDIR: illegal operation on a directory"
	}
	return fmt.Errorf("%s, open '%s'", code, path)
}

func (c *cliEnv) readFile(path string) (string, error) {
	abs := c.resolve(path)
	f, err := os.Open(abs)
	if err != nil {
		return "", nodeFSError(err, abs)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return "", nodeFSError(err, abs)
	}
	if info.IsDir() {
		return "", fmt.Errorf("EISDIR: illegal operation on a directory, open '%s'", abs)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxCLIResponseBytes+1))
	if err != nil {
		return "", nodeFSError(err, abs)
	}
	if len(data) > maxCLIResponseBytes {
		return "", fmt.Errorf("file '%s' exceeds maximum supported size (%d bytes)", abs, maxCLIResponseBytes)
	}
	// readFile(..., "utf8") strips a leading BOM and replaces invalid bytes.
	text := strings.TrimPrefix(string(data), "\uFEFF")
	return strings.ToValidUTF8(text, "�"), nil
}

func (c *cliEnv) writeFile(path, content string) error {
	abs := c.resolve(path)
	if err := os.WriteFile(abs, []byte(content), 0o600); err != nil {
		return nodeFSError(err, abs)
	}
	return nil
}

// yamlEscape mirrors yamlEscape(value).
var (
	yamlSpecial = regexp.MustCompile(`[:#\n\r"\\]`)
	yamlLeading = regexp.MustCompile("^[-?>|\\[{*&!%@`']")
)

func yamlEscape(text string) string {
	if text == "" || yamlSpecial.MatchString(text) || yamlLeading.MatchString(text) ||
		jsonv.Trim(text) != text || text == "true" || text == "false" || text == "null" {
		return jsonv.QuoteString(text)
	}
	return text
}

type yamlDoc struct {
	keys   []string
	values map[string]string
}

func (d *yamlDoc) set(key, value string) {
	if key == "__proto__" {
		return // assigning a string to __proto__ is a no-op in JS
	}
	if _, ok := d.values[key]; !ok {
		d.keys = append(d.keys, key)
	}
	d.values[key] = value
}

func (d *yamlDoc) get(key string) (string, bool) {
	v, ok := d.values[key]
	return v, ok
}

// serializeDocs mirrors serializeDocs(docs, fields).
func serializeDocs(docs []*yamlDoc, fields []string) string {
	var out []string
	for _, doc := range docs {
		var lines []string
		for _, f := range fields {
			if v, ok := doc.get(f); ok && v != "" {
				lines = append(lines, f+": "+yamlEscape(v))
			}
		}
		if len(lines) > 0 {
			out = append(out, strings.Join(lines, "\n"))
		}
	}
	return strings.Join(out, "\n---\n")
}

func isJSLineTerminator(r rune) bool { return r == '\n' || r == '\r' || r == 0x2028 || r == 0x2029 }

// splitYAMLDocs mirrors text.split(/^\s*---\s*$/m): a separator is any line
// (JS line terminators) whose trimmed content is exactly "---".
func splitYAMLDocs(text string) []string {
	var chunks []string
	var current strings.Builder
	start := 0
	flush := func(line string) {
		if jsonv.Trim(strings.TrimRightFunc(line, isJSLineTerminator)) == "---" {
			chunks = append(chunks, current.String())
			current.Reset()
			return
		}
		current.WriteString(line)
	}
	for i, r := range text {
		if isJSLineTerminator(r) {
			end := i + utf8.RuneLen(r)
			flush(text[start:end])
			start = end
		}
	}
	flush(text[start:])
	chunks = append(chunks, current.String())
	return chunks
}

var lineSplit = regexp.MustCompile(`\r?\n`)

// parseYamlDocs mirrors parseYamlDocs(text).
func parseYamlDocs(text string) []*yamlDoc {
	var docs []*yamlDoc
	for _, raw := range splitYAMLDocs(text) {
		chunk := jsonv.Trim(raw)
		if chunk == "" {
			continue
		}
		doc := &yamlDoc{values: map[string]string{}}
		for _, line := range lineSplit.Split(chunk, -1) {
			if jsonv.Trim(line) == "" || strings.HasPrefix(jsonv.TrimStart(line), "#") {
				continue
			}
			idx := strings.Index(line, ":")
			if idx == -1 {
				continue
			}
			key := jsonv.Trim(line[:idx])
			value := jsonv.Trim(line[idx+1:])
			switch {
			case strings.HasPrefix(value, `"`) && strings.HasSuffix(value, `"`):
				if parsed, err := jsonv.Decode([]byte(value)); err == nil {
					value = jsonv.JSString(parsed)
				} else {
					value = jsSlice1(value)
				}
			case strings.HasPrefix(value, "'") && strings.HasSuffix(value, "'"):
				value = strings.ReplaceAll(jsSlice1(value), "''", "'")
			}
			doc.set(key, value)
		}
		docs = append(docs, doc)
	}
	return docs
}

// jsSlice1 is value.slice(1, -1) for a value starting and ending in an
// ASCII quote (a lone quote yields "").
func jsSlice1(value string) string {
	if len(value) < 2 {
		return ""
	}
	return value[1 : len(value)-1]
}

func toSnake(value string) string {
	var b strings.Builder
	for _, r := range value {
		if r >= 'A' && r <= 'Z' {
			b.WriteByte('_')
			b.WriteRune(r + ('a' - 'A'))
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// pick mirrors pickFinding / pickTemplate for decoded JSON rows.
func pick(row any, fields []string) *yamlDoc {
	doc := &yamlDoc{values: map[string]string{}}
	obj, _ := row.(*jsonv.Object)
	for _, f := range fields {
		v, has := obj.Get(f)
		if !has || v == nil {
			v, has = obj.Get(toSnake(f))
		}
		if !has || v == nil {
			continue
		}
		if s := jsonv.JSString(v); s != "" {
			doc.set(f, s)
		}
	}
	return doc
}

type transport struct {
	kind        string // http | db
	apiURL      string
	apiKey      string
	databaseURL string
}

var trailing = regexp.MustCompile(`/+$`)

// resolveTransport mirrors resolveTransport(). Note the CLI prefers
// DINGODOCS_API_URL (the MCP client prefers DINGODOCS_URL).
func (c *cliEnv) resolveTransport() (*transport, error) {
	apiURL := c.Getenv("DINGODOCS_API_URL")
	if apiURL == "" {
		apiURL = c.Getenv("DINGODOCS_URL")
	}
	apiURL = trailing.ReplaceAllString(apiURL, "")
	apiKey := c.Getenv("DINGODOCS_API_KEY")
	if apiURL != "" && apiKey != "" {
		return &transport{kind: "http", apiURL: apiURL, apiKey: apiKey}, nil
	}
	if db := c.Getenv("DATABASE_URL"); db != "" {
		return &transport{kind: "db", databaseURL: db}, nil
	}
	return nil, c.die("DINGODOCS_API_URL (or DINGODOCS_URL) and DINGODOCS_API_KEY are required for HTTP /api/v1 access, or set DATABASE_URL for direct postgres.")
}

// httpRequest mirrors httpRequest(transport, path, init).
func (c *cliEnv) httpRequest(ctx context.Context, t *transport, path, method, body string) (any, error) {
	target := t.apiURL + "/api/v1/" + strings.TrimPrefix(path, "/")
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+t.apiKey)
	req.Header.Set("Accept", "application/json")
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	client := c.HTTP
	if client == nil {
		client = defaultCLIHTTPClient
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, errors.New("fetch failed")
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxCLIResponseBytes+1))
	if err != nil {
		return nil, errors.New("fetch failed")
	}
	if len(raw) > maxCLIResponseBytes {
		return nil, errors.New("DingoDocs API response exceeded size limit")
	}
	text := strings.ToValidUTF8(strings.TrimPrefix(string(raw), "\uFEFF"), "�")
	var parsed any
	if text != "" {
		if v, err := jsonv.Decode([]byte(text)); err == nil {
			parsed = v
		} else {
			parsed = jsonv.NewObject("raw", text)
		}
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		detail := ""
		if e, ok := propOf(parsed, "error"); ok {
			if m, ok := propOf(e, "message"); ok && jsonv.Truthy(m) {
				detail = jsonv.JSString(m)
			}
		}
		if detail == "" {
			if m, ok := propOf(parsed, "message"); ok && jsonv.Truthy(m) {
				detail = jsonv.JSString(m)
			}
		}
		if detail == "" {
			detail = text
		}
		if detail == "" {
			detail = statusText(res)
		}
		return nil, c.die(fmt.Sprintf("HTTP %d %s: %s", res.StatusCode, path, detail))
	}
	return parsed, nil
}

func statusText(res *http.Response) string {
	if _, after, ok := strings.Cut(res.Status, " "); ok {
		return after
	}
	return http.StatusText(res.StatusCode)
}

func propOf(v any, key string) (any, bool) {
	obj, ok := v.(*jsonv.Object)
	if !ok {
		return nil, false
	}
	return obj.Get(key)
}

func dataRows(body any) []any {
	data, _ := propOf(body, "data")
	rows, _ := data.([]any)
	return rows
}

// jsNumber mirrors Number(value) for decoded JSON values.
func jsNumber(v any, present bool) float64 {
	if !present {
		return math.NaN()
	}
	switch t := v.(type) {
	case nil:
		return 0
	case bool:
		if t {
			return 1
		}
		return 0
	case string:
		s := jsonv.Trim(t)
		if s == "" {
			return 0
		}
		f, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return math.NaN()
		}
		return f
	case []any:
		switch len(t) {
		case 0:
			return 0
		case 1:
			return jsNumber(jsonv.JSString(t[0]), true)
		}
		return math.NaN()
	default:
		f, err := strconv.ParseFloat(jsonv.JSString(t), 64)
		if err != nil {
			return math.NaN()
		}
		return f
	}
}

func openSQL(ctx context.Context, databaseURL string) (*pgx.Conn, error) {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return pgx.Connect(cctx, databaseURL)
}

func closeSQL(conn *pgx.Conn) {
	if conn == nil {
		return
	}
	closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = conn.Close(closeCtx)
}

func exportFindings(ctx context.Context, c *cliEnv, args cliArgs) error {
	engagementID, out := args.get("engagement"), args.get("out")
	if engagementID == "" || out == "" {
		return c.usage(1)
	}
	t, err := c.resolveTransport()
	if err != nil {
		return err
	}
	var docs []*yamlDoc
	if t.kind == "http" {
		const (
			pageSize       = 100
			maxExportPages = 10_000
		)
		for page := 1; ; page++ {
			if page > maxExportPages {
				return c.die("export pagination exceeded safety limit")
			}
			body, err := c.httpRequest(ctx, t, fmt.Sprintf("findings?engagementId=%s&page=%d&pageSize=%d", encodeURIComponent(engagementID), page, pageSize), "GET", "")
			if err != nil {
				return err
			}
			rows := dataRows(body)
			for _, row := range rows {
				docs = append(docs, pick(row, findingFields))
			}
			pagination, _ := propOf(body, "pagination")
			totalValue, hasTotal := propOf(pagination, "total")
			total := jsNumber(totalValue, hasTotal)
			if len(rows) < pageSize || (!math.IsNaN(total) && !math.IsInf(total, 0) && float64(len(docs)) >= total) {
				break
			}
		}
	} else {
		conn, err := openSQL(ctx, t.databaseURL)
		if err != nil {
			return err
		}
		defer closeSQL(conn)
		rows, err := conn.Query(ctx, `select f.id::text, f.engagement_id::text, f.identifier, f.title, f.severity::text, f.status::text,
       f.likelihood, f.impact, f.cvss_vector, f.cvss_score::text,
       f.executive_summary, f.technical_detail, f.reproduction_steps,
       f.proof_of_concept, f.business_impact, f.technical_impact,
       f.remediation, f.verification_guidance, f.cwe, f.owasp, f.cve
from findings f
join engagements e on e.id = f.engagement_id and e.organisation_id = f.organisation_id
join clients c on c.id = e.client_id and c.organisation_id = e.organisation_id
join organisations o on o.id = f.organisation_id
where f.engagement_id = $1
  and f.deleted_at is null
  and e.deleted_at is null
  and c.deleted_at is null
  and o.deleted_at is null
order by f.created_at asc, f.id asc`, engagementID)
		if err != nil {
			return err
		}
		docs, err = scanDocs(rows, findingFields)
		if err != nil {
			return err
		}
	}
	payload := serializeDocs(docs, findingFields)
	if payload != "" {
		payload += "\n"
	}
	outPath, err := args.path("out")
	if err != nil {
		return err
	}
	if err := c.writeFile(outPath, payload); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(c.Stdout, "exported %d finding(s) → %s\n", len(docs), out)
	return nil
}

func scanDocs(rows pgx.Rows, fields []string) ([]*yamlDoc, error) {
	defer rows.Close()
	var docs []*yamlDoc
	for rows.Next() {
		values := make([]*string, len(fields))
		dest := make([]any, len(fields))
		for i := range values {
			dest[i] = &values[i]
		}
		if err := rows.Scan(dest...); err != nil {
			return nil, err
		}
		doc := &yamlDoc{values: map[string]string{}}
		for i, f := range fields {
			if values[i] != nil && *values[i] != "" {
				doc.set(f, *values[i])
			}
		}
		docs = append(docs, doc)
	}
	return docs, rows.Err()
}

// encodeURIComponent mirrors the JS function.
func encodeURIComponent(s string) string {
	escaped := url.QueryEscape(s)
	escaped = strings.ReplaceAll(escaped, "+", "%20")
	for _, keep := range []string{"!", "'", "(", ")", "*"} {
		escaped = strings.ReplaceAll(escaped, url.QueryEscape(keep), keep)
	}
	return strings.ReplaceAll(escaped, "%7E", "~")
}

func importFindings(ctx context.Context, c *cliEnv, args cliArgs) error {
	if args.get("file") == "" {
		return c.usage(1)
	}
	file, err := args.path("file")
	if err != nil {
		return err
	}
	text, err := c.readFile(file)
	if err != nil {
		return err
	}
	docs := parseYamlDocs(text)
	if len(docs) == 0 {
		return c.die("no finding documents in file")
	}
	t, err := c.resolveTransport()
	if err != nil {
		return err
	}
	if t.kind != "http" {
		return c.die("import-findings over DATABASE_URL is not supported; set DINGODOCS_API_URL and DINGODOCS_API_KEY so drafts go through /api/v1 (audit + RBAC).")
	}
	created := 0
	for _, doc := range docs {
		required := []string{"engagementId", "identifier", "title", "severity"}
		for _, f := range required {
			if v, _ := doc.get(f); v == "" {
				return c.die("each finding needs engagementId, identifier, title, and severity")
			}
		}
		body := &jsonv.Object{}
		for _, f := range required {
			v, _ := doc.get(f)
			body.Set(f, v)
		}
		for _, f := range findingFields {
			switch f {
			case "id", "status", "engagementId", "identifier", "title", "severity":
				continue
			}
			if v, _ := doc.get(f); v != "" {
				body.Set(f, v)
			}
		}
		if _, err := c.httpRequest(ctx, t, "findings", "POST", jsonv.Stringify(body, "")); err != nil {
			return err
		}
		created++
	}
	_, _ = fmt.Fprintf(c.Stdout, "imported %d finding(s)\n", created)
	return nil
}

func exportTemplates(ctx context.Context, c *cliEnv, args cliArgs) error {
	out := args.get("out")
	if out == "" {
		return c.usage(1)
	}
	t, err := c.resolveTransport()
	if err != nil {
		return err
	}
	var docs []*yamlDoc
	if t.kind == "http" {
		const (
			pageSize       = 200 // fixed by GET /api/v1/templates
			maxExportPages = 1_000
		)
		for page := 1; ; page++ {
			if page > maxExportPages {
				return c.die("template export exceeded the maximum number of pages")
			}
			path := "templates"
			if page > 1 {
				path += fmt.Sprintf("?page=%d", page)
			}
			body, err := c.httpRequest(ctx, t, path, "GET", "")
			if err != nil {
				return err
			}
			rows := dataRows(body)
			first := len(docs)
			for _, row := range rows {
				docs = append(docs, pick(row, templateFields))
			}
			if first > 0 && len(rows) > 0 {
				// An older server ignores page and repeats the first one.
				previous, _ := docs[0].get("id")
				if current, _ := docs[first].get("id"); current == previous {
					return c.die("this server returns only the first 200 templates; upgrade it, or export with DATABASE_URL")
				}
			}
			if len(rows) < pageSize {
				break
			}
		}
	} else {
		conn, err := openSQL(ctx, t.databaseURL)
		if err != nil {
			return err
		}
		defer closeSQL(conn)
		// Same query as the Node script: every organisation's current
		// templates (owner connection, no tenant scope).
		rows, err := conn.Query(ctx, `select ft.id::text, ft.stable_key, ft.version::text, ft.title, ft.summary, ft.severity::text,
       ft.technical_description, ft.remediation, ft.review_status
from finding_templates ft
join organisations o on o.id = ft.organisation_id
where ft.superseded_at is null
  and o.deleted_at is null
order by ft.stable_key asc, ft.version asc, ft.id asc`)
		if err != nil {
			return err
		}
		if docs, err = scanDocs(rows, templateFields); err != nil {
			return err
		}
	}
	payload := serializeDocs(docs, templateFields)
	if payload != "" {
		payload += "\n"
	}
	outPath, err := args.path("out")
	if err != nil {
		return err
	}
	if err := c.writeFile(outPath, payload); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(c.Stdout, "exported %d template(s) → %s\n", len(docs), out)
	return nil
}

func gate(_ context.Context, c *cliEnv, args cliArgs) error {
	file := args.get("file")
	maxSeverity := strings.ToLower(args.get("max-severity"))
	if file == "" || maxSeverity == "" {
		return c.usage(1)
	}
	maxRank, ok := severityRank[maxSeverity]
	if !ok {
		return c.die(fmt.Sprintf(`unknown max severity "%s". Use: informational|low|medium|high|critical`, maxSeverity))
	}
	path, err := args.path("file")
	if err != nil {
		return err
	}
	text, err := c.readFile(path)
	if err != nil {
		return err
	}
	docs := parseYamlDocs(text)
	var offenders []string
	for _, doc := range docs {
		raw, has := doc.get("severity")
		severity := strings.ToLower(raw)
		rank, known := severityRank[severity]
		if !known {
			label := "?"
			if v, ok := doc.get("identifier"); ok {
				label = v
			} else if v, ok := doc.get("title"); ok {
				label = v
			}
			shown := raw
			if !has {
				shown = "undefined"
			}
			return c.die(fmt.Sprintf(`finding "%s" has unknown severity "%s"`, label, shown))
		}
		if rank > maxRank {
			label := "?"
			if v, ok := doc.get("identifier"); ok {
				label = v
			} else if v, ok := doc.get("id"); ok {
				label = v
			}
			title, _ := doc.get("title")
			offenders = append(offenders, jsonv.Trim(fmt.Sprintf("%s %s — %s", label, severity, title)))
		}
	}
	if len(offenders) > 0 {
		_, _ = fmt.Fprintf(c.Stderr, "gate failed: %d finding(s) above %s\n", len(offenders), maxSeverity)
		for _, line := range offenders {
			_, _ = fmt.Fprintf(c.Stderr, "  - %s\n", line)
		}
		return exitCode(1)
	}
	_, _ = fmt.Fprintf(c.Stdout, "gate passed: %d finding(s) ≤ %s\n", len(docs), maxSeverity)
	return nil
}
