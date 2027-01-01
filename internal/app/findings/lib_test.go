package findings

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"dingodocs/internal/app"
	"dingodocs/internal/apperr"
	"dingodocs/internal/auth/session"
	"dingodocs/internal/authz"
	"dingodocs/internal/config"
	"dingodocs/internal/storage"
)

// Ports src/features/findings/workflow.test.ts, src/lib/findings/*.test.ts,
// src/lib/intel/exploit.test.ts and src/lib/security/upload.test.ts.

func TestWorkflowFormalReviewPath(t *testing.T) {
	for _, pair := range [][2]string{{"ready_for_review", "peer_reviewed"}, {"peer_reviewed", "qa_approved"}, {"qa_approved", "published"}} {
		if !CanTransition(pair[0], pair[1]) {
			t.Fatal(pair)
		}
	}
}

func TestWorkflowBlocksUnapprovedPublication(t *testing.T) {
	if _, err := AssertTransition("draft", "published", false, ""); err == nil {
		t.Fatal("expected error")
	}
}

func TestWorkflowOverrideRequiresReason(t *testing.T) {
	if _, err := AssertTransition("draft", "published", true, ""); err == nil || !strings.Contains(err.Error(), "requires a reason") {
		t.Fatal(err)
	}
	override, err := AssertTransition("draft", "published", true, "Emergency client release")
	if err != nil || !override {
		t.Fatal(override, err)
	}
}

func TestTransitionPermissions(t *testing.T) {
	if TransitionPermission("in_progress") != "finding:create" {
		t.Fatal("in_progress")
	}
	for _, s := range []string{"peer_reviewed", "qa_approved", "published", "closed"} {
		if TransitionPermission(s) != "finding:approve" {
			t.Fatal(s)
		}
	}
	yes := true
	if BulkUpdatePermission("", &yes) != "finding:approve" || BulkUpdatePermission("", nil) != "finding:create" {
		t.Fatal("bulk")
	}
}

func TestCvss31Critical(t *testing.T) {
	r, err := ScoreCvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
	if err != nil || r != (CvssResult{Version: "3.1", Score: 9.8, Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}) {
		t.Fatal(r, err)
	}
}

func TestCvss40Approximation(t *testing.T) {
	r, err := ScoreCvss("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
	if err != nil || r.Version != "4.0" || r.Score < 0 || r.Score > 10 {
		t.Fatal(r, err)
	}
}

func TestCvssRejectsUnknown(t *testing.T) {
	cases := map[string]*regexp.Regexp{
		"CVSS:2.0/AV:N": regexp.MustCompile(`CVSS:3.1/ or CVSS:4.0/`),
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:X":                         regexp.MustCompile(`Unknown CVSS metric value`),
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/XX:Y": regexp.MustCompile(`Unknown CVSS metric`),
	}
	for vector, want := range cases {
		if _, err := ScoreCvss(vector); err == nil || !want.MatchString(err.Error()) {
			t.Fatal(vector, err)
		}
	}
}

var matrix = RiskMatrixDefinition{
	Likelihood: []RiskAxis{{Key: "unlikely", Label: "Unlikely"}, {Key: "likely", Label: "Likely"}},
	Impact:     []RiskAxis{{Key: "minor", Label: "Minor"}, {Key: "major", Label: "Major"}},
	Ratings: []RiskRating{
		{Likelihood: "unlikely", Impact: "minor", Severity: "low", Label: "Low", Colour: "#2563eb"},
		{Likelihood: "likely", Impact: "major", Severity: "high", Label: "High", Colour: "#dc2626"},
	},
}

func TestSeverityFromMatrix(t *testing.T) {
	if SeverityFromMatrix(matrix, "likely", "major") != "high" || SeverityFromMatrix(matrix, "unlikely", "minor") != "low" {
		t.Fatal("cell")
	}
	if SeverityFromMatrix(matrix, "", "major") != "" || SeverityFromMatrix(matrix, "likely", "catastrophic") != "" {
		t.Fatal("null")
	}
}

func TestRiskMatrixValidation(t *testing.T) {
	if err := validateRiskMatrix(matrix); err != nil {
		t.Fatal(err)
	}
	bad := RiskMatrixDefinition{Likelihood: []RiskAxis{{Key: "likely", Label: ""}}, Impact: []RiskAxis{{Key: "major", Label: "Major"}}}
	if err := validateRiskMatrix(bad); err == nil || !strings.Contains(err.Error(), "accessible text labels") {
		t.Fatal(err)
	}
}

var slaFrom = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func TestSlaPrefersClientPolicy(t *testing.T) {
	due := DueAtFromSla("high", "client-1", []SlaPolicy{{"high", 30, ""}, {"high", 7, "client-1"}}, slaFrom)
	if due == nil || due.Format(time.RFC3339) != "2026-01-08T00:00:00Z" {
		t.Fatal(due)
	}
}

func TestSlaFallsBackToOrganisation(t *testing.T) {
	due := DueAtFromSla("critical", "client-1", []SlaPolicy{{"critical", 3, ""}}, slaFrom)
	if due == nil || due.Format(time.RFC3339) != "2026-01-04T00:00:00Z" {
		t.Fatal(due)
	}
}

func TestSlaNoMatch(t *testing.T) {
	if DueAtFromSla("low", "client-1", []SlaPolicy{{"high", 7, ""}}, time.Time{}) != nil {
		t.Fatal("expected nil")
	}
}

func TestExploitHelpers(t *testing.T) {
	if !CvePattern.MatchString("CVE-2024-1234") || !CvePattern.MatchString("CVE-2024-12345") || CvePattern.MatchString("cve-2024-1234") {
		t.Fatal("pattern")
	}
	if NormaliseCve("cve-2024-1234") != "CVE-2024-1234" || NormaliseCve("not-a-cve") != "" {
		t.Fatal("normalise")
	}
	if EpssURL("CVE-2024-1234") != "https://api.first.org/data/v1/epss?cve=CVE-2024-1234" ||
		!strings.Contains(ExploitDBURL("CVE-2024-1234"), "CVE-2024-1234") || !strings.Contains(KevURL, "known_exploited_vulnerabilities.json") {
		t.Fatal("urls")
	}
	var epss EpssResponse
	_ = json.Unmarshal([]byte(`{"data":[{"cve":"CVE-2024-1234","epss":"0.97321"}]}`), &epss)
	if s := ParseEpssScore(epss, "CVE-2024-1234"); s == nil || *s != "0.97321" {
		t.Fatal(s)
	}
	var kev, empty KevFeed
	_ = json.Unmarshal([]byte(`{"vulnerabilities":[{"cveID":"CVE-2024-1234"}]}`), &kev)
	_ = json.Unmarshal([]byte(`{"vulnerabilities":[]}`), &empty)
	if !CveInKev(kev, "CVE-2024-1234") || CveInKev(empty, "CVE-2024-1234") {
		t.Fatal("kev")
	}
}

func TestQaLint(t *testing.T) {
	remediation, detail := "Fix it", "TODO describe"
	issues := LintFindings([]QaFindingInput{{ID: "f1", Identifier: "F-001", Remediation: &remediation, TechnicalDetail: &detail}}, []string{"ev-1"})
	codes := []string{}
	for _, i := range issues {
		codes = append(codes, i.Code)
	}
	if strings.Join(codes, ",") != "placeholder_token,unreferenced_evidence" {
		t.Fatal(codes)
	}
}

func TestQaLintLinkedPicture(t *testing.T) {
	fix, linked, plain := "Fix it", "Seen here:\n\n![](https://app.example/api/v1/evidence/1/preview)", "Arrays such as a[0](x) are fine!"
	issues := LintFindings([]QaFindingInput{
		{ID: "f1", Identifier: "F-001", Remediation: &fix, TechnicalDetail: &linked},
		{ID: "f2", Identifier: "F-002", Remediation: &fix, TechnicalDetail: &plain},
	}, nil)
	if len(issues) != 1 || issues[0].Code != "linked_picture" || issues[0].FindingID != "f1" {
		t.Fatalf("%+v", issues)
	}
}

func env(values map[string]string) func(string) string {
	return func(k string) string { return values[k] }
}

func TestUploadNormalisesFilename(t *testing.T) {
	r, err := ValidateUpload(env(nil), 12, "image/png", " proof (final).png ")
	if err != nil || r.SafeName != "-proof-final-.png-" || strings.Contains(r.StorageKey, "..") {
		t.Fatal(r, err)
	}
}

func TestUploadRejectsNonNumericMax(t *testing.T) {
	if _, err := ValidateUpload(env(map[string]string{"MAX_UPLOAD_BYTES": "unlimited"}), 12, "image/png", "proof.png"); err == nil || err.Error() != "MAX_UPLOAD_BYTES is invalid" {
		t.Fatal(err)
	}
}

func TestUploadRejectsExecutableAndOversized(t *testing.T) {
	if _, err := ValidateUpload(env(nil), 12, "application/x-msdownload", "payload.exe"); err == nil || !strings.Contains(err.Error(), "not permitted") {
		t.Fatal(err)
	}
	if _, err := ValidateUpload(env(nil), 200_000_000, "image/png", "huge.png"); err == nil || !strings.Contains(err.Error(), "between") {
		t.Fatal(err)
	}
}

func TestUploadSignatureMismatch(t *testing.T) {
	if _, err := ValidateContentSignature([]byte("not an image"), "image/png"); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatal(err)
	}
}

func TestUploadAcceptsJSONAndPNG(t *testing.T) {
	if d, err := ValidateContentSignature([]byte(`{"finding":"WEB-001"}`), "application/json"); err != nil || d != "application/json" {
		t.Fatal(d, err)
	}
	if d, err := ValidateContentSignature([]byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a}, "image/png"); err != nil || d != "image/png" {
		t.Fatal(d, err)
	}
}

func TestPreviewContentType(t *testing.T) {
	for _, mt := range []string{"image/png", "image/jpeg", "image/webp"} {
		if PreviewContentType(mt) != mt {
			t.Fatalf("PreviewContentType(%q) = %q", mt, PreviewContentType(mt))
		}
	}
	for _, mt := range []string{"text/plain", "application/xml", "application/json", "text/csv", "application/yaml"} {
		if PreviewContentType(mt) != "text/plain; charset=utf-8" {
			t.Fatal(mt)
		}
	}
}

func TestIsSafeInlinePreview(t *testing.T) {
	for _, mt := range []string{"image/png", "image/jpeg", "image/webp", "text/plain", "text/csv", "application/json", "application/xml", "application/yaml"} {
		if !IsSafeInlinePreview(mt) {
			t.Fatalf("expected %q to allow inline preview", mt)
		}
	}
	for _, mt := range []string{
		"application/pdf",
		"application/zip",
		"application/vnd.openxmlformats-officedocument.wordprocessingml.document",
		"application/vnd.tcpdump.pcap",
		"video/mp4",
		"application/octet-stream",
		"text/html",
		"image/svg+xml",
	} {
		if IsSafeInlinePreview(mt) {
			t.Fatalf("expected %q to force attachment download", mt)
		}
	}
}

func TestDisposition(t *testing.T) {
	// Reference output computed with the TS formatDisposition.
	if got := AttachmentDisposition(`ré"port.json`); got != `attachment; filename="r__port.json"; filename*=UTF-8''r%C3%A9%22port.json` {
		t.Fatal(got)
	}
	if InlineDisposition("") != "inline" {
		t.Fatal("empty")
	}
}

func TestToFixed1(t *testing.T) {
	for in, want := range map[float64]string{9.3: "9.3", 9.25: "9.3", 0.05: "0.1", 10: "10.0", 7.45: "7.5"} {
		if got := toFixed1(in); got != want {
			// JS: (0.05).toFixed(1) === "0.1", (7.45).toFixed(1) === "7.5"? 7.45 is 7.4500000000000001776 -> "7.5"
			t.Errorf("%v => %s, want %s", in, got, want)
		}
	}
}

func TestSlugify(t *testing.T) {
	if slugify("Broken Access — Control!") != "broken-access-control" {
		t.Fatal(slugify("Broken Access — Control!"))
	}
}

func TestParseListIntParam(t *testing.T) {
	v := &validator{}
	if got := parseListIntParam(v, url.Values{"page": {"2"}, "pageSize": {"50"}}, "page", 1, 1, 1<<31-1); got != 2 {
		t.Fatalf("page=%d", got)
	}
	if got := parseListIntParam(v, url.Values{"pageSize": {"50"}}, "pageSize", 25, 1, 100); got != 50 {
		t.Fatalf("pageSize=%d", got)
	}
	if err := v.err(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	cases := []struct {
		name     string
		val      string
		wantCode string
	}{
		{"above max", "500", "too_big"},
		{"below min", "0", "too_small"},
		{"empty coerces to 0", "", "too_small"},
		{"infinity", "Infinity", "invalid_type"},
		{"nan", "NaN", "invalid_type"},
		{"fraction", "2.5", "invalid_type"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := &validator{}
			_ = parseListIntParam(v, url.Values{"pageSize": {tc.val}}, "pageSize", 25, 1, 100)
			e, ok := apperr.As(v.err())
			if !ok || e.Status != 400 {
				t.Fatalf("expected 400 validation_error, got %v", v.err())
			}
			issues := e.Details.([]apperr.Issue)
			if len(issues) != 1 || issues[0].Code != tc.wantCode {
				t.Fatalf("got issues %+v, want code %s", issues, tc.wantCode)
			}
		})
	}
}

func TestUploadErrorMessageSanitisesInternalErrors(t *testing.T) {
	msg, dupID, internal := uploadErrorMessage(&DuplicateError{EvidenceID: "ev-123"})
	if internal || dupID == nil || *dupID != "ev-123" || !strings.Contains(msg, "ev-123") {
		t.Fatalf("duplicate: %q %v %v", msg, dupID, internal)
	}
	msg, dupID, internal = uploadErrorMessage(apperr.Domain("File content does not match image/png"))
	if internal || dupID != nil || msg != "File content does not match image/png" {
		t.Fatalf("domain error: %q %v %v", msg, dupID, internal)
	}
	msg, dupID, internal = uploadErrorMessage(&pgconn.PgError{Code: "23505", Message: "duplicate key value violates unique constraint evidence_pkey"})
	if !internal || dupID != nil || msg != "Evidence upload failed" {
		t.Fatalf("pg error leaked: %q %v %v", msg, dupID, internal)
	}
	msg, dupID, internal = uploadErrorMessage(errors.New("open /var/lib/dingodocs/secret-path: permission denied"))
	if !internal || dupID != nil || msg != "Evidence upload failed" {
		t.Fatalf("os error leaked: %q %v %v", msg, dupID, internal)
	}
}

func TestDetectMediaTypeAndContentSignatureMatrix(t *testing.T) {
	accept := []struct {
		name     string
		body     []byte
		declared string
		detected string
	}{
		{"jpeg", []byte{0xff, 0xd8, 0xff, 0xe0}, "image/jpeg", "image/jpeg"},
		{"webp", []byte("RIFF1234WEBPxxxx"), "image/webp", "image/webp"},
		{"pdf", []byte("%PDF-1.7\n"), "application/pdf", "application/pdf"},
		{"zip as docx", []byte{0x50, 0x4b, 0x03, 0x04, 0x14, 0x00}, "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "application/zip"},
		{"mp4", []byte{0x00, 0x00, 0x00, 0x18, 'f', 't', 'y', 'p', 'i', 's', 'o', 'm'}, "video/mp4", "video/mp4"},
		{"pcap le", []byte{0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00}, "application/vnd.tcpdump.pcap", "application/vnd.tcpdump.pcap"},
		{"pcapng", []byte{0x0a, 0x0d, 0x0d, 0x0a, 0x00, 0x00}, "application/vnd.tcpdump.pcap", "application/vnd.tcpdump.pcap"},
		{"utf8 bom json", append([]byte{0xef, 0xbb, 0xbf}, []byte(`{"ok":true}`)...), "application/json", "application/json"},
		{"xml", []byte("  <nmaprun></nmaprun>"), "application/xml", "application/xml"},
		{"csv as text", []byte("id,title\n1,test\n"), "text/csv", "text/plain"},
		{"yaml as text", []byte("title: test\nseverity: high\n"), "application/yaml", "text/plain"},
	}
	for _, tc := range accept {
		t.Run("accept/"+tc.name, func(t *testing.T) {
			got, err := ValidateContentSignature(tc.body, tc.declared)
			if err != nil || got != tc.detected {
				t.Fatalf("got (%q, %v), want %q", got, err, tc.detected)
			}
		})
	}

	reject := []struct {
		name     string
		body     []byte
		declared string
	}{
		{"invalid json disguised as json", []byte("{not json"), "application/json"},
		{"binary with nul disguised as text", []byte("hello\x00world"), "text/plain"},
		{"invalid utf8 disguised as text", []byte{0xff, 0xfe, 0xfd}, "text/plain"},
		{"html disguised as png", []byte("<html><script>alert(1)</script></html>"), "image/png"},
		{"png disguised as pdf", []byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a}, "application/pdf"},
	}
	for _, tc := range reject {
		t.Run("reject/"+tc.name, func(t *testing.T) {
			if got, err := ValidateContentSignature(tc.body, tc.declared); err == nil {
				t.Fatalf("expected rejection for %s, got %q", tc.declared, got)
			}
		})
	}
}

func TestSafeUploadFilenameEdgeCases(t *testing.T) {
	if got := SafeUploadFilename(""); got != "evidence" {
		t.Fatalf("empty -> %q", got)
	}
	if got := SafeUploadFilename(strings.Repeat("a", 200)); len(got) != 120 {
		t.Fatalf("long length = %d", len(got))
	}
	if got := SafeUploadFilename("../../etc/passwd"); strings.Contains(got, "/") || strings.Contains(got, `\`) {
		t.Fatalf("path separator remained: %q", got)
	}
}

func TestParseMultipart(t *testing.T) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("classification", "internal")
	hdr := make(textproto.MIMEHeader)
	hdr.Set("Content-Disposition", `form-data; name="files"; filename="proof.png"`)
	hdr.Set("Content-Type", "image/png")
	pw, _ := mw.CreatePart(hdr)
	_, _ = pw.Write([]byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a})
	_ = mw.Close()

	fields, files, err := parseMultipart(mw.FormDataContentType(), buf.Bytes())
	if err != nil {
		t.Fatalf("valid multipart failed: %v", err)
	}
	if len(fields["classification"]) != 1 || fields["classification"][0] != "internal" || len(files) != 1 || files[0].name != "proof.png" || files[0].mediaType != "image/png" {
		t.Fatalf("unexpected parse result: fields=%v files=%+v", fields, files)
	}

	// Non-file string under "files" fails validation like z.instanceof(File).
	_, _, err = parseMultipart("application/x-www-form-urlencoded", []byte("files=not-a-file"))
	if e, ok := apperr.As(err); !ok || e.Status != 400 || e.Code != "validation_error" {
		t.Fatalf("urlencoded files field: %v", err)
	}

	// Unsupported content type fails cleanly.
	if _, _, err := parseMultipart("application/json", []byte(`{}`)); err == nil {
		t.Fatal("expected error for application/json")
	}
}

func TestParseAnnotationRejectsNonFiniteAndOversizedDrawings(t *testing.T) {
	for _, bad := range []form{
		{"type": "crop", "left": "NaN", "top": "0", "width": "10", "height": "10"},
		{"type": "crop", "left": "0", "top": "0", "width": "Inf", "height": "10"},
		{"type": "blur", "sigma": "NaN"},
		{"type": "drawing", "points": "NaN,5 10,10"},
		{"type": "drawing", "points": "Inf,5 10,10"},
	} {
		if _, err := parseAnnotation(bad); err == nil {
			t.Fatalf("expected validation error for %v", bad)
		}
	}

	// Drawing with >1000 points must fail fast with a single size issue.
	tooMany := strings.Repeat("1,2 ", 1005)
	_, err := parseAnnotation(form{"type": "drawing", "points": tooMany})
	e, ok := apperr.As(err)
	if !ok || e.Status != 400 {
		t.Fatalf("expected 400 validation error, got %v", err)
	}
	issues := e.Details.([]apperr.Issue)
	if len(issues) != 1 {
		t.Fatalf("expected single issue for >1000 points, got %d", len(issues))
	}
}

func TestLocalStorageExistsDirectoryAndReadLimited(t *testing.T) {
	ctx := context.Background()
	store := LocalStorage{Root: t.TempDir()}
	if _, err := store.Put(ctx, storage.PutInput{
		Key:          "org/sub/file.txt",
		Body:         strings.NewReader("0123456789"),
		MediaType:    "text/plain",
		ExpectedSize: 10,
	}); err != nil {
		t.Fatal(err)
	}
	if ok, err := store.Exists(ctx, "org/sub/file.txt"); err != nil || !ok {
		t.Fatalf("file exists = (%v, %v)", ok, err)
	}
	if ok, err := store.Exists(ctx, "org/sub"); err != nil || ok {
		t.Fatalf("directory must not report as object: (%v, %v)", ok, err)
	}
	if rc, err := store.Get(ctx, "org/sub"); !errors.Is(err, fs.ErrNotExist) {
		if rc != nil {
			_ = rc.Close()
		}
		t.Fatalf("Get(directory) = %v, want fs.ErrNotExist", err)
	}

	svc := &EvidenceService{Storage: store}
	if got, err := svc.ReadLimited(ctx, "org/sub/file.txt", 10); err != nil || string(got) != "0123456789" {
		t.Fatalf("ReadLimited exact = (%q, %v)", got, err)
	}
	if _, err := svc.ReadLimited(ctx, "org/sub/file.txt", 5); err == nil {
		t.Fatal("expected error when object exceeds limit")
	}
}

type stubFindingsTimeoutErr struct{}

func (stubFindingsTimeoutErr) Error() string   { return "i/o timeout" }
func (stubFindingsTimeoutErr) Timeout() bool   { return true }
func (stubFindingsTimeoutErr) Temporary() bool { return true }

func TestSlaBoundsAndHandlerHardening(t *testing.T) {
	if due := DueAtFromSla("high", "client-1", []SlaPolicy{{"high", 1_000_000, ""}}, slaFrom); due != nil {
		t.Fatalf("overflowing SLA days must return nil, got %v", due)
	}
	if due := DueAtFromSla("high", "client-1", []SlaPolicy{{"high", 36_500, ""}}, slaFrom); due == nil {
		t.Fatal("max valid SLA days (36500) must succeed")
	}

	nf := httptest.NewRecorder()
	writeEvidenceNotFound(nf)
	if nf.Code != 404 || nf.Header().Get("Cache-Control") != "private, no-store" {
		t.Fatalf("writeEvidenceNotFound = %d Cache-Control=%q", nf.Code, nf.Header().Get("Cache-Control"))
	}

	okRec := httptest.NewRecorder()
	ok(okRec, map[string]bool{"saved": true})
	if okRec.Code != 200 || okRec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("ok = %d Cache-Control=%q", okRec.Code, okRec.Header().Get("Cache-Control"))
	}

	if !isSafeRedirectURL("https://storage.example/ev.png?sig=abc") {
		t.Fatal("valid https redirect rejected")
	}
	for _, bad := range []string{"", "javascript:alert(1)", "//evil.example/ev", "https://storage.example/ev\r\nX-Test: 1"} {
		if isSafeRedirectURL(bad) {
			t.Fatalf("unsafe redirect accepted: %q", bad)
		}
	}

	if got := fetchError(context.Background(), stubFindingsTimeoutErr{}); got.Error() != "The operation was aborted due to timeout" {
		t.Fatalf("fetchError(net timeout) = %q", got)
	}
}

func TestParseAnnotationDrawingRejectsMalformedTuples(t *testing.T) {
	if _, err := parseAnnotation(form{"type": "drawing", "points": "10,20 30,40"}); err != nil {
		t.Fatalf("valid drawing rejected: %v", err)
	}
	for _, bad := range []string{"10,20,30 40,50", "10 40,50", "10, 40,50", ",20 40,50"} {
		if _, err := parseAnnotation(form{"type": "drawing", "points": bad}); err == nil {
			t.Fatalf("malformed drawing points %q accepted", bad)
		}
	}
}

func TestAssistOperatorOllamaOriginGuards(t *testing.T) {
	newAssist := func(env map[string]string) *Assist {
		cfg, _ := config.FromEnv(func(k string) string { return env[k] })
		return &Assist{svc: &Service{d: &app.Deps{Config: cfg}}}
	}

	// Default ports and IPv6 literals are normalised consistently.
	op := newAssist(map[string]string{"OLLAMA_BASE_URL": "http://ollama.internal:80"})
	if !op.isOperatorOllamaOrigin("http://ollama.internal/api/generate") {
		t.Fatal("default port 80 origin should match")
	}
	if op.isOperatorOllamaOrigin("http://user:pass@ollama.internal/api/generate") {
		t.Fatal("origin with credentials must be rejected")
	}

	// Non-HTTP(S) schemes must never be trusted even if misconfigured in OLLAMA_BASE_URL.
	badScheme := newAssist(map[string]string{"OLLAMA_BASE_URL": "file:///etc/passwd"})
	if badScheme.isOperatorOllamaOrigin("file:///etc/passwd") {
		t.Fatal("non-http scheme must be rejected")
	}
	badFTP := newAssist(map[string]string{"OLLAMA_BASE_URL": "ftp://ollama.internal:21"})
	if badFTP.isOperatorOllamaOrigin("ftp://ollama.internal:21/model") {
		t.Fatal("ftp scheme must be rejected")
	}
	badUser := newAssist(map[string]string{"OLLAMA_BASE_URL": "http://user:pass@ollama.internal:11434"})
	if badUser.isOperatorOllamaOrigin("http://ollama.internal:11434/api/generate") {
		t.Fatal("operator URL with credentials must not be trusted")
	}
}

func TestFindingsHandlersAuthenticateBeforeUUIDAndBody(t *testing.T) {
	h := &handlers{
		auth: &authz.Resolver{Sessions: &session.Store{Names: session.Names(false)}},
	}
	x := &actions{handlers: h}
	cases := []struct {
		name   string
		method string
		path   string
		fn     http.HandlerFunc
	}{
		{"v1 get finding", http.MethodGet, "/api/v1/findings/not-a-uuid", h.getFinding},
		{"v1 patch finding", http.MethodPatch, "/api/v1/findings/not-a-uuid", h.patchFinding},
		{"v1 transition finding", http.MethodPost, "/api/v1/findings/not-a-uuid/transition", h.transitionFinding},
		{"v1 retest finding", http.MethodPost, "/api/v1/findings/not-a-uuid/retest", h.retestFinding},
		{"v1 link evidence", http.MethodPost, "/api/v1/findings/not-a-uuid/evidence", h.linkFindingEvidence},
		{"v1 get template", http.MethodGet, "/api/v1/templates/not-a-uuid", h.getTemplate},
		{"v1 revise template", http.MethodPost, "/api/v1/templates/not-a-uuid", h.reviseTemplate},
		{"v1 preview evidence", http.MethodGet, "/api/v1/evidence/not-a-uuid/preview", h.previewEvidence},
		{"v1 upload evidence", http.MethodPost, "/api/v1/engagements/not-a-uuid/evidence", h.uploadEvidence},
		{"app revise template", http.MethodPost, "/api/app/findings/templates/not-a-uuid/revise", x.reviseTemplate},
		{"app review template", http.MethodPost, "/api/app/findings/templates/not-a-uuid/review", x.reviewTemplate},
		{"app findings section", http.MethodGet, "/api/app/findings/engagements/not-a-uuid/findings", x.findingsSection},
		{"app bulk update", http.MethodPost, "/api/app/findings/engagements/not-a-uuid/bulk-update", x.bulkUpdate},
		{"app update narrative", http.MethodPost, "/api/app/findings/findings/not-a-uuid/narrative", x.updateNarrative},
		{"app transition", http.MethodPost, "/api/app/findings/findings/not-a-uuid/transition", x.transition},
		{"app request assist", http.MethodPost, "/api/app/findings/findings/not-a-uuid/assist", x.requestAssist},
		{"app accept assist", http.MethodPost, "/api/app/findings/findings/not-a-uuid/assist/accept", x.acceptAssist},
		{"app annotate", http.MethodPost, "/api/app/findings/evidence/not-a-uuid/annotations", x.annotate},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader("{bad"))
			rctx := chi.NewRouteContext()
			rctx.URLParams.Add("id", "not-a-uuid")
			req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))
			rec := httptest.NewRecorder()
			tc.fn(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("expected 401 before UUID/body parse, got %d: %s", rec.Code, rec.Body.String())
			}
			if rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("missing no-store header: %q", rec.Header().Get("Cache-Control"))
			}
		})
	}
}

type limitedCountReader struct {
	remaining int64
	readBytes int64
}

func (r *limitedCountReader) Read(p []byte) (int, error) {
	if r.remaining <= 0 {
		return 0, io.EOF
	}
	n := len(p)
	if int64(n) > r.remaining {
		n = int(r.remaining)
	}
	for i := 0; i < n; i++ {
		p[i] = 'x'
	}
	r.remaining -= int64(n)
	r.readBytes += int64(n)
	return n, nil
}

func TestLocalStorageRejectsSymlinksAndCapsOversizedUploads(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "target.txt")
	if err := os.WriteFile(outsideFile, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	store := LocalStorage{Root: root}
	ctx := context.Background()

	if err := os.MkdirAll(filepath.Join(root, "org"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "org", "linkdir")); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(ctx, "org/linkdir/target.txt"); err == nil {
		t.Fatal("Get traversed symlinked directory")
	}
	if ok, _ := store.Exists(ctx, "org/linkdir/target.txt"); ok {
		t.Fatal("Exists traversed symlinked directory")
	}
	if err := store.Delete(ctx, "org/linkdir/target.txt"); err == nil {
		t.Fatal("Delete traversed symlinked directory")
	}
	if _, err := store.Put(ctx, storage.PutInput{Key: "org/linkdir/new.txt", Body: strings.NewReader("x"), ExpectedSize: 1}); err == nil {
		t.Fatal("Put traversed symlinked directory")
	}

	cr := &limitedCountReader{remaining: 1 << 20}
	if _, err := store.Put(ctx, storage.PutInput{Key: "org/big", Body: cr, ExpectedSize: 4}); err == nil {
		t.Fatal("expected size mismatch error")
	}
	if cr.readBytes > 5 {
		t.Fatalf("expected Put to stop reading at ExpectedSize+1 (<=5), read %d", cr.readBytes)
	}
}

func TestScanJobForOrgValidatesUUIDs(t *testing.T) {
	ev := &EvidenceService{}
	if err := ev.ScanJobForOrg(context.Background(), "", ""); err == nil {
		t.Fatal("blank evidenceID must be rejected")
	}
	if err := ev.ScanJobForOrg(context.Background(), "", "not-a-uuid"); err == nil {
		t.Fatal("non-UUID evidenceID must be rejected")
	}
	if err := ev.ScanJobForOrg(context.Background(), "not-a-uuid", "00000000-0000-4000-8000-000000000001"); err == nil {
		t.Fatal("non-UUID organisationID must be rejected")
	}
}

func TestParseAnnotationRejectsOversizedDrawingPayload(t *testing.T) {
	huge := strings.Repeat("1,2 ", 40_000)
	if _, err := parseAnnotation(form{"type": "drawing", "points": huge}); err == nil {
		t.Fatal("oversized drawing payload must be rejected")
	}
	op, err := parseAnnotation(form{"type": "drawing", "points": "1,2 10,20"})
	if err != nil || len(op.Points) != 2 {
		t.Fatalf("valid drawing failed: op=%+v err=%v", op, err)
	}
}

func TestIsSafeRedirectURL(t *testing.T) {
	for _, good := range []string{
		"https://s3.ap-southeast-2.amazonaws.com/bucket/key?X-Amz-Signature=abc",
		"http://minio.internal:9000/bucket/key",
	} {
		if !isSafeRedirectURL(good) {
			t.Fatalf("expected safe redirect URL %q", good)
		}
	}
	for _, bad := range []string{
		"",
		"javascript:alert(1)",
		"https://",
		"https://user:pass@storage.example/key",
		"https://storage.example/key\r\nX-Injected: 1",
		"https://storage.example/key\x00",
		"https://storage.example/key\x7f",
	} {
		if isSafeRedirectURL(bad) {
			t.Fatalf("accepted unsafe redirect URL %q", bad)
		}
	}
}

func TestRequestFindingAssistValidatesActionAndUUIDs(t *testing.T) {
	cfg, _ := config.FromEnv(func(k string) string {
		if k == "AI_ENABLED" {
			return "true"
		}
		return ""
	})
	assist := &Assist{svc: &Service{d: &app.Deps{Config: cfg}}}
	actor := authz.Actor{OrganisationID: "00000000-0000-4000-8000-000000000001", UserID: "00000000-0000-4000-8000-000000000002"}
	if _, err := assist.RequestFindingAssist(context.Background(), actor, "00000000-0000-4000-8000-000000000003", "bogus", "", AIConfirmation); err == nil || !strings.Contains(err.Error(), "Unsupported AI assist action") {
		t.Fatalf("expected unsupported action error, got %v", err)
	}
	if _, err := assist.RequestFindingAssist(context.Background(), actor, "not-a-uuid", "remediation", "", AIConfirmation); err == nil || !strings.Contains(err.Error(), "Finding is unavailable") {
		t.Fatalf("expected invalid finding UUID error, got %v", err)
	}
	if _, err := assist.RequestFindingAssist(context.Background(), actor, "00000000-0000-4000-8000-000000000003", "vision_caption", "not-a-uuid", AIConfirmation); err == nil || !strings.Contains(err.Error(), "Selected evidence image is unavailable") {
		t.Fatalf("expected invalid evidence UUID error, got %v", err)
	}
	got := redactPromptText("Host ALPHA-HOST-01 and alpha-host leaked REDACT token", map[string]any{
		"redactionTerms": "alpha-host, ALPHA-HOST-01\nredact",
	})
	if got != "Host [REDACTED] and [REDACTED] leaked [REDACTED] token" {
		t.Fatalf("redactPromptText = %q", got)
	}
	gotArr := redactPromptText("Secret prod.internal host", map[string]any{
		"redactionTerms": []any{"prod.internal"},
	})
	if gotArr != "Secret [REDACTED] host" {
		t.Fatalf("redactPromptText array = %q", gotArr)
	}
}
