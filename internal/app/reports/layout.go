package reports

import (
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"net/mail"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"dingodocs/internal/apperr"
	"dingodocs/internal/authz"
)

// Ports of src/lib/reports/{layout,branding,redact,transition-permission}.ts.

// SectionTypes mirrors sectionTypes.
var SectionTypes = []string{
	"cover", "executive_summary", "reusable_content", "prose", "code", "image",
	"findings", "scope", "assets", "chart", "risk_matrix", "evidence", "appendix",
	"page_break", "table_of_contents", "confidentiality", "document_control",
	"methodology", "severity_ratings", "recommendations", "glossary", "contacts",
	"compliance", cleanupSection, detectionSection,
}

const (
	// MaxLayoutLength mirrors MAX_LAYOUT_LENGTH (40 MB of JSON).
	MaxLayoutLength = 40_000_000
	// MaxImageLength mirrors MAX_IMAGE_LENGTH.
	MaxImageLength = 8_000_000
	maxLogoChars   = 400_000
)

var (
	imagePattern = regexp.MustCompile(`^data:image/(?:png;base64,iVBORw0KGgo|jpeg;base64,/9j/)[A-Za-z0-9+/]+=*$`)
	logoPattern  = imagePattern
	osidPattern  = regexp.MustCompile(`^OS-\d{3,12}$`)
	starterText  = regexp.MustCompile(`\[Write |\[Paste |\[Enter |HOSTNAME|X\.X\.X\.X`)
	hexColour    = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)
)

func isSectionType(t string) bool {
	for _, s := range SectionTypes {
		if s == t {
			return true
		}
	}
	return false
}

// SafeReportImage mirrors safeReportImage: "" when unsafe.
func SafeReportImage(value any) string {
	s, ok := value.(string)
	if !ok || len(s) > MaxImageLength {
		return ""
	}
	if imagePattern.MatchString(s) {
		return s
	}
	return ""
}

// SafeLogoDataURI mirrors safeLogoDataUri: nil when unsafe.
func SafeLogoDataURI(value *string) *string {
	if value == nil || *value == "" {
		return nil
	}
	trimmed := strings.TrimSpace(*value)
	if len(trimmed) > maxLogoChars || !logoPattern.MatchString(trimmed) {
		return nil
	}
	return &trimmed
}

// LogoBytes mirrors logoBytes.
func LogoBytes(value *string) []byte {
	uri := SafeLogoDataURI(value)
	if uri == nil {
		return nil
	}
	return decodeDataURI(*uri)
}

func decodeDataURI(uri string) []byte {
	comma := strings.Index(uri, ",")
	if comma < 0 {
		return nil
	}
	encoded := uri[comma+1:]
	b, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		b, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(encoded, "="))
		if err != nil {
			return nil
		}
	}
	if len(b) == 0 {
		return nil
	}
	return b
}

// invalid is a plain `throw new Error(...)` from the TS layout code: a
// domain error whose message the editor shows (userFacingError).
func invalid(format string, a ...any) error {
	return apperr.Domain(fmt.Sprintf(format, a...))
}

// zodFail is a ZodError thrown by sectionSchema/examSchema.parse. TS
// surfaced err.message (a JSON array of issues) to the editor, which treats
// a leading "[" as a raw trace and shows its fallback text; here it is a
// 400 validation_error ("Request validation failed", which the editor maps
// to the same fallback) carrying zod-shaped issues.
func zodFail(path []any, code, format string, a ...any) error {
	return apperr.Validation(apperr.Issue{Code: code, Path: path, Message: fmt.Sprintf(format, a...)})
}

// ParseReportSections mirrors parseReportSections (zod sectionSchema).
func ParseReportSections(sections []SectionDefinition) ([]SectionDefinition, error) {
	if len(sections) < 1 {
		return nil, zodFail([]any{}, "too_small", "Too small: expected array to have >=1 items")
	}
	if len(sections) > 400 {
		return nil, zodFail([]any{}, "too_big", "Too big: expected array to have <=400 items")
	}
	var totalImagePixels int64
	for i, s := range sections {
		if zodLen(s.ID) < 1 {
			return nil, zodFail([]any{i, "id"}, "too_small", "Too small: expected string to have >=1 characters")
		}
		if zodLen(s.ID) > 100 {
			return nil, zodFail([]any{i, "id"}, "too_big", "Too big: expected string to have <=100 characters")
		}
		if !isSectionType(s.Type) {
			return nil, zodFail([]any{i, "type"}, "invalid_value", "Invalid option: expected one of %s", strings.Join(quoteAll(SectionTypes), "|"))
		}
		if s.Title != nil && zodLen(*s.Title) > 300 {
			return nil, zodFail([]any{i, "title"}, "too_big", "Too big: expected string to have <=300 characters")
		}
		if s.Content != nil && zodLen(*s.Content) > 200_000 {
			return nil, zodFail([]any{i, "content"}, "too_big", "Too big: expected string to have <=200000 characters")
		}
		if s.ReusableKey != nil && zodLen(*s.ReusableKey) > 100 {
			return nil, zodFail([]any{i, "reusableKey"}, "too_big", "Too big: expected string to have <=100 characters")
		}
		if c := s.Condition; c != nil {
			switch c.Field {
			case "hasFindings", "hasEvidence", "hasScope", "status", "hasCritical", "hasHigh":
			default:
				return nil, zodFail([]any{i, "condition", "field"}, "invalid_value", `Invalid option: expected one of "hasFindings"|"hasEvidence"|"hasScope"|"status"|"hasCritical"|"hasHigh"`)
			}
			switch c.Operator {
			case "equals", "not_equals", "truthy":
			default:
				return nil, zodFail([]any{i, "condition", "operator"}, "invalid_value", `Invalid option: expected one of "equals"|"not_equals"|"truthy"`)
			}
			switch c.Value.(type) {
			case nil, string, bool:
			default:
				return nil, zodFail([]any{i, "condition", "value"}, "invalid_union", "Invalid input")
			}
		}
		for key, v := range s.Options {
			switch n := v.(type) {
			case string, bool:
			case float64:
				if math.IsInf(n, 0) || math.IsNaN(n) {
					return nil, zodFail([]any{i, "options", key}, "invalid_union", "Invalid input")
				}
			default:
				return nil, zodFail([]any{i, "options", key}, "invalid_union", "Invalid input")
			}
		}
		if uri, ok := s.Options["imageDataUri"]; ok && truthy(uri) {
			if SafeReportImage(uri) == "" {
				return nil, zodFail([]any{i, "options", "imageDataUri"}, "custom", "Screenshots must be PNG or JPEG images under 8 MB")
			}
			px, err := validateReportImage(uri)
			if err != nil {
				return nil, zodFail([]any{i, "options", "imageDataUri"}, "custom", "%s", err.Error())
			}
			totalImagePixels += px
			if totalImagePixels > maxTotalReportImagePixels {
				return nil, zodFail([]any{i, "options", "imageDataUri"}, "custom", "Combined report screenshots exceed total pixel limit")
			}
		}
	}
	seen := map[string]bool{}
	for _, s := range sections {
		if seen[s.ID] {
			return nil, invalid("Report block identifiers must be unique")
		}
		seen[s.ID] = true
	}
	return sections, nil
}

func quoteAll(values []string) []string {
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = `"` + v + `"`
	}
	return out
}

func utf16Len(s string) int {
	n := 0
	for _, r := range s {
		if r >= 0x10000 {
			n += 2
		} else {
			n++
		}
	}
	return n
}

// truthy mirrors JS truthiness for JSON values.
func truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case float64:
		return x != 0 && !math.IsNaN(x)
	default:
		return true
	}
}

// ParseExam mirrors examSchema.parse.
func ParseExam(e *ReportExam) (*ReportExam, error) {
	if e == nil {
		return nil, nil
	}
	if e.Type != "osai" {
		return nil, zodFail([]any{"type"}, "invalid_value", `Invalid input: expected "osai"`)
	}
	out := ReportExam{
		Type:           "osai",
		OSID:           jsTrim(e.OSID),
		CandidateName:  jsTrim(e.CandidateName),
		CandidateEmail: e.CandidateEmail,
	}
	if zodLen(out.OSID) > 30 {
		return nil, zodFail([]any{"osid"}, "too_big", "Too big: expected string to have <=30 characters")
	}
	if zodLen(out.CandidateName) > 200 {
		return nil, zodFail([]any{"candidateName"}, "too_big", "Too big: expected string to have <=200 characters")
	}
	if out.CandidateEmail != "" && !validEmail(out.CandidateEmail) {
		return nil, zodFail([]any{"candidateEmail"}, "invalid_union", "Invalid input")
	}
	return &out, nil
}

func validEmail(s string) bool {
	addr, err := mail.ParseAddress(s)
	return err == nil && addr.Address == s && strings.Contains(s, ".") && !strings.ContainsAny(s, " ")
}

// OSAIFileStem mirrors osaiFileStem.
func OSAIFileStem(osid string) (string, error) {
	normalized := strings.ToUpper(strings.TrimSpace(osid))
	if !osidPattern.MatchString(normalized) {
		return "", errors.New("Enter your OSID as OS- followed by your candidate number")
	}
	return "OSAI-" + normalized + "-Exam-Report", nil
}

// OSAIReadiness mirrors osaiReadiness.
func OSAIReadiness(sections []SectionDefinition, osid string) []string {
	issues := []string{}
	if _, err := OSAIFileStem(osid); err != nil {
		issues = append(issues, "Enter a valid OSID before downloading the exam PDF.")
	}
	placeholders, missingImages, hasCode := 0, 0, false
	for _, s := range sections {
		if starterText.MatchString(deref(s.Title) + "\n" + deref(s.Content)) {
			placeholders++
		}
		if s.Type == "image" && SafeReportImage(s.Options["imageDataUri"]) == "" {
			missingImages++
		}
		if s.Type == "code" && strings.TrimSpace(deref(s.Content)) != "" {
			hasCode = true
		}
	}
	if placeholders > 0 {
		issues = append(issues, fmt.Sprintf("%d blocks still contain starter instructions. Complete or remove unused blocks.", placeholders))
	}
	if missingImages > 0 {
		issues = append(issues, fmt.Sprintf("%d screenshot blocks need evidence images.", missingImages))
	}
	if !hasCode {
		issues = append(issues, "Add commands, queries, prompts, scripts and console output as selectable text.")
	}
	return issues
}

// ---- redaction (src/lib/reports/redact.ts) ------------------------------

func isWordByte(r rune) bool {
	return r == '_' || (r < unicode.MaxASCII && (unicode.IsLetter(r) || unicode.IsDigit(r)))
}

// RedactReportText mirrors redactReportText: case-insensitive whole-phrase
// replacement with (?<!\w)…(?!\w) boundaries (JS \w is ASCII-only).
func RedactReportText(value string, terms []string) string {
	if value == "" || len(terms) == 0 {
		return value
	}
	phrases := make([]string, 0, len(terms))
	for _, term := range terms {
		if phrase := strings.TrimSpace(term); phrase != "" {
			phrases = append(phrases, phrase)
		}
	}
	if len(phrases) == 0 {
		return value
	}
	// Apply longer phrases first so a shorter term cannot break up a longer
	// withheld phrase and leak the unmatched remainder.
	sort.SliceStable(phrases, func(i, j int) bool { return len(phrases[i]) > len(phrases[j]) })
	output := value
	for _, phrase := range phrases {
		re := regexp.MustCompile("(?i)" + regexp.QuoteMeta(phrase))
		var b strings.Builder
		i, last := 0, 0
		for i <= len(output) {
			loc := re.FindStringIndex(output[i:])
			if loc == nil {
				break
			}
			start, end := i+loc[0], i+loc[1]
			before, after := lastRune(output[:start]), firstRune(output[end:])
			if (before == 0 || !isWordByte(before)) && (after == 0 || !isWordByte(after)) {
				b.WriteString(output[last:start])
				b.WriteString("[REDACTED]")
				last, i = end, end
				if end == start {
					i++
				}
				continue
			}
			_, size := firstRuneSize(output[start:])
			i = start + max(size, 1)
		}
		b.WriteString(output[last:])
		output = b.String()
	}
	return output
}

func lastRune(s string) rune {
	if s == "" {
		return 0
	}
	r, _ := utf8.DecodeLastRuneInString(s)
	return r
}
func firstRune(s string) rune {
	r, _ := firstRuneSize(s)
	return r
}
func firstRuneSize(s string) (rune, int) {
	if s == "" {
		return 0, 0
	}
	return utf8.DecodeRuneInString(s)
}

// ParseRedactionTerms mirrors parseRedactionTerms, accepting comma- or
// newline-separated redaction phrases.
func ParseRedactionTerms(value string) []string {
	if strings.TrimSpace(value) == "" {
		return []string{}
	}
	out := []string{}
	for _, t := range strings.FieldsFunc(value, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' }) {
		if t = strings.TrimSpace(t); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// TransitionPermission mirrors reportTransitionPermission.
func TransitionPermission(toStatus string) authz.Permission {
	switch toStatus {
	case "published", "superseded", "archived":
		return authz.ReportPublish
	case "changes_requested", "qa_approved", "client_review", "approved":
		return authz.FindingApprove
	}
	return authz.FindingCreate
}
