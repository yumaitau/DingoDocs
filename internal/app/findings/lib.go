package findings

import (
	"encoding/json"
	"math"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ---- src/lib/findings/risk-matrix.ts ---------------------------------------

// RiskAxis is one likelihood/impact entry.
type RiskAxis struct {
	Key   string          `json:"key"`
	Label string          `json:"label"`
	Order json.RawMessage `json:"order"`
}

// RiskRating is one matrix cell.
type RiskRating struct {
	Likelihood string `json:"likelihood"`
	Impact     string `json:"impact"`
	Severity   string `json:"severity"`
	Label      string `json:"label"`
	Colour     string `json:"colour"`
}

// RiskMatrixDefinition mirrors RiskMatrixDefinition.
type RiskMatrixDefinition struct {
	Likelihood []RiskAxis   `json:"likelihood"`
	Impact     []RiskAxis   `json:"impact"`
	Ratings    []RiskRating `json:"ratings"`
}

// SeverityFromMatrix mirrors severityFromMatrix ("" = null).
func SeverityFromMatrix(d RiskMatrixDefinition, likelihood, impact string) string {
	l, i := strings.TrimSpace(likelihood), strings.TrimSpace(impact)
	if l == "" || i == "" {
		return ""
	}
	for _, r := range d.Ratings {
		if r.Likelihood == l && r.Impact == i {
			return r.Severity
		}
	}
	return ""
}

// ---- src/lib/findings/sla.ts -----------------------------------------------

// SlaPolicy mirrors SlaPolicyRow (ClientID "" = null).
type SlaPolicy struct {
	Severity string
	Days     int
	ClientID string
}

// DueAtFromSla mirrors dueAtFromSla (nil = undefined). A zero `from`
// means now.
func DueAtFromSla(severity, clientID string, policies []SlaPolicy, from time.Time) *time.Time {
	var match *SlaPolicy
	for i := range policies {
		if policies[i].ClientID != "" && policies[i].ClientID == clientID && policies[i].Severity == severity {
			match = &policies[i]
			break
		}
	}
	if match == nil {
		for i := range policies {
			if policies[i].ClientID == "" && policies[i].Severity == severity {
				match = &policies[i]
				break
			}
		}
	}
	if match == nil || match.Days <= 0 || match.Days > 36_500 {
		return nil
	}
	if from.IsZero() {
		from = time.Now()
	}
	t := from.Add(time.Duration(match.Days) * 24 * time.Hour)
	return &t
}

// positiveDays mirrors src/lib/clients/policy.ts positiveDays (a cited copy;
// the helper belongs to engagements — ARCHITECTURE §4).
func positiveDays(value any) (int, bool) {
	var days float64
	switch v := value.(type) {
	case float64:
		days = v
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return 0, false // Number("") === 0
		}
		f, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return 0, false
		}
		days = f
	case bool:
		if v {
			days = 1
		}
	default:
		return 0, false
	}
	if math.IsNaN(days) || math.IsInf(days, 0) || days <= 0 || days > 36_500 {
		return 0, false
	}
	return int(math.Floor(days)), true
}

// ---- src/lib/findings/qa-lint.ts -------------------------------------------

// QaFindingInput mirrors QaFindingInput.
type QaFindingInput struct {
	ID, Identifier                                                        string
	Remediation, TechnicalDetail, ExecutiveSummary, ReproductionSteps     *string
	ProofOfConcept, BusinessImpact, TechnicalImpact, VerificationGuidance *string
	References                                                            []string
}

// QaLintIssue mirrors QaLintIssue (absent findingId/identifier omitted).
type QaLintIssue struct {
	FindingID  string `json:"findingId,omitempty"`
	Identifier string `json:"identifier,omitempty"`
	Code       string `json:"code"`
	Message    string `json:"message"`
}

var placeholderPattern = regexp.MustCompile(`(?i)\b(TODO|TBD|XXXX)\b`)

// linkedPicturePattern finds Markdown pictures. Report exports never fetch
// them, so the client would read the raw address instead.
var linkedPicturePattern = regexp.MustCompile(`!\[[^\]]*\]\(`)

func narrativeBlob(f QaFindingInput) string {
	var parts []string
	for _, p := range []*string{f.Remediation, f.TechnicalDetail, f.ExecutiveSummary, f.ReproductionSteps,
		f.ProofOfConcept, f.BusinessImpact, f.TechnicalImpact, f.VerificationGuidance} {
		if p != nil && *p != "" {
			parts = append(parts, *p)
		}
	}
	for _, r := range f.References {
		if r != "" {
			parts = append(parts, r)
		}
	}
	return strings.Join(parts, "\n")
}

func blank(p *string) bool { return p == nil || strings.TrimSpace(*p) == "" }

// LintFindings mirrors lintFindings.
func LintFindings(findings []QaFindingInput, evidenceIDs []string) []QaLintIssue {
	issues := []QaLintIssue{}
	mentioned := map[string]bool{}
	for _, f := range findings {
		if blank(f.Remediation) {
			issues = append(issues, QaLintIssue{f.ID, f.Identifier, "missing_remediation", f.Identifier + " is missing remediation"})
		}
		if blank(f.TechnicalDetail) {
			issues = append(issues, QaLintIssue{f.ID, f.Identifier, "empty_technical_detail", f.Identifier + " has empty technical detail"})
		}
		blob := narrativeBlob(f)
		if placeholderPattern.MatchString(blob) {
			issues = append(issues, QaLintIssue{f.ID, f.Identifier, "placeholder_token", f.Identifier + " still contains TODO/TBD/XXXX placeholders"})
		}
		if linkedPicturePattern.MatchString(blob) {
			issues = append(issues, QaLintIssue{f.ID, f.Identifier, "linked_picture", f.Identifier + " links to a picture. Reports print the address instead, so add a Screenshot block to the report and remove the link"})
		}
		for _, id := range evidenceIDs {
			if strings.Contains(blob, id) {
				mentioned[id] = true
			}
		}
	}
	for _, id := range evidenceIDs {
		if mentioned[id] {
			continue
		}
		issues = append(issues, QaLintIssue{Code: "unreferenced_evidence", Message: "Evidence " + id + " is not mentioned in any finding narrative"})
	}
	return issues
}

// ---- src/lib/intel/exploit.ts ----------------------------------------------

// CvePattern mirrors cvePattern.
var CvePattern = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// KevURL mirrors kevUrl.
const KevURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

// encodeURIComponent mirrors the JS builtin.
func encodeURIComponent(s string) string {
	return strings.NewReplacer("+", "%20", "%21", "!", "%27", "'", "%28", "(", "%29", ")", "%2A", "*", "%7E", "~").
		Replace(url.QueryEscape(s))
}

// EpssURL mirrors epssUrl.
func EpssURL(cve string) string {
	return "https://api.first.org/data/v1/epss?cve=" + encodeURIComponent(cve)
}

// ExploitDBURL mirrors exploitDbUrl.
func ExploitDBURL(cve string) string {
	return "https://www.exploit-db.com/search?cve=" + encodeURIComponent(cve)
}

// NormaliseCve mirrors normaliseCve ("" = null).
func NormaliseCve(value string) string {
	t := strings.ToUpper(strings.TrimSpace(value))
	if CvePattern.MatchString(t) {
		return t
	}
	return ""
}

// EpssResponse mirrors EpssResponse.
type EpssResponse struct {
	Data []struct {
		Cve  *string         `json:"cve"`
		Epss json.RawMessage `json:"epss"`
	} `json:"data"`
}

// KevFeed mirrors KevFeed.
type KevFeed struct {
	Vulnerabilities []struct {
		CveID *string `json:"cveID"`
	} `json:"vulnerabilities"`
}

// ParseEpssScore mirrors parseEpssScore (nil = null).
func ParseEpssScore(payload EpssResponse, cve string) *string {
	for _, row := range payload.Data {
		if row.Cve == nil || !strings.EqualFold(*row.Cve, cve) {
			continue
		}
		raw := strings.TrimSpace(string(row.Epss))
		// `!row.epss && row.epss !== 0`: 0 passes, other falsy values fail.
		if raw == "" || raw == "null" || raw == `""` || raw == "false" {
			return nil
		}
		text := raw
		if strings.HasPrefix(raw, `"`) {
			var s string
			if json.Unmarshal([]byte(raw), &s) != nil {
				return nil
			}
			text = strings.TrimSpace(s)
		}
		f, err := strconv.ParseFloat(text, 64)
		if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
			return nil
		}
		s := strconv.FormatFloat(f, 'f', -1, 64)
		return &s
	}
	return nil
}

// CveInKev mirrors cveInKev.
func CveInKev(payload KevFeed, cve string) bool {
	for _, v := range payload.Vulnerabilities {
		if v.CveID != nil && strings.EqualFold(*v.CveID, cve) {
			return true
		}
	}
	return false
}
