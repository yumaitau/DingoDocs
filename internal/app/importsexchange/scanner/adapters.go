// Package scanner ports src/lib/imports/adapters.ts: the 21 scanner import
// adapters, their normalisation and fingerprints. Behaviour (including
// which optional fields are present, empty or absent) is kept identical so
// fingerprints and stored import items match the Node implementation.
package scanner

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// AdapterNames mirrors importAdapterNames (order is the UI option order).
var AdapterNames = []string{
	"nmap", "nessus", "openvas", "zap", "burp", "nuclei", "sarif", "trivy",
	"grype", "nikto", "wpscan", "testssl", "prowler", "scoutsuite",
	"bloodhound", "plextrac", "dradis", "ghostwriter", "sysreptor", "csv", "json",
}

// MaxImportBytes mirrors maxScannerImportBytes.
const MaxImportBytes = 2_000_000

// MaxRecords is the per-import record cap.
const MaxRecords = 10_000

// IsAdapter reports whether name is a supported adapter.
func IsAdapter(name string) bool {
	for _, a := range AdapterNames {
		if a == name {
			return true
		}
	}
	return false
}

// Item mirrors NormalizedImportItem. Pointer fields are optional: nil is
// `undefined` (absent from JSON), a non-nil pointer is present (possibly "").
type Item struct {
	ExternalID      *string   `json:"externalId,omitempty"`
	Title           string    `json:"title"`
	Description     *string   `json:"description,omitempty"`
	Remediation     *string   `json:"remediation,omitempty"`
	Severity        string    `json:"severity"`
	AssetIdentifier *string   `json:"assetIdentifier,omitempty"`
	Port            *Num      `json:"port,omitempty"`
	Protocol        *string   `json:"protocol,omitempty"`
	CvssScore       *Num      `json:"cvssScore,omitempty"`
	References      *[]string `json:"references,omitempty"`
	Fingerprint     string    `json:"fingerprint"`
}

// Error is a user-facing parse failure (a plain `throw new Error` in TS).
type Error struct{ Message string }

func (e *Error) Error() string { return e.Message }

func errorf(format string, args ...any) error {
	return &Error{Message: fmt.Sprintf(format, args...)}
}

func errTooManyRecords() error {
	return errorf("Import contains more than 10,000 records")
}

// typeError mirrors a JavaScript TypeError raised by unguarded property
// access in the TS adapters (e.g. JSON `null` documents).
type typeError struct{ msg string }

func sp(s string) *string { return &s }

func refs(list []string) *[]string { return &list }

// Parse mirrors parseScannerImport.
func Parse(adapter string, data []byte) (items []Item, err error) {
	if len(data) > MaxImportBytes {
		return nil, errorf("Import file exceeds maximum size (%d bytes)", MaxImportBytes)
	}
	if !utf8.Valid(data) {
		return nil, errorf("The encoded data was not valid for encoding utf-8")
	}
	source := strings.TrimPrefix(string(data), "\ufeff") // TextDecoder drops the BOM
	if Trim(source) == "" {
		return nil, errorf("Import source is empty")
	}
	if strings.HasPrefix(TrimStart(source), "<") {
		if source, err = dropDoctype(source); err != nil {
			return nil, err
		}
	}
	defer func() {
		if r := recover(); r != nil {
			te, ok := r.(typeError)
			if !ok {
				panic(r)
			}
			items, err = nil, &Error{Message: te.msg}
		}
	}()
	var raw []Item
	switch adapter {
	case "csv":
		raw, err = parseCSV(source)
	case "json":
		raw, err = parseJSONSource(source)
	case "nuclei":
		raw, err = parseNuclei(source)
	case "nmap":
		raw, err = parseNmap(source)
	case "nessus":
		raw, err = parseNessus(source)
	case "openvas":
		raw, err = parseBlocks(source, "result", blockFields{"name", "description", "solution", "threat", "host", "nvt oid"})
	case "burp":
		raw, err = parseBlocks(source, "issue", blockFields{"name", "issueDetail", "remediationDetail", "severity", "host", "serialNumber"})
	case "zap":
		if strings.HasPrefix(TrimStart(source), "{") {
			raw, err = parseZapJSON(source)
		} else {
			raw, err = parseBlocks(source, "alertitem", blockFields{"alert", "desc", "solution", "riskdesc", "uri", "pluginid"})
		}
	case "sarif":
		raw, err = parseSarif(source)
	case "trivy":
		raw, err = parseTrivy(source)
	case "grype":
		raw, err = parseGrype(source)
	case "nikto":
		raw, err = parseNikto(source)
	case "wpscan":
		raw, err = parseWpscan(source)
	case "testssl":
		raw, err = parseTestssl(source)
	case "prowler":
		raw, err = parseProwler(source)
	case "scoutsuite":
		raw, err = parseScoutsuite(source)
	case "bloodhound":
		raw, err = parseBloodhound(source)
	case "plextrac", "dradis", "ghostwriter", "sysreptor":
		raw, err = parseGenericFindings(source, adapter)
	default:
		return nil, errorf("Unsupported adapter: %s", adapter)
	}
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, errorf("No supported %s records were found", adapter)
	}
	if len(raw) > MaxRecords {
		return nil, errTooManyRecords()
	}
	for i := range raw {
		raw[i].Fingerprint = Fingerprint(adapter, raw[i])
		// A blank score reads as 0, and 0.0 means "no impact", which only an
		// informational record can claim. Valid CVSS base scores lie in [0, 10].
		if score, ok := NumberValue(raw[i].CvssScore); ok && ((score == 0 && raw[i].Severity != "informational") || score < 0 || score > 10) {
			raw[i].CvssScore = nil
		}
	}
	return raw, nil
}

// Fingerprint mirrors fingerprint(): sha256 of
// JSON.stringify([adapter, externalId ?? "", assetIdentifier ?? "", port ?? "", title.toLowerCase()]).
func Fingerprint(adapter string, item Item) string {
	parts := []any{adapter, "", "", "", ToLower(item.Title)}
	if item.ExternalID != nil {
		parts[1] = *item.ExternalID
	}
	if item.AssetIdentifier != nil {
		parts[2] = *item.AssetIdentifier
	}
	if item.Port != nil {
		parts[3] = *item.Port
	}
	sum := sha256.Sum256([]byte(Stringify(parts)))
	return hex.EncodeToString(sum[:])
}

func parseJSONValue(source string) any {
	v, err := ParseJSON(source)
	if err != nil {
		panic(typeError{err.Error()})
	}
	return v
}

// member is `value.key` where a nullish value throws a TypeError.
func member(v any, key string) any {
	if isNullish(v) {
		panic(typeError{fmt.Sprintf("Cannot read properties of %s (reading '%s')", jsString(v), key)})
	}
	return get(v, key)
}

func stringList(v any) []string {
	arr, _ := asArray(v)
	out := []string{}
	for _, e := range arr {
		if s := str(e); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// ---- nuclei ----------------------------------------------------------------

func parseNuclei(source string) ([]Item, error) {
	records, err := parseNucleiRecords(source)
	if err != nil {
		return nil, err
	}
	items := make([]Item, 0, min(len(records), MaxRecords+1))
	for index, raw := range records {
		info := newObj()
		if o, ok := raw.Get("info").(*Obj); ok {
			info = o
		}
		title := str(coalesce(info.Get("name"), raw.Get("name"), raw.Get("template-id"), raw.Get("template_id")))
		if title == "" {
			return nil, errorf("Nuclei record %d has no title", index+1)
		}
		var references []string
		hasRefs := false
		if arr, ok := asArray(info.Get("reference")); ok {
			references, hasRefs = stringList(arr), true
		} else if s := str(info.Get("reference")); s != "" {
			references, hasRefs = []string{s}, true
		} else if arr, ok := asArray(raw.Get("references")); ok {
			references, hasRefs = stringList(arr), true
		}
		item := Item{
			ExternalID:      sp(str(coalesce(raw.Get("template-id"), raw.Get("template_id"), raw.Get("template-path"), float64(index)))),
			Title:           title,
			Description:     sp(str(coalesce(info.Get("description"), raw.Get("description"), raw.Get("extracted-results")))),
			Remediation:     sp(str(coalesce(info.Get("remediation"), info.Get("recommendation")))),
			Severity:        MapSeverity(coalesce(info.Get("severity"), raw.Get("severity"))),
			AssetIdentifier: CleanHost(str(coalesce(raw.Get("host"), raw.Get("ip"), raw.Get("matched-at"), raw.Get("matched_at"), raw.Get("url")))),
			Port:            number(raw.Get("port")),
			Protocol:        sp(str(coalesce(raw.Get("type"), raw.Get("protocol")))),
			CvssScore:       number(coalesce(info.Get("cvss_score"), info.Get("cvssScore"), info.Get("cvss-score"))),
		}
		if hasRefs && len(references) > 0 {
			item.References = refs(references)
		}
		items = append(items, item)
		if len(items) > MaxRecords {
			return nil, errTooManyRecords()
		}
	}
	return items, nil
}

func parseNucleiRecords(source string) ([]*Obj, error) {
	trimmed := Trim(source)
	if trimmed == "" {
		return nil, nil
	}
	parsed, err := ParseJSON(trimmed)
	if err == nil {
		switch v := parsed.(type) {
		case []any:
			return records(v), nil
		case *Obj:
			if arr, ok := asArray(v.Get("results")); ok {
				return records(arr), nil
			}
			if arr, ok := asArray(v.Get("findings")); ok {
				return records(arr), nil
			}
			return []*Obj{v}, nil
		}
		return nil, errorf("Nuclei output must be JSON, JSONL, or a results array")
	}
	var rows []*Obj
	rest := trimmed
	for index := 0; ; index++ {
		line := rest
		nl := strings.IndexByte(rest, '\n')
		if nl >= 0 {
			line = strings.TrimSuffix(rest[:nl], "\r")
			rest = rest[nl+1:]
		} else {
			line = strings.TrimSuffix(line, "\r")
		}
		if Trim(line) != "" {
			value, err := ParseJSON(line)
			if err != nil {
				return nil, errorf("Nuclei JSONL line %d is not valid JSON", index+1)
			}
			o, ok := value.(*Obj)
			if !ok {
				return nil, errorf("Nuclei JSONL line %d is not an object", index+1)
			}
			rows = append(rows, o)
			if len(rows) > MaxRecords {
				return nil, errTooManyRecords()
			}
		}
		if nl < 0 {
			break
		}
	}
	return rows, nil
}

func records(arr []any) []*Obj {
	var out []*Obj
	for _, v := range arr {
		if o, ok := v.(*Obj); ok {
			out = append(out, o)
		}
	}
	return out
}

// ---- sarif -----------------------------------------------------------------

// flatMapResults mirrors `value.runs?.flatMap((run) => run.results ?? []) ?? []`.
func flatMapResults(value any) []any {
	runs := member(value, "runs")
	if isNullish(runs) {
		return nil
	}
	arr, ok := asArray(runs)
	if !ok {
		panic(typeError{"value.runs?.flatMap is not a function"})
	}
	var out []any
	for _, run := range arr {
		results := coalesce(member(run, "results"), []any{})
		if list, ok := asArray(results); ok {
			out = append(out, list...)
		} else {
			out = append(out, results)
		}
	}
	return out
}

func parseSarif(source string) ([]Item, error) {
	results := flatMapResults(parseJSONValue(source))
	var items []Item
	for index, raw := range results {
		r, ok := raw.(*Obj)
		if !ok {
			continue
		}
		message, _ := r.Get("message").(*Obj)
		title := str(r.Get("ruleId"))
		if title == "" {
			title = str(message.Get("text"))
		}
		if title == "" {
			title = fmt.Sprintf("SARIF result %d", index+1)
		}
		var location *Obj
		if arr, ok := asArray(r.Get("locations")); ok {
			location = firstRecord(arr)
		}
		physical, _ := location.Get("physicalLocation").(*Obj)
		artifact, _ := physical.Get("artifactLocation").(*Obj)
		var logical *Obj
		if arr, ok := asArray(location.Get("logicalLocations")); ok {
			logical = firstRecord(arr)
		} else if arr, ok := asArray(r.Get("logicalLocations")); ok {
			logical = firstRecord(arr)
		}
		asset := str(artifact.Get("uri"))
		if asset == "" {
			asset = str(logical.Get("fullyQualifiedName"))
		}
		if asset == "" {
			asset = str(logical.Get("name"))
		}
		item := Item{
			ExternalID:  sp(str(coalesce(r.Get("ruleId"), r.Get("guid"), float64(index)))),
			Title:       title,
			Description: sp(str(message.Get("text"))),
			Severity:    mapSarifLevel(r.Get("level")),
		}
		if asset != "" {
			item.AssetIdentifier = sp(asset)
		}
		items = append(items, item)
		if len(items) > MaxRecords {
			return nil, errTooManyRecords()
		}
	}
	return items, nil
}

func firstRecord(arr []any) *Obj {
	for _, v := range arr {
		if o, ok := v.(*Obj); ok {
			return o
		}
	}
	return nil
}

func mapSarifLevel(value any) string {
	switch ToLower(str(value)) {
	case "error":
		return "high"
	case "warning":
		return "medium"
	case "note":
		return "low"
	}
	return "informational"
}

// iterate mirrors `for (const x of value ?? [])` over parsed JSON.
func iterate(v any, what string) []any {
	switch x := v.(type) {
	case nil, undefinedT:
		return nil
	case []any:
		return x
	case string:
		out := make([]any, 0, len(x))
		for _, r := range x {
			out = append(out, string(r))
		}
		return out
	}
	panic(typeError{what + " is not iterable"})
}

// ---- trivy / grype ---------------------------------------------------------

func parseTrivy(source string) ([]Item, error) {
	value := parseJSONValue(source)
	var items []Item
	for _, result := range iterate(member(value, "Results"), "value.Results") {
		res, ok := result.(*Obj)
		if !ok {
			continue
		}
		target := str(coalesce(res.Get("Target"), res.Get("TargetName")))
		vulns, _ := asArray(res.Get("Vulnerabilities"))
		for _, vuln := range records(vulns) {
			title := str(vuln.Get("Title"))
			if title == "" {
				title = str(vuln.Get("VulnerabilityID"))
			}
			if title == "" {
				title = "Trivy vulnerability"
			}
			item := Item{
				ExternalID:  sp(str(coalesce(vuln.Get("VulnerabilityID"), vuln.Get("PkgID"), title))),
				Title:       title,
				Description: sp(str(vuln.Get("Description"))),
				Severity:    MapSeverity(vuln.Get("Severity")),
			}
			if fixed := str(vuln.Get("FixedVersion")); fixed != "" {
				item.Remediation = sp("Upgrade to " + fixed)
			}
			if target != "" {
				item.AssetIdentifier = sp(target)
			} else if pkg := str(vuln.Get("PkgName")); pkg != "" {
				item.AssetIdentifier = sp(pkg)
			}
			if u := str(vuln.Get("PrimaryURL")); u != "" {
				item.References = refs([]string{u})
			}
			items = append(items, item)
			if len(items) > MaxRecords {
				return nil, errTooManyRecords()
			}
		}
		misconfigs, _ := asArray(res.Get("Misconfigurations"))
		for _, mis := range records(misconfigs) {
			title := str(mis.Get("Title"))
			if title == "" {
				title = str(mis.Get("ID"))
			}
			if title == "" {
				title = "Trivy misconfiguration"
			}
			item := Item{
				ExternalID:  sp(str(coalesce(mis.Get("ID"), title))),
				Title:       title,
				Description: sp(str(coalesce(mis.Get("Description"), mis.Get("Message")))),
				Remediation: sp(str(mis.Get("Resolution"))),
				Severity:    MapSeverity(mis.Get("Severity")),
			}
			if target != "" {
				item.AssetIdentifier = sp(target)
			}
			items = append(items, item)
			if len(items) > MaxRecords {
				return nil, errTooManyRecords()
			}
		}
	}
	return items, nil
}

func parseGrype(source string) ([]Item, error) {
	value := parseJSONValue(source)
	matches := coalesce(member(value, "matches"), []any{})
	list, ok := asArray(matches)
	if !ok {
		panic(typeError{"(value.matches ?? []).entries is not a function"})
	}
	var items []Item
	for index, match := range list {
		m, ok := match.(*Obj)
		if !ok {
			continue
		}
		vuln, ok := m.Get("vulnerability").(*Obj)
		if !ok {
			vuln = newObj()
		}
		artifact, ok := m.Get("artifact").(*Obj)
		if !ok {
			artifact = newObj()
		}
		title := str(vuln.Get("id"))
		if title == "" {
			title = str(vuln.Get("dataSource"))
		}
		if title == "" {
			title = fmt.Sprintf("Grype match %d", index+1)
		}
		var cvss any = undef
		if arr, ok := asArray(vuln.Get("cvss")); ok && len(arr) > 0 {
			if first, ok := arr[0].(*Obj); ok {
				if metrics, ok := first.Get("metrics").(*Obj); ok {
					cvss = metrics.Get("baseScore")
				}
			}
		}
		item := Item{
			ExternalID:  sp(str(coalesce(vuln.Get("id"), float64(index)))),
			Title:       title,
			Description: sp(str(vuln.Get("description"))),
			Severity:    MapSeverity(vuln.Get("severity")),
			CvssScore:   number(cvss),
		}
		var parts []string
		for _, p := range []string{str(artifact.Get("name")), str(artifact.Get("version"))} {
			if p != "" {
				parts = append(parts, p)
			}
		}
		if asset := strings.Join(parts, "@"); asset != "" {
			item.AssetIdentifier = sp(asset)
		}
		if _, ok := asArray(vuln.Get("urls")); ok {
			if urls := stringList(vuln.Get("urls")); len(urls) > 0 {
				item.References = refs(urls)
			}
		}
		items = append(items, item)
		if len(items) > MaxRecords {
			return nil, errTooManyRecords()
		}
	}
	return items, nil
}

// ---- nikto / nmap / nessus / generic XML ----------------------------------

func parseNikto(source string) ([]Item, error) {
	if err := requireRoot(source, "niktoscan"); err != nil {
		return nil, err
	}
	var items []Item
	for _, details := range blocks(source, "scandetails") {
		detailsTag := firstTag(details, "scandetails")
		host := attr(detailsTag, "targethostname")
		if host == "" {
			host = attr(detailsTag, "targetip")
		}
		if host == "" {
			host = attr(detailsTag, "sitename")
		}
		for _, item := range blocks(details, "item") {
			id := attr(firstTag(item, "item"), "id")
			if id == "" {
				id = text(item, "id")
			}
			description := text(item, "description")
			if description == "" {
				description = text(item, "namelink")
			}
			if description == "" {
				description = "Nikto finding"
			}
			assetSource := host
			if assetSource == "" {
				assetSource = text(item, "uri")
			}
			out := Item{
				Title:           sliceUTF16(description, 200),
				Description:     sp(description),
				Severity:        "informational",
				AssetIdentifier: CleanHost(assetSource),
			}
			if id != "" {
				out.ExternalID = sp(id)
			}
			items = append(items, out)
			if len(items) > MaxRecords {
				return nil, errTooManyRecords()
			}
		}
	}
	return items, nil
}

func parseNmap(xml string) ([]Item, error) {
	if err := requireRoot(xml, "nmaprun"); err != nil {
		return nil, err
	}
	var items []Item
	for _, hostBlock := range blocks(xml, "host") {
		host := attr(firstTag(hostBlock, "address"), "addr")
		if host == "" {
			host = text(hostBlock, "hostname")
		}
		for _, portBlock := range blocks(hostBlock, "port") {
			if attr(firstTag(portBlock, "state"), "state") != "open" {
				continue
			}
			portTag := firstTag(portBlock, "port")
			portNumber := stringToNumber(attr(portTag, "portid"))
			protocol := attr(portTag, "protocol")
			service := attr(firstTag(portBlock, "service"), "name")
			if service == "" {
				service = "unknown service"
			}
			portText := FormatNumber(portNumber)
			p := Num(portNumber)
			items = append(items, Item{
				ExternalID:      sp(host + ":" + portText + "/" + protocol),
				Title:           "Open " + service + " service on " + portText + "/" + protocol,
				Description:     sp("Nmap reported " + service + " reachable on " + host + "."),
				Severity:        "informational",
				AssetIdentifier: sp(host),
				Port:            &p,
				Protocol:        sp(protocol),
			})
			if len(items) > MaxRecords {
				return nil, errTooManyRecords()
			}
		}
	}
	return items, nil
}

func parseNessus(xml string) ([]Item, error) {
	if err := requireRoot(xml, "NessusClientData_v2"); err != nil {
		return nil, err
	}
	var items []Item
	for _, reportHost := range blocks(xml, "ReportHost") {
		host := attr(firstTag(reportHost, "ReportHost"), "name")
		for _, item := range blocks(reportHost, "ReportItem") {
			tag := firstTag(item, "ReportItem")
			title := attr(tag, "pluginName")
			if title == "" {
				title = "Nessus finding"
			}
			severity := attr(tag, "severity")
			if severity == "" {
				severity = text(item, "risk_factor")
			}
			cvss := text(item, "cvss3_base_score")
			if cvss == "" {
				cvss = text(item, "cvss_base_score")
			}
			references := []string{}
			for _, value := range blocks(item, "see_also") {
				if v := decodeXML(Trim(stripTags(value))); v != "" {
					references = append(references, v)
				}
			}
			items = append(items, Item{
				ExternalID:      sp(attr(tag, "pluginID")),
				Title:           title,
				Description:     sp(text(item, "description")),
				Remediation:     sp(text(item, "solution")),
				Severity:        MapSeverity(severity),
				AssetIdentifier: sp(host),
				Port:            number(attr(tag, "port")),
				Protocol:        sp(attr(tag, "protocol")),
				CvssScore:       number(cvss),
				References:      refs(references),
			})
			if len(items) > MaxRecords {
				return nil, errTooManyRecords()
			}
		}
	}
	return items, nil
}

type blockFields struct{ title, description, remediation, severity, host, externalID string }

func parseBlocks(xml, block string, f blockFields) ([]Item, error) {
	if !strings.HasPrefix(TrimStart(xml), "<") {
		return nil, errorf("Expected XML source")
	}
	idTag, idAttr, _ := strings.Cut(f.externalID, " ")
	if idAttr == "" {
		idAttr = "id"
	}
	var items []Item
	for _, item := range blocksLimit(xml, block, MaxRecords+1) {
		externalID := text(item, f.externalID)
		if externalID == "" {
			externalID = attr(firstTag(item, idTag), idAttr)
		}
		title := text(item, f.title)
		if title == "" {
			title = block + " finding"
		}
		items = append(items, Item{
			ExternalID:      sp(externalID),
			Title:           title,
			Description:     sp(text(item, f.description)),
			Remediation:     sp(text(item, f.remediation)),
			Severity:        MapSeverity(text(item, f.severity)),
			AssetIdentifier: CleanHost(text(item, f.host)),
			Port:            leadingPort(text(item, "port")),
			CvssScore:       number(text(item, "cvss_base")),
		})
		if len(items) > MaxRecords {
			return nil, errTooManyRecords()
		}
	}
	return items, nil
}

var leadingDigits = regexp.MustCompile(`^[0-9]+`)

// leadingPort mirrors port(): OpenVAS "443/tcp" -> 443; "general/tcp" -> undefined.
func leadingPort(value string) *Num {
	m := leadingDigits.FindString(Trim(value))
	if m == "" {
		return nil
	}
	return number(m)
}

// ---- wpscan ----------------------------------------------------------------

func parseWpscan(source string) ([]Item, error) {
	value := parseJSONValue(source)
	target := str(coalesce(member(value, "target_url"), get(value, "target")))
	targetURL := str(get(value, "target_url"))
	var items []Item
	pushVuln := func(vuln *Obj, fallbackTitle, asset string) {
		if len(items) > MaxRecords {
			return
		}
		title := str(vuln.Get("title"))
		if title == "" {
			title = str(vuln.Get("to_s"))
		}
		if title == "" {
			title = fallbackTitle
		}
		references := collectWpscanRefs(vuln.Get("references"))
		var first any = undef
		if len(references) > 0 {
			first = references[0]
		}
		item := Item{
			ExternalID:  sp(str(coalesce(vuln.Get("id"), first, title))),
			Title:       title,
			Description: sp(str(coalesce(vuln.Get("description"), vuln.Get("to_s")))),
			Severity:    MapSeverity(coalesce(vuln.Get("severity"), "medium")),
		}
		if fixed := str(vuln.Get("fixed_in")); fixed != "" {
			item.Remediation = sp("Fixed in " + fixed)
		}
		hostSource := asset
		if hostSource == "" {
			hostSource = target
		}
		item.AssetIdentifier = CleanHost(hostSource)
		if len(references) > 0 {
			item.References = refs(references)
		}
		items = append(items, item)
	}
	if arr, ok := asArray(get(value, "interesting_findings")); ok {
		for index, raw := range arr {
			r, ok := raw.(*Obj)
			if !ok {
				continue
			}
			title := str(r.Get("to_s"))
			if title == "" {
				title = str(r.Get("type"))
			}
			if title == "" {
				title = fmt.Sprintf("Interesting finding %d", index+1)
			}
			description := str(r.Get("to_s"))
			if _, ok := asArray(r.Get("interesting_entries")); ok {
				description = strings.Join(stringList(r.Get("interesting_entries")), "\n")
			}
			hostSource := str(r.Get("url"))
			if hostSource == "" {
				hostSource = target
			}
			items = append(items, Item{
				ExternalID:      sp(str(coalesce(r.Get("type"), float64(index)))),
				Title:           title,
				Description:     sp(description),
				Severity:        "informational",
				AssetIdentifier: CleanHost(hostSource),
			})
			if len(items) > MaxRecords {
				return nil, errTooManyRecords()
			}
		}
	}
	walkVulns := func(vulns any, fallback, asset string) {
		switch v := vulns.(type) {
		case []any:
			for index, vuln := range v {
				if o, ok := vuln.(*Obj); ok {
					pushVuln(o, fmt.Sprintf("%s %d", fallback, index+1), asset)
				}
			}
		case *Obj:
			for _, key := range v.Keys() {
				if o, ok := v.Get(key).(*Obj); ok {
					pushVuln(o, key, asset)
				}
			}
		}
	}
	walkVulns(get(value, "vulnerabilities"), "WPScan vulnerability", targetURL)
	if version, ok := get(value, "version").(*Obj); ok {
		walkVulns(version.Get("vulnerabilities"), "WordPress version vulnerability", targetURL)
	}
	for _, bucket := range []string{"plugins", "themes"} {
		group, ok := get(value, bucket).(*Obj)
		if !ok {
			continue
		}
		for _, name := range group.Keys() {
			entry, ok := group.Get(name).(*Obj)
			if !ok {
				continue
			}
			walkVulns(entry.Get("vulnerabilities"), name+" vulnerability", targetURL)
			if len(items) > MaxRecords {
				return nil, errTooManyRecords()
			}
		}
	}
	if len(items) > MaxRecords {
		return nil, errTooManyRecords()
	}
	return items, nil
}

func collectWpscanRefs(references any) []string {
	if !truthy(references) {
		return nil
	}
	if _, ok := asArray(references); ok {
		return stringList(references)
	}
	o, ok := references.(*Obj)
	if !ok {
		return nil
	}
	var out []string
	for _, key := range o.Keys() {
		value := o.Get(key)
		if _, ok := asArray(value); ok {
			out = append(out, stringList(value)...)
		} else if truthy(value) {
			out = append(out, str(value))
		}
	}
	return out
}

// ---- findings-array JSON tools --------------------------------------------

func findingsList(value any) ([]any, bool) {
	if arr, ok := asArray(value); ok {
		return arr, true
	}
	if o, ok := value.(*Obj); ok {
		if arr, ok := asArray(o.Get("findings")); ok {
			return arr, true
		}
	}
	return nil, false
}

func parseTestssl(source string) ([]Item, error) {
	list, ok := findingsList(parseJSONValue(source))
	if !ok {
		return nil, errorf("testssl JSON must be an array of findings")
	}
	var items []Item
	for index, raw := range list {
		r, ok := raw.(*Obj)
		if !ok {
			continue
		}
		id := str(r.Get("id"))
		finding := str(r.Get("finding"))
		if id == "" && finding == "" {
			continue
		}
		title := id
		if title == "" {
			title = finding
		}
		externalID := id
		if externalID == "" {
			externalID = strconv.Itoa(index)
		}
		item := Item{
			ExternalID:      sp(externalID),
			Title:           title,
			Severity:        MapSeverity(r.Get("severity")),
			AssetIdentifier: CleanHost(str(coalesce(r.Get("ip"), r.Get("host"), r.Get("fqdn")))),
			Port:            number(r.Get("port")),
		}
		if finding != "" {
			item.Description = sp(finding)
		}
		items = append(items, item)
		if len(items) > MaxRecords {
			return nil, errTooManyRecords()
		}
	}
	return items, nil
}

func parseProwler(source string) ([]Item, error) {
	list, ok := findingsList(parseJSONValue(source))
	if !ok {
		return nil, errorf("Prowler JSON must be a findings array")
	}
	var items []Item
	for index, raw := range list {
		r, ok := raw.(*Obj)
		if !ok {
			continue
		}
		status := ToUpper(str(coalesce(r.Get("Status"), r.Get("status"))))
		if status == "PASS" || status == "INFO" {
			continue
		}
		title := str(coalesce(r.Get("CheckTitle"), r.Get("check_title"), r.Get("FindingUniqueId")))
		if title == "" {
			title = fmt.Sprintf("Prowler finding %d", index+1)
		}
		var remediation string
		if rem, ok := r.Get("Remediation").(*Obj); ok {
			rec := rem.Get("Recommendation")
			if recObj, ok := rec.(*Obj); ok && truthy(rec) {
				remediation = str(recObj.Get("Text"))
			} else {
				remediation = str(rem)
			}
		} else {
			remediation = str(coalesce(r.Get("Remediation"), r.Get("remediation")))
		}
		item := Item{
			ExternalID:      sp(str(coalesce(r.Get("FindingUniqueId"), r.Get("CheckID"), r.Get("check_id"), float64(index)))),
			Title:           title,
			Description:     sp(str(coalesce(r.Get("Description"), r.Get("description"), r.Get("StatusExtended")))),
			Severity:        MapSeverity(coalesce(r.Get("Severity"), r.Get("severity"))),
			AssetIdentifier: sp(str(coalesce(r.Get("ResourceId"), r.Get("resource_id"), r.Get("ResourceUid"), r.Get("AccountId")))),
		}
		if remediation != "" {
			item.Remediation = sp(remediation)
		}
		items = append(items, item)
		if len(items) > MaxRecords {
			return nil, errTooManyRecords()
		}
	}
	return items, nil
}

func parseScoutsuite(source string) ([]Item, error) {
	value := parseJSONValue(source)
	services, ok := member(value, "services").(*Obj)
	if !ok {
		return nil, errorf("ScoutSuite JSON must contain services.*.findings")
	}
	var items []Item
	for _, serviceName := range services.Keys() {
		service, ok := services.Get(serviceName).(*Obj)
		if !ok {
			continue
		}
		findings, ok := service.Get("findings").(*Obj)
		if !ok {
			continue
		}
		for _, findingID := range findings.Keys() {
			finding, ok := findings.Get(findingID).(*Obj)
			if !ok {
				continue
			}
			description := str(finding.Get("description"))
			level := str(finding.Get("level"))
			if description == "" && level == "" {
				continue
			}
			title := description
			if title == "" {
				title = findingID
			}
			item := Item{
				ExternalID:      sp(findingID),
				Title:           title,
				Severity:        mapScoutsuiteLevel(level),
				AssetIdentifier: sp(serviceName),
			}
			if description != "" {
				item.Description = sp(description)
			}
			items = append(items, item)
			if len(items) > MaxRecords {
				return nil, errTooManyRecords()
			}
		}
	}
	return items, nil
}

func mapScoutsuiteLevel(value string) string {
	switch ToLower(value) {
	case "danger", "critical":
		return "critical"
	case "warning":
		return "medium"
	case "warningish", "low":
		return "low"
	case "high":
		return "high"
	case "medium":
		return "medium"
	}
	return "informational"
}

func parseBloodhound(source string) ([]Item, error) {
	value := parseJSONValue(source)
	data, ok := asArray(member(value, "data"))
	if !ok {
		return nil, errorf("BloodHound JSON must contain a data array")
	}
	var items []Item
	for index, raw := range data {
		r, ok := raw.(*Obj)
		if !ok {
			continue
		}
		name := str(coalesce(r.Get("name"), r.Get("ObjectIdentifier"), r.Get("label")))
		if name == "" {
			continue
		}
		description := "BloodHound asset"
		if kind := str(coalesce(r.Get("type"), r.Get("kind"))); kind != "" {
			description = "BloodHound " + kind + " asset"
		}
		items = append(items, Item{
			ExternalID:      sp(str(coalesce(r.Get("ObjectIdentifier"), r.Get("id"), float64(index)))),
			Title:           name,
			Description:     sp(description),
			Severity:        "informational",
			AssetIdentifier: sp(name),
		})
		if len(items) > MaxRecords {
			return nil, errTooManyRecords()
		}
	}
	return items, nil
}

func parseGenericFindings(source, adapter string) ([]Item, error) {
	list, ok := findingsList(parseJSONValue(source))
	if !ok {
		return nil, errorf("%s JSON must contain a findings array", adapter)
	}
	items := make([]Item, 0, min(len(list), MaxRecords+1))
	for index, raw := range list {
		r, ok := raw.(*Obj)
		if !ok {
			return nil, errorf("%s record %d is not an object", adapter, index+1)
		}
		title := str(coalesce(r.Get("title"), r.Get("name")))
		if title == "" {
			return nil, errorf("%s record %d has no title", adapter, index+1)
		}
		item := Item{
			ExternalID:      sp(str(coalesce(r.Get("id"), r.Get("externalId"), float64(index)))),
			Title:           title,
			Description:     sp(str(coalesce(r.Get("description"), r.Get("detail")))),
			Remediation:     sp(str(coalesce(r.Get("remediation"), r.Get("recommendation"), r.Get("solution")))),
			Severity:        MapSeverity(coalesce(r.Get("severity"), r.Get("risk"))),
			AssetIdentifier: CleanHost(str(coalesce(r.Get("asset"), r.Get("host"), r.Get("url"), r.Get("affected_asset")))),
			Port:            number(r.Get("port")),
			Protocol:        sp(str(r.Get("protocol"))),
			CvssScore:       number(coalesce(r.Get("cvssScore"), r.Get("cvss"))),
		}
		if _, ok := asArray(r.Get("references")); ok {
			item.References = refs(stringList(r.Get("references")))
		}
		items = append(items, item)
		if len(items) > MaxRecords {
			return nil, errTooManyRecords()
		}
	}
	return items, nil
}

// ---- ZAP JSON and generic JSON --------------------------------------------

func parseZapJSON(source string) ([]Item, error) {
	value := parseJSONValue(source)
	site := member(value, "site")
	var alerts []any
	if !isNullish(site) {
		sites, ok := asArray(site)
		if !ok {
			panic(typeError{"value.site?.flatMap is not a function"})
		}
		for _, s := range sites {
			list := coalesce(member(s, "alerts"), []any{})
			arr, ok := asArray(list)
			if !ok {
				panic(typeError{"(site.alerts ?? []).map is not a function"})
			}
			for _, alert := range arr {
				a, ok := alert.(*Obj)
				if !ok {
					alerts = append(alerts, alert)
					continue
				}
				// Carry the site into each alert so one plugin on two sites stays distinct.
				merged := newObj()
				if host := coalesce(get(s, "@name"), get(s, "@host")); host != undef {
					merged.Set("host", host)
				}
				if port := get(s, "@port"); port != undef {
					merged.Set("port", port)
				}
				for _, k := range a.Keys() {
					merged.Set(k, a.Get(k))
				}
				alerts = append(alerts, merged)
				if len(alerts) > MaxRecords {
					return nil, errTooManyRecords()
				}
			}
		}
	}
	return parseJSONList(alerts)
}

func parseJSONSource(source string) ([]Item, error) {
	value := parseJSONValue(source)
	var list any = nil
	switch v := value.(type) {
	case []any:
		list = v
	case *Obj:
		list = coalesce(v.Get("findings"), v.Get("vulnerabilities"), v.Get("alerts"))
	}
	arr, ok := asArray(list)
	if !ok {
		return nil, errorf("JSON must contain an array of findings, vulnerabilities, or alerts")
	}
	return parseJSONList(arr)
}

func parseJSONList(list []any) ([]Item, error) {
	items := make([]Item, 0, min(len(list), MaxRecords+1))
	for index, raw := range list {
		_, isObj := raw.(*Obj)
		_, isArr := raw.([]any)
		if !isObj && !isArr {
			return nil, errorf("JSON record %d is not an object", index+1)
		}
		title := str(coalesce(get(raw, "title"), get(raw, "name"), get(raw, "alert")))
		if title == "" {
			return nil, errorf("JSON record %d has no title", index+1)
		}
		item := Item{
			ExternalID:      sp(str(coalesce(get(raw, "id"), get(raw, "pluginId"), get(raw, "pluginid")))),
			Title:           title,
			Description:     sp(str(coalesce(get(raw, "description"), get(raw, "desc")))),
			Remediation:     sp(str(coalesce(get(raw, "remediation"), get(raw, "solution")))),
			Severity:        MapSeverity(coalesce(get(raw, "severity"), get(raw, "riskdesc"), get(raw, "riskcode"), get(raw, "risk"))),
			AssetIdentifier: CleanHost(str(coalesce(get(raw, "asset"), get(raw, "host"), get(raw, "url"), get(raw, "uri")))),
			Port:            number(get(raw, "port")),
			Protocol:        sp(str(get(raw, "protocol"))),
			CvssScore:       number(coalesce(get(raw, "cvssScore"), get(raw, "cvss"))),
		}
		if _, ok := asArray(get(raw, "references")); ok {
			item.References = refs(stringList(get(raw, "references")))
		}
		items = append(items, item)
		if len(items) > MaxRecords {
			return nil, errTooManyRecords()
		}
	}
	return items, nil
}

// ---- CSV -------------------------------------------------------------------

func parseCSV(source string) ([]Item, error) {
	rows, err := csvRows(source)
	if err != nil {
		return nil, err
	}
	var headers []string
	if len(rows) > 0 {
		for _, h := range rows[0] {
			headers = append(headers, ToLower(Trim(h)))
		}
		rows = rows[1:]
	}
	hasHeader := map[string]bool{}
	for _, h := range headers {
		hasHeader[h] = true
	}
	if !hasHeader["title"] && !hasHeader["name"] {
		return nil, errorf("CSV requires a title or name column")
	}
	var items []Item
	index := 0
	for _, row := range rows {
		nonEmpty := false
		for _, cell := range row {
			if cell != "" {
				nonEmpty = true
				break
			}
		}
		if !nonEmpty {
			continue
		}
		record := map[string]string{}
		for column, header := range headers {
			value := ""
			if column < len(row) {
				value = row[column]
			}
			record[header] = value
		}
		field := func(name string) *string {
			if v, ok := record[name]; ok {
				return &v
			}
			return nil
		}
		// `a || b` on optional strings.
		or := func(a, b *string) *string {
			if a != nil && *a != "" {
				return a
			}
			return b
		}
		title := or(field("title"), field("name"))
		if title == nil || *title == "" {
			return nil, errorf("CSV row %d has no title", index+2)
		}
		severity := or(field("severity"), field("risk"))
		var severityValue any = undef
		if severity != nil {
			severityValue = *severity
		}
		var asset string
		if a := or(or(field("asset"), field("host")), field("url")); a != nil {
			asset = *a
		}
		optionalNumber := func(v *string) *Num {
			if v == nil {
				return nil
			}
			return number(*v)
		}
		items = append(items, Item{
			ExternalID:      or(field("id"), field("external_id")),
			Title:           *title,
			Description:     or(field("description"), field("detail")),
			Remediation:     or(field("remediation"), field("solution")),
			Severity:        MapSeverity(severityValue),
			AssetIdentifier: CleanHost(asset),
			Port:            optionalNumber(field("port")),
			Protocol:        field("protocol"),
			CvssScore:       optionalNumber(or(field("cvss"), field("cvss_score"))),
		})
		if len(items) > MaxRecords {
			return nil, errTooManyRecords()
		}
		index++
	}
	return items, nil
}

func rowHasContent(row []string) bool {
	for _, cell := range row {
		if cell != "" {
			return true
		}
	}
	return false
}

func csvRows(source string) ([][]string, error) {
	var rows [][]string
	var row []string
	var value strings.Builder
	quoted := false
	flushRow := func() error {
		row = append(row, value.String())
		value.Reset()
		if len(rows) == 0 || rowHasContent(row) {
			rows = append(rows, row)
			if len(rows) > MaxRecords+1 {
				return errTooManyRecords()
			}
		}
		row = nil
		return nil
	}
	for i := 0; i < len(source); i++ {
		c := source[i]
		switch {
		case c == '"':
			if quoted && i+1 < len(source) && source[i+1] == '"' {
				value.WriteByte('"')
				i++
			} else {
				quoted = !quoted
			}
		case c == ',' && !quoted:
			row = append(row, value.String())
			value.Reset()
		case (c == '\n' || c == '\r') && !quoted:
			if c == '\r' && i+1 < len(source) && source[i+1] == '\n' {
				i++
			}
			if err := flushRow(); err != nil {
				return nil, err
			}
		default:
			value.WriteByte(c)
		}
	}
	if quoted {
		return nil, errorf("CSV contains an unterminated quoted field")
	}
	if value.Len() > 0 || len(row) > 0 {
		if err := flushRow(); err != nil {
			return nil, err
		}
	}
	return rows, nil
}

// ---- host, severity --------------------------------------------------------

var schemePattern = regexp.MustCompile(`(?i)^[a-z][a-z0-9+.-]*://`)
var pathSeparators = regexp.MustCompile(`[/?#]`)
var bracketedHost = regexp.MustCompile(`^\[([^\]]+)\](?::[0-9]*)?$`)

var specialSchemes = map[string]bool{"http": true, "https": true, "ws": true, "wss": true, "ftp": true, "file": true}

// CleanHost mirrors cleanHost(): nil for empty input.
func CleanHost(value string) *string {
	raw := Trim(value)
	if raw == "" {
		return nil
	}
	// Only parse as a URL when there is an explicit scheme; otherwise
	// "host:443" is read as scheme "host:" and bare IPv6 is mangled.
	if schemePattern.MatchString(raw) {
		if host := urlHostname(raw); host != "" {
			return &host
		}
	}
	bare := pathSeparators.Split(schemePattern.ReplaceAllString(raw, ""), 2)[0]
	if m := bracketedHost.FindStringSubmatch(bare); m != nil {
		return &m[1]
	}
	if isIPv6(bare) {
		return &bare
	}
	host, _, _ := strings.Cut(bare, ":")
	if host == "" {
		return nil
	}
	return &host
}

// urlHostname approximates `new URL(raw).hostname` with brackets removed.
func urlHostname(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	host := u.Hostname()
	if host == "" {
		return ""
	}
	if specialSchemes[strings.ToLower(u.Scheme)] {
		host = strings.ToLower(host)
		if addr, err := netip.ParseAddr(host); err == nil && addr.Is6() && addr.Zone() == "" {
			host = addr.String()
		}
	}
	return host
}

func isIPv6(s string) bool {
	addr, err := netip.ParseAddr(s)
	return err == nil && addr.Is6()
}

var (
	severityLead = regexp.MustCompile(`^(?:very[\t\n\v\f\r \x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}]+high|[0-9]+|[a-z]+)`)
	veryHighLead = regexp.MustCompile(`^very[\t\n\v\f\r \x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}]+high$`)
)

// MapSeverity mirrors mapSeverity(): the leading token decides.
func MapSeverity(value any) string {
	if isNullish(value) {
		value = ""
	}
	raw := ToLower(Trim(jsString(value)))
	lead := severityLead.FindString(raw)
	switch {
	case lead == "4" || lead == "critical" || veryHighLead.MatchString(lead):
		return "critical"
	case lead == "3" || lead == "high":
		return "high"
	case lead == "2" || lead == "medium" || lead == "moderate":
		return "medium"
	case lead == "1" || lead == "low":
		return "low"
	}
	return "informational"
}

// NumberValue returns the finite float behind an optional Num.
func NumberValue(n *Num) (float64, bool) {
	if n == nil || math.IsNaN(float64(*n)) || math.IsInf(float64(*n), 0) {
		return 0, false
	}
	return float64(*n), true
}
