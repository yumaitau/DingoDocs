package scanner

// Port of src/lib/imports/adapters.test.ts, diff.test.ts and
// ingest-summary.test.ts. The fixtures are the ones the TS suite (and
// tests/testerarmy/support/scanners.ts) use.

import (
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"
)

var fixtures = map[string]string{
	"nmap":    `<nmaprun><host><address addr="10.0.0.1"/><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port></ports></host></nmaprun>`,
	"nessus":  `<NessusClientData_v2><Report><ReportHost name="host.test"><ReportItem port="443" protocol="tcp" severity="3" pluginID="100" pluginName="TLS issue"><description>Weak configuration</description><solution>Harden TLS</solution></ReportItem></ReportHost></Report></NessusClientData_v2>`,
	"openvas": `<report><results><result><name>OpenVAS issue</name><description>Detail</description><solution>Fix it</solution><threat>High</threat><host>host.test</host><nvt oid="1.2.3"/></result></results></report>`,
	"zap":     `{"site":[{"alerts":[{"pluginid":"1","alert":"ZAP issue","desc":"Detail","solution":"Fix","risk":"Medium","uri":"https://zap.test/path"}]}]}`,
	"burp":    `<issues><issue><serialNumber>1</serialNumber><name>Burp issue</name><issueDetail>Detail</issueDetail><remediationDetail>Fix</remediationDetail><severity>High</severity><host>burp.test</host></issue></issues>`,
	"csv":     "id,title,severity,host,description\n1,CSV issue,low,csv.test,Detail",
	"json":    `{"findings":[{"id":"1","title":"JSON issue","severity":"critical","host":"json.test"}]}`,
	"nuclei": `{"template-id":"CVE-2021-41773","info":{"name":"Apache Path Traversal","severity":"critical","description":"A path traversal in Apache httpd.","remediation":"Upgrade Apache httpd.","reference":["https://nvd.nist.gov/vuln/detail/CVE-2021-41773"]},"host":"https://nuclei.test","port":"443","type":"http"}` +
		"\n" + `{"template-id":"exposed-panel","info":{"name":"Exposed admin panel","severity":"medium"},"host":"10.0.0.8","port":"8080"}`,
	"sarif":       `{"version":"2.1.0","runs":[{"results":[{"ruleId":"js/sql-injection","level":"error","message":{"text":"SQL injection sink"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/db.ts"}}}]}]}]}`,
	"trivy":       `{"Results":[{"Target":"app/package-lock.json","Vulnerabilities":[{"VulnerabilityID":"CVE-2023-1234","Title":"Prototype pollution","Description":"Lodash prototype pollution","Severity":"HIGH","PrimaryURL":"https://avd.aquasec.com/nvd/cve-2023-1234","FixedVersion":"4.17.21","PkgName":"lodash"}],"Misconfigurations":[{"ID":"AVD-DS-0001","Title":"Root user","Description":"Dockerfile runs as root","Severity":"MEDIUM","Resolution":"Use a non-root USER"}]}]}`,
	"grype":       `{"matches":[{"vulnerability":{"id":"CVE-2024-0001","severity":"Critical","description":"RCE in dependency","urls":["https://nvd.nist.gov/vuln/detail/CVE-2024-0001"]},"artifact":{"name":"openssl","version":"1.0.2"}}]}`,
	"nikto":       `<niktoscan><scandetails targetip="10.0.0.5" targethostname="nikto.test"><item id="999990"><description>Retrieved X-Powered-By header: PHP</description><uri>/</uri></item></scandetails></niktoscan>`,
	"wpscan":      `{"target_url":"https://wp.test/","interesting_findings":[{"type":"headers","to_s":"Headers","url":"https://wp.test/","interesting_entries":["X-Powered-By: PHP"]}],"vulnerabilities":{"CVE-2019-9787":{"title":"WordPress XSS","fixed_in":"5.1.1","references":{"cve":["2019-9787"]}}}}`,
	"testssl":     `[{"id":"heartbleed","severity":"HIGH","finding":"VULNERABLE","ip":"10.0.0.9","port":"443"}]`,
	"prowler":     `[{"CheckTitle":"S3 Bucket Public Access","CheckID":"s3_bucket_public_access","FindingUniqueId":"prowler-1","Severity":"high","Status":"FAIL","Description":"Bucket allows public ACL","ResourceId":"arn:aws:s3:::public-bucket","Remediation":{"Recommendation":{"Text":"Block public access"}}}]`,
	"scoutsuite":  `{"services":{"ec2":{"findings":{"ec2-security-group-opens-all-ports":{"description":"Security group opens all ports to the internet","level":"danger"}}}}}`,
	"bloodhound":  `{"data":[{"name":"DOMAIN ADMINS@LAB.LOCAL","type":"Group"}]}`,
	"plextrac":    `{"findings":[{"id":"pt-1","title":"PlexTrac finding","severity":"high","description":"Detail","remediation":"Fix"}]}`,
	"dradis":      `{"findings":[{"id":"dr-1","title":"Dradis finding","severity":"medium","description":"Detail","remediation":"Fix"}]}`,
	"ghostwriter": `{"findings":[{"id":"gw-1","title":"Ghostwriter finding","severity":"low","description":"Detail","remediation":"Fix"}]}`,
	"sysreptor":   `{"findings":[{"id":"sr-1","title":"SysReptor finding","severity":"critical","description":"Detail","remediation":"Fix"}]}`,
}

var titles = map[string]string{
	"nmap": "Open https service", "nessus": "TLS issue", "openvas": "OpenVAS issue",
	"zap": "ZAP issue", "burp": "Burp issue", "csv": "CSV issue", "json": "JSON issue",
	"nuclei": "Apache Path Traversal", "sarif": "js/sql-injection", "trivy": "Prototype pollution",
	"grype": "CVE-2024-0001", "nikto": "Retrieved X-Powered-By", "wpscan": "Headers",
	"testssl": "heartbleed", "prowler": "S3 Bucket Public Access",
	"scoutsuite": "Security group opens all ports", "bloodhound": "DOMAIN ADMINS@LAB.LOCAL",
	"plextrac": "PlexTrac finding", "dradis": "Dradis finding",
	"ghostwriter": "Ghostwriter finding", "sysreptor": "SysReptor finding",
}

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

func mustParse(t *testing.T, adapter, source string) []Item {
	t.Helper()
	items, err := Parse(adapter, []byte(source))
	if err != nil {
		t.Fatalf("%s: %v", adapter, err)
	}
	return items
}

func TestNormalizesEveryAdapter(t *testing.T) {
	if len(fixtures) != len(AdapterNames) {
		t.Fatalf("fixtures cover %d of %d adapters", len(fixtures), len(AdapterNames))
	}
	for _, adapter := range AdapterNames {
		t.Run("normalizes "+adapter, func(t *testing.T) {
			items := mustParse(t, adapter, fixtures[adapter])
			if !strings.Contains(items[0].Title, titles[adapter]) {
				t.Fatalf("title %q does not contain %q", items[0].Title, titles[adapter])
			}
			if !hex64.MatchString(items[0].Fingerprint) {
				t.Fatalf("fingerprint %q", items[0].Fingerprint)
			}
		})
	}
}

func TestRejectsActiveXMLEntities(t *testing.T) {
	_, err := Parse("nmap", []byte(`<!DOCTYPE x [<!ENTITY x SYSTEM "file:///etc/passwd">]><nmaprun>&x;</nmaprun>`))
	if err == nil || !strings.Contains(err.Error(), "not permitted") {
		t.Fatalf("got %v", err)
	}
}

// nmap -oX and Burp write a document type declaration into every export.
func TestAcceptsDocumentTypesWrittenByScanners(t *testing.T) {
	nmap := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<?xml-stylesheet href="file:///usr/share/nmap/nmap.xsl" type="text/xsl"?>
<!-- Nmap 7.98 scan initiated as: nmap -sV -oX - 192.0.2.10 -->
<nmaprun scanner="nmap"><host><address addr="192.0.2.10" addrtype="ipv4"/><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/><script id="http-title" output="&lt;!DOCTYPE html&gt;"/></port></ports></host></nmaprun>`
	items := mustParse(t, "nmap", nmap)
	if len(items) != 1 || items[0].Title != "Open https service on 443/tcp" {
		t.Fatalf("nmap items = %+v", items)
	}
	// The declaration must not affect the stored fingerprint.
	if plain := mustParse(t, "nmap", strings.Replace(nmap, "<!DOCTYPE nmaprun>\n", "", 1)); plain[0].Fingerprint != items[0].Fingerprint {
		t.Fatal("document type changed the fingerprint")
	}

	burp := `<?xml version="1.0"?>
<!DOCTYPE issues [
<!-- the subset's comment > has an apostrophe -->
<!ELEMENT issues (issue*)>
<!ATTLIST issues burpVersion CDATA "">
<!ELEMENT issue (serialNumber, name, host, severity, issueDetail)>
]>
<issues burpVersion="2026.1"><issue><serialNumber>7</serialNumber><name>Cross-site scripting</name><host ip="192.0.2.20">https://app.example.test</host><severity>High</severity><issueDetail><![CDATA[Response: <!DOCTYPE html><!ENTITY shown as data>]]></issueDetail></issue></issues>`
	items = mustParse(t, "burp", burp)
	if len(items) != 1 || items[0].Title != "Cross-site scripting" || !strings.Contains(*items[0].Description, "<!DOCTYPE html>") {
		t.Fatalf("burp items = %+v", items)
	}
}

// Captured responses in JSON and CSV output are data, not XML.
func TestAcceptsHTMLDocumentsInsideJSONAndCSV(t *testing.T) {
	for adapter, source := range map[string]string{
		"nuclei": `{"template-id":"exposed-panel","info":{"name":"Exposed panel","severity":"medium"},"host":"app.example.test","response":"HTTP/1.1 200 OK\r\n\r\n<!DOCTYPE html><html></html>"}`,
		"json":   `{"findings":[{"title":"Default page","severity":"low","description":"<!doctype html>"}]}`,
		"csv":    "title,severity,description\nDefault page,low,<!DOCTYPE html>\n",
	} {
		if items := mustParse(t, adapter, source); len(items) != 1 {
			t.Errorf("%s: %d items, want 1", adapter, len(items))
		}
	}
}

func TestRejectsUnsafeDocumentTypes(t *testing.T) {
	body := `<nmaprun><host><address addr="192.0.2.10"/><port protocol="tcp" portid="80"><state state="open"/></port></host></nmaprun>`
	for name, source := range map[string]string{
		"internal entity":          `<!DOCTYPE nmaprun [<!ENTITY a "b">]>` + body,
		"lower case entity":        `<!doctype nmaprun [<!entity a "b">]>` + body,
		"parameter entity":         `<!DOCTYPE nmaprun [<!ENTITY % p SYSTEM "https://example.test/x.dtd"> %p;]>` + body,
		"entity after comment":     `<?xml version="1.0"?><!-- ok --><!DOCTYPE nmaprun [<!-- ' --><!ENTITY a "b">]>` + body,
		"unclosed declaration":     `<!DOCTYPE nmaprun [` + body,
		"unclosed quote":           `<!DOCTYPE nmaprun SYSTEM "x>` + body,
		"second declaration":       `<!DOCTYPE nmaprun><!DOCTYPE nmaprun>` + body,
		"declaration in the body":  `<nmaprun><!DOCTYPE x>` + body + `</nmaprun>`,
		"entity after a CDATA end": `<nmaprun><![CDATA[x]]><!ENTITY a "b">` + body + `</nmaprun>`,
		"entity in unclosed CDATA": `<nmaprun><![CDATA[<!ENTITY a "b">` + body + `</nmaprun>`,
		"entity in quoted literal": `<!DOCTYPE nmaprun [<!ATTLIST a b CDATA "<!ENTITY">]>` + body,
	} {
		if _, err := Parse("nmap", []byte(source)); err == nil || !strings.Contains(err.Error(), "not permitted") {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestMapsLeadingSeverityToken(t *testing.T) {
	cases := [][2]string{
		{"Medium (High)", "medium"}, {"Low (Medium)", "low"}, {"High", "high"},
		{"Very High", "critical"}, {"very high", "critical"}, {"Very  High", "critical"}, {"very\thigh", "critical"}, {"veryfoohigh", "informational"}, {"critical", "critical"},
		{"4", "critical"}, {"3", "high"}, {"2", "medium"}, {"1", "low"},
		{"0", "informational"}, {"informational", "informational"}, {"info", "informational"},
		{"none", "informational"}, {"", "informational"}, {"unknown", "informational"},
	}
	var parts []string
	for i, c := range cases {
		parts = append(parts, `{"title":"Severity `+string(rune('a'+i))+`","severity":`+Stringify(c[0])+`}`)
	}
	items := mustParse(t, "json", `{"findings":[`+strings.Join(parts, ",")+`]}`)
	for i, c := range cases {
		if items[i].Severity != c[1] {
			t.Errorf("%q -> %q, want %q", c[0], items[i].Severity, c[1])
		}
	}
}

func TestZapRiskdescAndRiskcode(t *testing.T) {
	items := mustParse(t, "zap", `{"site":[{"alerts":[
{"pluginid":"1","alert":"Parenthetical risk","desc":"Detail","solution":"Fix","riskdesc":"Medium (High)","riskcode":"3","uri":"https://zap.test/a"},
{"pluginid":"2","alert":"Code only","desc":"Detail","solution":"Fix","riskcode":"1","uri":"https://zap.test/b"},
{"pluginid":"3","alert":"Legacy risk","desc":"Detail","solution":"Fix","risk":"Medium","uri":"https://zap.test/c"}]}]}`)
	want := [][2]string{{"Parenthetical risk", "medium"}, {"Code only", "low"}, {"Legacy risk", "medium"}}
	for i, w := range want {
		if items[i].Title != w[0] || items[i].Severity != w[1] {
			t.Errorf("%d: %s/%s", i, items[i].Title, items[i].Severity)
		}
	}
	if legacy := mustParse(t, "zap", fixtures["zap"]); legacy[0].Severity != "medium" {
		t.Fatal(legacy[0].Severity)
	}
}

func TestUnwrapsCDATABeforeStrippingTags(t *testing.T) {
	items := mustParse(t, "burp", `<issues><issue><serialNumber>9</serialNumber><name>CDATA issue</name><issueDetail><![CDATA[detail with <b>tag</b>]]></issueDetail><remediationDetail>Fix</remediationDetail><severity>High</severity><host>burp.test</host></issue></issues>`)
	if *items[0].Description != "detail with <b>tag</b>" {
		t.Fatal(*items[0].Description)
	}
}

func TestNucleiJSONLHosts(t *testing.T) {
	items := mustParse(t, "nuclei", fixtures["nuclei"])
	if len(items) != 2 {
		t.Fatal(len(items))
	}
	if items[0].Title != "Apache Path Traversal" || items[0].Severity != "critical" ||
		*items[0].AssetIdentifier != "nuclei.test" || *items[0].Port != 443 {
		t.Fatalf("%+v", items[0])
	}
	if items[1].Severity != "medium" {
		t.Fatal(items[1].Severity)
	}
}

func TestSarifLevels(t *testing.T) {
	items := mustParse(t, "sarif", `{"runs":[{"results":[
{"ruleId":"a","level":"error","message":{"text":"e"}},
{"ruleId":"b","level":"warning","message":{"text":"w"}},
{"ruleId":"c","level":"note","message":{"text":"n"}},
{"ruleId":"d","level":"none","message":{"text":"o"}}]}]}`)
	want := []string{"high", "medium", "low", "informational"}
	for i, w := range want {
		if items[i].Severity != w {
			t.Errorf("%d: %s", i, items[i].Severity)
		}
	}
}

func TestTrivyMisconfigurations(t *testing.T) {
	items := mustParse(t, "trivy", fixtures["trivy"])
	if len(items) != 2 || items[0].Severity != "high" || items[1].Title != "Root user" || items[1].Severity != "medium" {
		t.Fatalf("%+v", items)
	}
}

func TestBloodhoundNodesAreInformational(t *testing.T) {
	item := mustParse(t, "bloodhound", fixtures["bloodhound"])[0]
	if item.Title != "DOMAIN ADMINS@LAB.LOCAL" || item.Severity != "informational" || *item.Description != "BloodHound Group asset" {
		t.Fatalf("%+v", item)
	}
}

func TestScansUnclosedTagsInLinearTime(t *testing.T) {
	hostile := "<nmaprun>" + strings.Repeat("<host>", 80_000) + "</nmaprun>"
	started := time.Now()
	_, err := Parse("nmap", []byte(hostile))
	if err == nil || !strings.Contains(err.Error(), "No supported nmap records") {
		t.Fatalf("got %v", err)
	}
	if time.Since(started) > time.Second {
		t.Fatalf("took %s", time.Since(started))
	}
}

func TestStripsUnclosedCDATAInLinearTime(t *testing.T) {
	detail := strings.Repeat("<![CDATA[", 20_000) + strings.Repeat("<", 80_000)
	hostile := "<issues><issue><name>Slow</name><issueDetail>" + detail + "</issueDetail></issue></issues>"
	started := time.Now()
	items := mustParse(t, "burp", hostile)
	if items[0].Title != "Slow" {
		t.Fatal(items[0].Title)
	}
	if time.Since(started) > time.Second {
		t.Fatalf("took %s", time.Since(started))
	}
}

func TestMatchesTagsCaseInsensitively(t *testing.T) {
	item := mustParse(t, "burp", `<issues><ISSUE><Name>Mixed</NAME><names>skip</names><issueDetail>a <b>b</b><![CDATA[<c>]]></issueDetail><host>h.test</host></ISSUE></issues>`)[0]
	if item.Title != "Mixed" || *item.Description != "a b<c>" || *item.AssetIdentifier != "h.test" {
		t.Fatalf("%+v", item)
	}
}

func TestCleanHost(t *testing.T) {
	cases := []struct {
		in   string
		want *string
	}{
		{"example.com:443", sp("example.com")},
		{"localhost:8080", sp("localhost")},
		{"app.test", sp("app.test")},
		{"app.test/path?q=1", sp("app.test")},
		{"https://Example.com:8443/path", sp("example.com")},
		{"2001:db8::1", sp("2001:db8::1")},
		{"[2001:db8::1]:443", sp("2001:db8::1")},
		{"[2001:db8::1]", sp("2001:db8::1")},
		{"https://[2001:db8::1]:443/x", sp("2001:db8::1")},
		{"10.0.0.1:22", sp("10.0.0.1")},
		{"", nil},
	}
	for _, c := range cases {
		got := CleanHost(c.in)
		if (got == nil) != (c.want == nil) || (got != nil && *got != *c.want) {
			t.Errorf("cleanHost(%q) = %v", c.in, got)
		}
	}
}

func TestOpenVASPortProtocol(t *testing.T) {
	xml := func(port string) string {
		return `<report><results><result><name>TLS issue</name><threat>High</threat><host>host.test</host><port>` + port + `</port><nvt oid="1.2.3"/></result></results></report>`
	}
	https := mustParse(t, "openvas", xml("443/tcp"))[0]
	ssh := mustParse(t, "openvas", xml("22/tcp"))[0]
	general := mustParse(t, "openvas", xml("general/tcp"))[0]
	if *https.Port != 443 || *ssh.Port != 22 || general.Port != nil {
		t.Fatalf("%v %v %v", https.Port, ssh.Port, general.Port)
	}
	if https.Fingerprint == ssh.Fingerprint {
		t.Fatal("fingerprints must differ")
	}
}

func TestZapPluginOnTwoSites(t *testing.T) {
	alert := `{"pluginid":"10021","alert":"Missing header","riskcode":"1"}`
	items := mustParse(t, "zap", `{"site":[{"@name":"https://a.test","@port":"443","alerts":[`+alert+`]},{"@name":"http://b.test:8080","@port":"8080","alerts":[`+alert+`]}]}`)
	if *items[0].AssetIdentifier != "a.test" || *items[0].Port != 443 || *items[1].AssetIdentifier != "b.test" || *items[1].Port != 8080 {
		t.Fatalf("%+v", items)
	}
	if items[0].Fingerprint == items[1].Fingerprint {
		t.Fatal("fingerprints must differ")
	}
}

func TestParseErrorsAreUserFacing(t *testing.T) {
	for _, c := range []struct{ adapter, source, want string }{
		{"json", "   ", "Import source is empty"},
		{"csv", "a,b\n1,2", "CSV requires a title or name column"},
		{"csv", "title\n\"open", "CSV contains an unterminated quoted field"},
		{"json", `{"findings":[{"severity":"low"}]}`, "JSON record 1 has no title"},
		{"nmap", `<x/>`, "Expected nmaprun XML document"},
		{"burp", `{"a":1}`, "Expected XML source"},
		{"testssl", `{"x":1}`, "testssl JSON must be an array of findings"},
		{"nuclei", "{\"a\":1}\nnot json", "Nuclei JSONL line 2 is not valid JSON"},
		{"plextrac", `[1]`, "plextrac record 1 is not an object"},
	} {
		_, err := Parse(c.adapter, []byte(c.source))
		var pe *Error
		if !errors.As(err, &pe) || pe.Message != c.want {
			t.Errorf("%s %q: got %v, want %q", c.adapter, c.source, err, c.want)
		}
	}
	if _, err := Parse("json", []byte{0xff, 0xfe}); err == nil {
		t.Fatal("invalid UTF-8 must be rejected")
	}
	var many []string
	for i := 0; i <= MaxRecords; i++ {
		many = append(many, "x")
	}
	if _, err := Parse("csv", []byte("title\n"+strings.Join(many, "\n"))); err == nil || err.Error() != "Import contains more than 10,000 records" {
		t.Fatalf("got %v", err)
	}
	oversized := make([]byte, MaxImportBytes+1)
	for i := range oversized {
		oversized[i] = 'a'
	}
	if _, err := Parse("csv", oversized); err == nil || !strings.Contains(err.Error(), "maximum size") {
		t.Fatalf("expected max size error, got %v", err)
	}
}

func TestSelfClosingXMLTagsDoNotSwallowFollowingElements(t *testing.T) {
	src := `<report><results><result /><result><name>Real finding</name><description /><solution>Apply patch</solution><threat>High</threat><host>app.test</host><nvt oid="1.2.3"/></result></results></report>`
	items := mustParse(t, "openvas", src)
	if len(items) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(items))
	}
	if items[0].Title != "Real finding" || *items[0].Description != "" || *items[0].Remediation != "Apply patch" {
		t.Fatalf("unexpected parsed item: %+v", items[0])
	}
}

// diff.test.ts
func TestDiffImports(t *testing.T) {
	left := []DiffItem{{"a", "A"}, {"b", "B"}, {"c", "C"}}
	right := []DiffItem{{"b", "B"}, {"c", "C"}, {"d", "D"}}
	added, removed, unchanged := Diff(left, right)
	if fps(added) != "d" || fps(removed) != "a" || fps(unchanged) != "b,c" {
		t.Fatal(fps(added), fps(removed), fps(unchanged))
	}
	same := []DiffItem{{Fingerprint: "x"}, {Fingerprint: "y"}}
	added, removed, unchanged = Diff(same, same)
	if len(added) != 0 || len(removed) != 0 || len(unchanged) != 2 {
		t.Fatal("identical sets")
	}
}

func fps(items []DiffItem) string {
	var out []string
	for _, i := range items {
		out = append(out, i.Fingerprint)
	}
	return strings.Join(out, ",")
}

// ingest-summary.test.ts
func TestIngestSummary(t *testing.T) {
	summary := SummariseIngest("nuclei", "nuclei.jsonl", []SummaryItem{
		{Title: "Apache Path Traversal", Severity: "critical", Action: "create", AssetIdentifier: sp("app.test")},
		{Title: "TLS issue", Severity: "high", Action: "duplicate", AssetIdentifier: sp("app.test")},
	}, 1)
	if summary.Created != 1 || summary.Duplicates != 1 {
		t.Fatal(summary)
	}
	if !strings.Contains(summary.Note, "remain draft") || strings.Contains(summary.Note, "DingoDocs") {
		t.Fatal(summary.Note)
	}
	if !strings.Contains(summary.Timeline, "applied 1 draft finding") {
		t.Fatal(summary.Timeline)
	}
}

func TestShortCircuitsOversizedRecordCountsWithoutAmplification(t *testing.T) {
	// 200k blank CSV lines should not explode memory or produce bogus records.
	blankCSV := "title\nA\n" + strings.Repeat("\n", 200_000)
	items := mustParse(t, "csv", blankCSV)
	if len(items) != 1 || items[0].Title != "A" {
		t.Fatalf("blank CSV: got %d items", len(items))
	}

	cases := []struct {
		name    string
		adapter string
		source  string
	}{
		{"csv 50k rows", "csv", "title\n" + strings.Repeat("x\n", 50_000)},
		{"nuclei 25k jsonl", "nuclei", strings.Repeat("{\"name\":\"a\"}\n", 25_000)},
		{"burp 25k issues", "burp", "<issues>" + strings.Repeat("<issue><name>a</name></issue>", 25_000) + "</issues>"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			started := time.Now()
			_, err := Parse(tc.adapter, []byte(tc.source))
			if err == nil || err.Error() != "Import contains more than 10,000 records" {
				t.Fatalf("got %v, want max records error", err)
			}
			if time.Since(started) > 2*time.Second {
				t.Fatalf("took %s", time.Since(started))
			}
		})
	}
}

func TestDropsOutOfRangeCVSSScores(t *testing.T) {
	items := mustParse(t, "csv", strings.Join([]string{
		"title,severity,cvss",
		"Overflow score,high,100",
		"Above ten,high,10.1",
		"Max valid,critical,10.0",
		"Zero on info,informational,0",
		"Zero on medium,medium,0",
	}, "\n"))
	if len(items) != 5 {
		t.Fatalf("got %d items", len(items))
	}
	if items[0].CvssScore != nil {
		t.Fatalf("score 100 should be dropped, got %+v", items[0].CvssScore)
	}
	if items[1].CvssScore != nil {
		t.Fatalf("score 10.1 should be dropped, got %+v", items[1].CvssScore)
	}
	if v, ok := NumberValue(items[2].CvssScore); !ok || v != 10 {
		t.Fatalf("score 10.0 should be kept, got %+v", items[2].CvssScore)
	}
	if v, ok := NumberValue(items[3].CvssScore); !ok || v != 0 {
		t.Fatalf("score 0 on informational should be kept, got %+v", items[3].CvssScore)
	}
	if items[4].CvssScore != nil {
		t.Fatalf("score 0 on medium should be dropped, got %+v", items[4].CvssScore)
	}
}
