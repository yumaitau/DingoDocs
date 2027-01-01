package reports

import "fmt"

// Ports of src/lib/reports/{professional-template,osai-template,
// disclosure-templates}.ts. The SPA receives these starters from the
// template-builder page data so there is one source of truth.

var DefaultPentestGlossary = []GlossaryRow{
	{"CVSS", "Common Vulnerability Scoring System. A quantitative score describing the technical severity of a finding."},
	{"CVE", "Common Vulnerabilities and Exposures. A public identifier for a known vulnerability."},
	{"CWE", "Common Weakness Enumeration. A community-developed list of software and hardware weakness types."},
	{"PoC", "Proof of concept. Evidence demonstrating that a finding is exploitable under the approved rules of engagement."},
	{"RoE", "Rules of Engagement. The authorised testing window, methods, restrictions, and contacts for this assessment."},
	{"OWASP", "Open Worldwide Application Security Project. A widely used source of application security testing guidance."},
	{"PTES", "Penetration Testing Execution Standard. A structured approach covering pre-engagement, intelligence gathering, threat modelling, exploitation, and reporting."},
}

var DefaultSeverityRatings = []RatingRow{
	{"Critical", "9.0 – 10.0", "Immediate, exploitable compromise of confidentiality, integrity, or availability with organisation-wide impact. Remediate as an incident."},
	{"High", "7.0 – 8.9", "A serious weakness that is practical to exploit and can cause material business or regulatory harm. Prioritise in the current change window."},
	{"Medium", "4.0 – 6.9", "A meaningful control gap that an attacker can combine with other issues. Schedule remediation in the next planned cycle."},
	{"Low", "0.1 – 3.9", "Limited impact in isolation. Address as part of hygiene and defence-in-depth improvements."},
	{"Informational", "0.0", "An observation that does not currently present a practical exploit path. Recorded to support hardening and future assessments."},
}

const DefaultConfidentialityNotice = `This report is confidential and intended solely for the named client. It may contain information that could assist an attacker if disclosed. Recipients must store, transmit, and destroy the document according to its classification.

Do not forward this report, screenshots, or extracts outside the authorised distribution list without written approval from the assessing organisation. Findings remain valid only for the tested systems, the approved scope, and the testing window recorded in this document.

Nothing in this report constitutes a warranty that the environment is free of vulnerabilities. Testing is time-boxed, risk-based, and constrained by the Rules of Engagement.`

const DefaultMethodology = `Testing followed a risk-based methodology aligned with the Penetration Testing Execution Standard and, where applicable, OWASP application testing guidance. Work was constrained by the approved Rules of Engagement.

1. Pre-engagement and scoping — confirm in-scope assets, exclusions, testing windows, authorised methods, and emergency contacts.
2. Reconnaissance and discovery — identify exposed services, application surfaces, identities, and trust boundaries using approved tooling.
3. Vulnerability analysis — combine automated scanners with manual verification. Scanner output is treated as untrusted until a consultant confirms impact.
4. Exploitation and proof — demonstrate practical risk only where authorised. Proof of concept is limited to the minimum evidence required.
5. Post-exploitation and impact — assess blast radius, data exposure, and privilege pathways without unnecessary persistence.
6. Reporting and verification guidance — document each confirmed finding with business impact, reproduction, and remediation that a client engineer can action.

Automated scanners and MCP-connected tools may contribute notes, evidence, and draft findings throughout the engagement. Those drafts are not client-visible until they complete the assessing organisation's review and publication workflow.`

// OSAIGuideURL mirrors OSAI_GUIDE_URL.
const OSAIGuideURL = "https://help.offsec.com/hc/en-us/articles/46593096734612-OSAI-Exam-Guide"

func sec(id, typ, title string) SectionDefinition {
	s := SectionDefinition{ID: id, Type: typ}
	if title != "" {
		s.Title = ptr(title)
	}
	return s
}

func secC(id, typ, title, content string) SectionDefinition {
	s := sec(id, typ, title)
	s.Content = ptr(content)
	return s
}

func withBreak(s SectionDefinition) SectionDefinition {
	s.Options = map[string]any{"pageBreakBefore": true}
	return s
}

func withCondition(s SectionDefinition, field string) SectionDefinition {
	s.Condition = &ReportCondition{Field: field, Operator: "truthy"}
	return s
}

func withReusable(s SectionDefinition, key string) SectionDefinition {
	s.ReusableKey = ptr(key)
	return s
}

// ProfessionalPentestTemplate mirrors professionalPentestTemplate() with no
// overrides (the only call shape used outside tests).
func ProfessionalPentestTemplate() TemplateDefinition {
	return TemplateDefinition{
		Sections: []SectionDefinition{
			sec("cover", "cover", ""),
			sec("document-control", "document_control", "Document control"),
			secC("confidentiality", "confidentiality", "Confidentiality and distribution", DefaultConfidentialityNotice),
			withBreak(sec("toc", "table_of_contents", "Table of contents")),
			secC("executive-summary", "executive_summary", "Executive summary",
				"This report presents the outcomes of {{engagement.name}} ({{engagement.reference}}) performed for {{client.name}} between {{engagement.startDate}} and {{engagement.endDate}}."),
			sec("severity-ratings", "severity_ratings", "Severity classification"),
			withCondition(sec("severity-chart", "chart", "Finding severity overview"), "hasFindings"),
			sec("scope", "scope", "Project scope"),
			secC("exclusions", "prose", "Exclusions and constraints",
				"{{engagement.constraints}}\n\nTesting was limited to the approved scope, methods, and window. Out-of-scope systems were not assessed."),
			withReusable(sec("methodology", "methodology", "Assessment methodology"), "methodology"),
			withBreak(sec("findings", "findings", "Technical findings")),
			sec("recommendations", "recommendations", "Prioritised recommendations"),
			sec("assets", "assets", "Assessed assets"),
			withCondition(sec("evidence", "evidence", "Evidence register"), "hasEvidence"),
			withBreak(sec("glossary", "glossary", "Appendix A — Glossary")),
			sec("contacts", "contacts", "Appendix B — Contacts"),
			secC("appendix", "appendix", "Appendix C — Report controls",
				"This document is controlled according to its classification. Published versions are immutable. Subsequent corrections are issued as a new numbered revision."),
		},
		ReusableContent: map[string]string{"methodology": DefaultMethodology},
		Variables:       map[string]string{},
		Branding: Branding{
			PrimaryColour: "#174b6b",
			AccentColour:  "#d59b2d",
			WhiteLabel:    ptr(true),
			Tagline:       ptr("Confidential security assessment"),
		},
		Typography:     Typography{BodyFont: "Arial", HeadingFont: "Arial", BodySize: 11},
		Header:         PageHeader{Left: ptr("{{organisation.name}}"), Right: ptr("{{report.classification}}"), ShowRule: ptr(true)},
		Footer:         PageFooter{Left: ptr("{{engagement.reference}}"), ShowPageNumbers: ptr(true)},
		Watermark:      ptr("CONFIDENTIAL"),
		Classification: "Confidential",
		Approvals: []Approval{
			{Role: "peer_reviewer", Required: true},
			{Role: "quality_assurance", Required: true},
		},
		Signatures: []Signature{
			{"Prepared by", "Lead consultant"},
			{"Approved by", "Quality assurance"},
			{"Accepted by", "Client representative"},
		},
	}
}

// OSAIReportTemplate mirrors osaiReportTemplate().
func OSAIReportTemplate() TemplateDefinition {
	sections := []SectionDefinition{
		sec("cover", "cover", "OffSec AI Red Teamer Exam Report"),
		sec("contents", "table_of_contents", "Contents"),
		secC("introduction", "prose", "Introduction and assessment objective",
			"[Write the assessment scope, testing dates, objectives and reporting approach. Describe only work actually performed.]"),
		secC("summary", "executive_summary", "Executive summary",
			"[Write an overview of the vulnerabilities, attacks, results and limitations. Summarise the two attack chains, standalone host and shared Domain Controller.]"),
		secC("attack-path", "prose", "High-level attack path",
			"[Write the sequence of entry points, pivots, lateral movement and privilege changes. Distinguish each chain and explain where they converge.]"),
	}
	type target struct{ id, title string }
	var targets []target
	for chain := 1; chain <= 2; chain++ {
		for host := 1; host <= 3; host++ {
			targets = append(targets, target{fmt.Sprintf("chain-%d-host-%d", chain, host), fmt.Sprintf("Chain %d · Host %d", chain, host)})
		}
	}
	targets = append(targets, target{"domain-controller", "Shared Domain Controller"}, target{"standalone", "Standalone AI host"})
	for _, t := range targets {
		sections = append(sections,
			withBreak(secC(t.id, "prose", t.title+" — HOSTNAME (IP: X.X.X.X)",
				"[Write target identity, starting access, enumeration, vulnerability, exploitation steps, privilege escalation if applicable, and outcome. State which chain or foothold provided access. For uncompleted targets, state the limitation rather than inventing success.]")),
			secC(t.id+"-commands", "code", "Commands, queries, prompts and output",
				"[Paste the exact commands, AI prompts, payloads, scripts and relevant console output in execution order. Include prerequisites and intermediate results so a reader can repeat each step.]"),
			secC(t.id+"-sources", "prose", "Exploit sources and modifications",
				"[Write source URLs or include the code used, and describe every modification. Record AI tooling and model interactions. Mark not applicable where appropriate.]"),
			secC(t.id+"-proof", "code", "Proof and access context",
				"[Paste the proof retrieval command, exact output and relevant user/host context. Record the shared Domain Controller proof once and cross-reference it from both chains.]"),
			secC(t.id+"-screenshot", "image", "Exploitation and proof screenshot",
				"[Write a caption identifying the host and demonstrated stage. Add more screenshot blocks for each relevant step.]"),
		)
	}
	sections = append(sections, secC("appendix", "appendix", "Appendix — scripts and AI interaction history",
		"[Write references to supplementary material included in this PDF. Add code blocks for long scripts, prompts and model/session history; include every query as text.]"))
	return TemplateDefinition{
		Sections: sections,
		Exam:     &ReportExam{Type: "osai"},
		Branding: Branding{
			PrimaryColour:    "#17384d",
			AccentColour:     "#be6c35",
			WhiteLabel:       ptr(true),
			OrganisationName: ptr("OffSec AI Red Teamer"),
			Tagline:          ptr("Exam report"),
		},
		Typography:     Typography{BodyFont: "Arial", HeadingFont: "Arial", BodySize: 11},
		Header:         PageHeader{Left: ptr("OSAI exam report")},
		Footer:         PageFooter{Left: ptr("Confidential"), ShowPageNumbers: ptr(true)},
		Classification: "Confidential — examination submission",
	}
}

const (
	cveRecordFormatURL = "https://www.cve.org/AllResources/CveFormat"
	cvssCalculatorURL  = "https://www.first.org/cvss/calculator/4.0"
)

func disclosureTemplate(sections []SectionDefinition, label string) TemplateDefinition {
	return TemplateDefinition{
		Sections: sections,
		Branding: Branding{
			PrimaryColour: "#4a1d14",
			AccentColour:  "#be6c35",
			WhiteLabel:    ptr(true),
			Tagline:       ptr(label),
		},
		Typography:     Typography{BodyFont: "Arial", HeadingFont: "Arial", BodySize: 11},
		Header:         PageHeader{Left: ptr(label)},
		Footer:         PageFooter{Left: ptr("TLP:AMBER until publication"), ShowPageNumbers: ptr(true)},
		Classification: "TLP:AMBER — embargoed until the publication date",
	}
}

// CVEAdvisoryTemplate mirrors cveAdvisoryTemplate().
func CVEAdvisoryTemplate() TemplateDefinition {
	return disclosureTemplate([]SectionDefinition{
		sec("cover", "cover", "Security advisory"),
		secC("summary", "executive_summary", "Summary",
			"[One paragraph: the product, the vulnerability class, who can exploit it (unauthenticated, low-privilege user, local), and the impact. Name the CVE ID once assigned, for example CVE-YYYY-NNNNN.]"),
		secC("identifiers", "prose", "Identifiers and severity",
			"[CVE ID: CVE-YYYY-NNNNN (or \"requested from <CNA>\")\nCWE: CWE-NNN <name>\nCVSS v4.0: <score> <severity>, vector CVSS:4.0/AV:_/AC:_/AT:_/PR:_/UI:_/VC:_/VI:_/VA:_/SC:_/SI:_/SA:_\nCVSS v3.1 (if the vendor or NVD still uses it): <score>, vector CVSS:3.1/...\nScore with the FIRST calculator: "+cvssCalculatorURL+"]"),
		secC("affected", "prose", "Affected products and versions",
			"[Vendor, product, component or package name (with ecosystem, such as npm or PyPI), affected version range (from, up to and excluding the fixed version), and platforms. State the versions you actually tested separately from versions you infer are affected.]"),
		secC("description", "prose", "Vulnerability details",
			"[Root cause: the vulnerable code path, the missing or flawed check, and why input reaches it. Prerequisites and configuration required. Reference files, functions or endpoints by name.]"),
		secC("impact", "prose", "Impact",
			"[What an attacker gains: confidentiality, integrity and availability effects, privilege boundaries crossed, and realistic attack scenarios. Note whether exploitation in the wild is known.]"),
		secC("reproduction", "prose", "Steps to reproduce",
			"[Numbered steps from a clean install of an affected version: setup, configuration, each request or action, and the observable result that proves the issue.]"),
		secC("poc", "code", "Proof of concept",
			"[Minimal request, script or payload that demonstrates the issue without causing harm beyond the test environment. Keep weaponised exploit code out of public advisories until the embargo ends.]"),
		secC("poc-screenshot", "image", "Proof of concept output",
			"[Caption: what the screenshot shows and the version tested.]"),
		secC("remediation", "prose", "Remediation and workarounds",
			"[Fixed version and upgrade path, vendor patch or commit link, and any interim workaround or mitigation with its limitations.]"),
		secC("timeline", "prose", "Disclosure timeline",
			"[YYYY-MM-DD: Vulnerability discovered\nYYYY-MM-DD: Reported to vendor via <channel>\nYYYY-MM-DD: Vendor acknowledged\nYYYY-MM-DD: CVE requested from / assigned by <CNA>\nYYYY-MM-DD: Fix released in <version>\nYYYY-MM-DD: Public disclosure]"),
		secC("credits", "prose", "Credits",
			"[Researcher names, handles and affiliations as they agreed to be credited.]"),
		secC("references", "appendix", "References",
			"[Vendor advisory, patch commit, issue tracker, CVE record and NVD entry once published. CVE record format: "+cveRecordFormatURL+"]"),
	}, "Security advisory")
}

// PoCExploitTemplate mirrors pocExploitTemplate().
func PoCExploitTemplate() TemplateDefinition {
	return disclosureTemplate([]SectionDefinition{
		sec("cover", "cover", "Proof-of-concept exploit write-up"),
		sec("contents", "table_of_contents", "Contents"),
		secC("overview", "executive_summary", "Overview",
			"[The target, the vulnerability or CVE being exploited, what the exploit achieves (for example unauthenticated remote code execution as the service user), and its reliability.]"),
		secC("target", "prose", "Target and test environment",
			"[Product and exact version or commit, operating system and architecture, configuration, network position and the lab setup used. Confirm the environment was owned or authorised for testing.]"),
		secC("root-cause", "prose", "Vulnerability analysis",
			"[Root cause with the relevant source, decompiled code or protocol detail, and how attacker-controlled input reaches it. Reference CVE, CWE and any prior research.]"),
		secC("vulnerable-code", "code", "Vulnerable code path",
			"[Annotated excerpt of the vulnerable function or request handler.]"),
		secC("exploitation", "prose", "Exploitation strategy",
			"[Each stage of the exploit chain: primitives obtained, mitigations bypassed (ASLR, DEP, CSP, authentication, sandboxing), and why each step works. Note any race windows or heap grooming.]"),
		secC("exploit-code", "code", "Exploit code",
			"[Full exploit with usage instructions, dependencies and configurable parameters. Note the source of any reused code and every modification.]"),
		secC("execution", "code", "Execution and output",
			"[Exact command line and console output from a successful run.]"),
		secC("execution-screenshot", "image", "Successful exploitation",
			"[Caption: the access or effect demonstrated, host and user context.]"),
		secC("reliability", "prose", "Reliability and limitations",
			"[Success rate across runs, versions and configurations tested, known failure modes, side effects on the target and clean-up steps.]"),
		secC("detection", "prose", "Detection and mitigation",
			"[Log entries, network signatures or host artefacts defenders can look for, and the fix or configuration change that stops the exploit.]"),
		secC("references", "appendix", "References",
			"[CVE record, vendor advisory, patch, and prior research or public exploits consulted.]"),
	}, "PoC exploit write-up")
}

// RedTeamReportTemplate provides a narrative-first red team exercise report
// covering objectives, Rules of Engagement, attack timeline, attack path,
// detection observations, cleanup tracking, and prioritised recommendations.
func RedTeamReportTemplate() TemplateDefinition {
	return TemplateDefinition{
		Sections: []SectionDefinition{
			sec("cover", "cover", ""),
			sec("document-control", "document_control", "Document control"),
			secC("confidentiality", "confidentiality", "Confidentiality and distribution", DefaultConfidentialityNotice),
			withBreak(sec("toc", "table_of_contents", "Table of contents")),
			secC("executive-summary", "executive_summary", "Executive summary", ""),
			secC("objectives-roe", "prose", "Objectives and rules of engagement",
				"Engagement objectives:\n{{engagement.objectives}}\n\nApproved constraints and exclusions:\n{{engagement.constraints}}\n\nOperations were performed between {{engagement.startDate}} and {{engagement.endDate}} from approved source infrastructure under the signed Rules of Engagement."),
			secC("attack-path", "prose", "Attack path narrative",
				"Summarise the end-to-end adversary emulation path: initial access, execution, persistence, privilege escalation, lateral movement, and objective completion. Highlight the key choke points where defensive controls could have disrupted the chain."),
			secC("narrative-timeline", "prose", "Operations timeline and deconfliction",
				"Record key red team milestones with timestamps (UTC), operator, source and destination hosts, tools used, and MITRE ATT&CK technique IDs to support blue-team deconfliction."),
			withCondition(sec("severity-chart", "chart", "Finding severity overview"), "hasFindings"),
			withBreak(sec("findings", "findings", "Technical findings")),
			secC("detections", "prose", "Detection and response observations",
				"Document which adversary actions generated telemetry, alerts, or blocks, time to detect and respond, and blind spots observed across endpoint, identity, and network monitoring."),
			sec("recommendations", "recommendations", "Prioritised recommendations"),
			secC("cleanup", cleanupSection, "Cleanup and artefact verification",
				"Files, accounts, persistence and configuration changes put in place during the exercise, with their status when this report was prepared."),
			sec("assets", "assets", "Assessed and impacted assets"),
			withCondition(sec("evidence", "evidence", "Evidence register"), "hasEvidence"),
			withBreak(sec("glossary", "glossary", "Appendix A: Glossary")),
			sec("contacts", "contacts", "Appendix B: Contacts"),
		},
		Variables: map[string]string{},
		Branding: Branding{
			PrimaryColour: "#5c1d1d",
			AccentColour:  "#d59b2d",
			WhiteLabel:    ptr(true),
			Tagline:       ptr("Red team exercise report"),
		},
		Typography:     Typography{BodyFont: "Arial", HeadingFont: "Arial", BodySize: 11},
		Header:         PageHeader{Left: ptr("{{organisation.name}}"), Right: ptr("{{report.classification}}"), ShowRule: ptr(true)},
		Footer:         PageFooter{Left: ptr("{{engagement.reference}}"), ShowPageNumbers: ptr(true)},
		Watermark:      ptr("CONFIDENTIAL"),
		Classification: "Confidential",
		Approvals: []Approval{
			{Role: "peer_reviewer", Required: true},
			{Role: "quality_assurance", Required: true},
		},
		Signatures: []Signature{
			{"Prepared by", "Red team lead"},
			{"Approved by", "Quality assurance"},
			{"Accepted by", "Client representative"},
		},
	}
}

// PurpleTeamReportTemplate provides a collaborative purple team exercise
// report focused on ATT&CK scenarios, detection telemetry, and engineering uplift.
func PurpleTeamReportTemplate() TemplateDefinition {
	return TemplateDefinition{
		Sections: []SectionDefinition{
			sec("cover", "cover", ""),
			sec("document-control", "document_control", "Document control"),
			secC("confidentiality", "confidentiality", "Confidentiality and distribution", DefaultConfidentialityNotice),
			withBreak(sec("toc", "table_of_contents", "Table of contents")),
			secC("executive-summary", "executive_summary", "Executive summary", ""),
			secC("exercise-scope", "prose", "Exercise objectives and rules of engagement",
				"Exercise objectives:\n{{engagement.objectives}}\n\nTesting window: {{engagement.startDate}} to {{engagement.endDate}}. Red and blue teams collaborated to validate prevention, telemetry, and detection coverage across prioritised MITRE ATT&CK techniques."),
			sec("scope", "scope", "In-scope systems and telemetry sources"),
			secC("scenario-timeline", "prose", "ATT&CK test scenarios and execution log",
				"List each emulated technique, execution time, source and target hosts, tooling, and whether the action was prevented, alerted, logged, or missed."),
			secC("detection-outcomes", "prose", "Detection and telemetry scorecard",
				"Summarise overall prevention, alert, and telemetry rates by MITRE ATT&CK tactic, noting mean time to detect and high-priority visibility gaps."),
			withCondition(sec("severity-chart", "chart", "Control gap severity overview"), "hasFindings"),
			withBreak(sec("findings", "findings", "Control gaps and technical findings")),
			sec("compliance", "compliance", "Framework and compliance mapping"),
			sec("recommendations", "recommendations", "Detection engineering and hardening recommendations"),
			sec("assets", "assets", "Assessed assets"),
			withCondition(sec("evidence", "evidence", "Evidence register"), "hasEvidence"),
			sec("contacts", "contacts", "Contacts"),
		},
		Variables: map[string]string{},
		Branding: Branding{
			PrimaryColour: "#3b235a",
			AccentColour:  "#d59b2d",
			WhiteLabel:    ptr(true),
			Tagline:       ptr("Purple team exercise report"),
		},
		Typography:     Typography{BodyFont: "Arial", HeadingFont: "Arial", BodySize: 11},
		Header:         PageHeader{Left: ptr("{{organisation.name}}"), Right: ptr("{{report.classification}}"), ShowRule: ptr(true)},
		Footer:         PageFooter{Left: ptr("{{engagement.reference}}"), ShowPageNumbers: ptr(true)},
		Watermark:      ptr("CONFIDENTIAL"),
		Classification: "Confidential",
		Approvals: []Approval{
			{Role: "peer_reviewer", Required: true},
			{Role: "quality_assurance", Required: true},
		},
		Signatures: []Signature{
			{"Prepared by", "Exercise lead"},
			{"Reviewed by", "Blue team lead"},
			{"Accepted by", "Client representative"},
		},
	}
}

// EssentialEightReportTemplate provides an Australian Signals Directorate (ASD)
// Essential Eight and Information Security Manual (ISM) assessment report starter.
// It is a layout for the assessor to fill in. It claims no assessment, maturity
// level or compliance, and the agency chooses the protective marking.
func EssentialEightReportTemplate() TemplateDefinition {
	return TemplateDefinition{
		Sections: []SectionDefinition{
			sec("cover", "cover", ""),
			sec("document-control", "document_control", "Document control"),
			secC("confidentiality", "confidentiality", "Confidentiality and distribution", DefaultConfidentialityNotice),
			withBreak(sec("toc", "table_of_contents", "Table of contents")),
			secC("executive-summary", "executive_summary", "Executive summary", ""),
			secC("maturity-overview", "prose", "Essential Eight maturity summary",
				"Assess each ASD Essential Eight mitigation strategy against the target maturity level (Maturity Level One, Two, or Three):\n\n1. Patch applications\n2. Patch operating systems\n3. Multi-factor authentication\n4. Restrict administrative privileges\n5. Application control\n6. Restrict Microsoft Office macros\n7. User application hardening\n8. Regular backups\n\nRecord the assessed maturity level, key evidence, and any compensating ASD ISM controls for each strategy. State what was tested and what was not, and which version of the Essential Eight maturity model and the ISM was used. This report is not an IRAP assessment or a certification."),
			sec("scope", "scope", "Assessment scope"),
			sec("compliance", "compliance", "Findings with ISM or Essential Eight references"),
			withCondition(sec("severity-chart", "chart", "Control gap severity overview"), "hasFindings"),
			withBreak(sec("findings", "findings", "Technical findings and control gaps")),
			sec("recommendations", "recommendations", "Prioritised maturity uplift roadmap"),
			sec("assets", "assets", "Assessed systems"),
			withCondition(sec("evidence", "evidence", "Evidence register"), "hasEvidence"),
			withBreak(sec("glossary", "glossary", "Appendix A: Glossary")),
			sec("contacts", "contacts", "Appendix B: Contacts"),
		},
		Variables: map[string]string{},
		Branding: Branding{
			PrimaryColour: "#12453b",
			AccentColour:  "#d59b2d",
			WhiteLabel:    ptr(true),
			Tagline:       ptr("Essential Eight and ISM assessment report"),
		},
		Typography:     Typography{BodyFont: "Arial", HeadingFont: "Arial", BodySize: 11},
		Header:         PageHeader{Left: ptr("{{organisation.name}}"), Right: ptr("{{report.classification}}"), ShowRule: ptr(true)},
		Footer:         PageFooter{Left: ptr("{{engagement.reference}}"), ShowPageNumbers: ptr(true)},
		Classification: "[Protective marking set by the agency]",
		Approvals: []Approval{
			{Role: "peer_reviewer", Required: true},
			{Role: "quality_assurance", Required: true},
		},
		Signatures: []Signature{
			{"Prepared by", "Lead assessor"},
			{"Approved by", "Quality assurance"},
			{"Accepted by", "Client representative"},
		},
	}
}

// BlankTemplate mirrors the editor's "blank" starter.
func BlankTemplate() TemplateDefinition {
	t := ProfessionalPentestTemplate()
	t.Sections = []SectionDefinition{secC("opening", "prose", "Report introduction", "")}
	return t
}

// Starters is the editor's "Start from" catalogue.
func Starters() map[string]TemplateDefinition {
	return map[string]TemplateDefinition{
		"osai":            OSAIReportTemplate(),
		"pentest":         ProfessionalPentestTemplate(),
		"red-team":        RedTeamReportTemplate(),
		"purple-team":     PurpleTeamReportTemplate(),
		"essential-eight": EssentialEightReportTemplate(),
		"cve-advisory":    CVEAdvisoryTemplate(),
		"poc-exploit":     PoCExploitTemplate(),
		"blank":           BlankTemplate(),
	}
}

// sectionsForKind mirrors sectionsForKind (nil = keep template sections).
func sectionsForKind(kind string) []SectionDefinition {
	switch kind {
	case "assessment":
		return nil
	case "attestation":
		return []SectionDefinition{
			sec("cover", "cover", ""),
			secC("confidentiality", "confidentiality", "Confidentiality and distribution", DefaultConfidentialityNotice),
			secC("executive-summary", "executive_summary", "Letter of attestation",
				"This letter attests that {{organisation.name}} performed {{engagement.name}} ({{engagement.reference}}) for {{client.name}} between {{engagement.startDate}} and {{engagement.endDate}}."),
			withReusable(sec("methodology", "methodology", "Assessment methodology"), "methodology"),
			sec("scope", "scope", "Project scope"),
			sec("contacts", "contacts", "Contacts"),
		}
	case "remediation_letter":
		return []SectionDefinition{
			sec("cover", "cover", ""),
			secC("executive-summary", "executive_summary", "Remediation summary",
				"This letter summarises remediation priorities from {{engagement.name}} for {{client.name}}."),
			withCondition(sec("chart", "chart", "Finding severity overview"), "hasFindings"),
			sec("recommendations", "recommendations", "Prioritised recommendations"),
			sec("findings", "findings", "Findings and remediation status"),
		}
	case "retest":
		return []SectionDefinition{
			sec("cover", "cover", ""),
			secC("executive-summary", "executive_summary", "Retest summary",
				"This retest report covers verification of previously reported findings for {{engagement.name}}."),
			withCondition(sec("chart", "chart", "Finding severity overview"), "hasFindings"),
			sec("findings", "findings", "Retested findings"),
			sec("recommendations", "recommendations", "Remaining recommendations"),
		}
	case "zero_finding":
		return []SectionDefinition{
			sec("cover", "cover", ""),
			secC("confidentiality", "confidentiality", "Confidentiality and distribution", DefaultConfidentialityNotice),
			secC("executive-summary", "executive_summary", "Executive summary",
				"No confirmed findings were identified during {{engagement.name}} for {{client.name}} within the approved scope and testing window."),
			sec("scope", "scope", "Project scope"),
			withReusable(sec("methodology", "methodology", "Assessment methodology"), "methodology"),
			sec("findings", "findings", "Technical findings"),
			secC("appendix", "appendix", "Report controls",
				"A zero-finding outcome does not guarantee the absence of vulnerabilities outside the tested scope, methods, or window."),
		}
	}
	return ProfessionalPentestTemplate().Sections
}
