package report

import (
	"fmt"
	"strings"
)

type ComplianceFramework string

const (
	PCI_DSS_v4  ComplianceFramework = "PCI-DSS v4.0"
	HIPAA       ComplianceFramework = "HIPAA Security Rule"
	ISO_27001   ComplianceFramework = "ISO 27001:2022"
	NIST_800_53 ComplianceFramework = "NIST SP 800-53"
	SWIFT_CSP   ComplianceFramework = "SWIFT CSP"
)

type ComplianceRequirement struct {
	Framework   ComplianceFramework `json:"framework"`
	ControlID   string              `json:"control_id"`
	Title       string              `json:"title"`
	Description string              `json:"description"`
	Status      string              `json:"status"`     // compliant, non_compliant, unknown
	Severity    string              `json:"severity"`   // critical, high, medium, low
	Findings    []string            `json:"findings,omitempty"`
}

type ComplianceReport struct {
	Requirements []ComplianceRequirement `json:"requirements"`
	Summary      struct {
		PCI_DSS struct {
			Total      int     `json:"total"`
			Passed     int     `json:"passed"`
			Failed     int     `json:"failed"`
			Compliance float64 `json:"compliance_pct"`
		} `json:"pci_dss"`
		HIPAA struct {
			Total      int     `json:"total"`
			Passed     int     `json:"passed"`
			Failed     int     `json:"failed"`
			Compliance float64 `json:"compliance_pct"`
		} `json:"hipaa"`
		ISO27001 struct {
			Total      int     `json:"total"`
			Passed     int     `json:"passed"`
			Failed     int     `json:"failed"`
			Compliance float64 `json:"compliance_pct"`
		} `json:"iso27001"`
		NIST struct {
			Total      int     `json:"total"`
			Passed     int     `json:"passed"`
			Failed     int     `json:"failed"`
			Compliance float64 `json:"compliance_pct"`
		} `json:"nist"`
		SWIFT struct {
			Total      int     `json:"total"`
			Passed     int     `json:"passed"`
			Failed     int     `json:"failed"`
			Compliance float64 `json:"compliance_pct"`
		} `json:"swift"`
		OverallCompliance float64 `json:"overall_compliance"`
		RiskLevel         string  `json:"risk_level"`
	} `json:"summary"`
}

type scanFinding struct {
	category string
	severity string
	detail   string
}

func GenerateComplianceReport(report *ScanReport) *ComplianceReport {
	cr := &ComplianceReport{}
	findings := extractFindings(report)
	reqs := buildRequirements()
	cr.Requirements = evaluateRequirements(reqs, findings)
	cr.Summary = computeSummary(cr.Requirements)
	return cr
}

func extractFindings(report *ScanReport) []scanFinding {
	var f []scanFinding

	if ssl, ok := report.Extra["ssl"]; ok {
		f = append(f, scanFinding{"ssl", "medium", fmt.Sprintf("%v", ssl)})
	}
	if headers, ok := report.Extra["security_headers"]; ok {
		f = append(f, scanFinding{"security_headers", "medium", fmt.Sprintf("%v", headers)})
	}
	if csrf, ok := report.Extra["csrf"]; ok {
		f = append(f, scanFinding{"csrf", "high", fmt.Sprintf("%v", csrf)})
	}
	if xxe, ok := report.Extra["xxe"]; ok {
		f = append(f, scanFinding{"xxe", "critical", fmt.Sprintf("%v", xxe)})
	}
	if ssrf, ok := report.Extra["ssrf"]; ok {
		f = append(f, scanFinding{"ssrf", "high", fmt.Sprintf("%v", ssrf)})
	}
	if ssti, ok := report.Extra["ssti"]; ok {
		f = append(f, scanFinding{"ssti", "critical", fmt.Sprintf("%v", ssti)})
	}
	if cmdInject, ok := report.Extra["cmd_inject"]; ok {
		f = append(f, scanFinding{"command_injection", "critical", fmt.Sprintf("%v", cmdInject)})
	}
	if openRedirect, ok := report.Extra["open_redirect"]; ok {
		f = append(f, scanFinding{"open_redirect", "medium", fmt.Sprintf("%v", openRedirect)})
	}
	if smuggling, ok := report.Extra["smuggling"]; ok {
		f = append(f, scanFinding{"smuggling", "high", fmt.Sprintf("%v", smuggling)})
	}
	if idor, ok := report.Extra["idor"]; ok {
		f = append(f, scanFinding{"idor", "high", fmt.Sprintf("%v", idor)})
	}
	if race, ok := report.Extra["race"]; ok {
		f = append(f, scanFinding{"race_condition", "medium", fmt.Sprintf("%v", race)})
	}
	if cachePoison, ok := report.Extra["cache_poison"]; ok {
		f = append(f, scanFinding{"cache_poison", "high", fmt.Sprintf("%v", cachePoison)})
	}
	if deserialize, ok := report.Extra["deserialize"]; ok {
		f = append(f, scanFinding{"deserialization", "critical", fmt.Sprintf("%v", deserialize)})
	}
	if ognl, ok := report.Extra["ognl"]; ok {
		f = append(f, scanFinding{"ognl_injection", "critical", fmt.Sprintf("%v", ognl)})
	}
	if jwtResults, ok := report.Extra["jwt"]; ok {
		f = append(f, scanFinding{"jwt", "high", fmt.Sprintf("%v", jwtResults)})
	}
	if corsResults, ok := report.Extra["cors"]; ok {
		f = append(f, scanFinding{"cors", "medium", fmt.Sprintf("%v", corsResults)})
	}
	if waf, ok := report.Extra["waf"]; ok && waf != nil {
		f = append(f, scanFinding{"waf", "info", fmt.Sprintf("%v", waf)})
	}
	if techs, ok := report.Extra["technology"]; ok {
		f = append(f, scanFinding{"technology", "info", fmt.Sprintf("%v", techs)})
	}
	if cves, ok := report.Extra["cves"]; ok {
		f = append(f, scanFinding{"cves", "critical", fmt.Sprintf("%v", cves)})
	}
	if cookies, ok := report.Extra["cookies"]; ok {
		f = append(f, scanFinding{"cookies", "medium", fmt.Sprintf("%v", cookies)})
	}
	if hpp, ok := report.Extra["hpp"]; ok {
		f = append(f, scanFinding{"http_parameter_pollution", "medium", fmt.Sprintf("%v", hpp)})
	}
	if hostHeader, ok := report.Extra["host_header"]; ok {
		f = append(f, scanFinding{"host_header_injection", "high", fmt.Sprintf("%v", hostHeader)})
	}
	if ldap, ok := report.Extra["ldap"]; ok {
		f = append(f, scanFinding{"ldap_injection", "critical", fmt.Sprintf("%v", ldap)})
	}
	if nosql, ok := report.Extra["nosql"]; ok {
		f = append(f, scanFinding{"nosql_injection", "critical", fmt.Sprintf("%v", nosql)})
	}
	if crlf, ok := report.Extra["crlf"]; ok {
		f = append(f, scanFinding{"crlf_injection", "high", fmt.Sprintf("%v", crlf)})
	}
	if ssi, ok := report.Extra["ssi"]; ok {
		f = append(f, scanFinding{"ssi_injection", "high", fmt.Sprintf("%v", ssi)})
	}
	if xpath, ok := report.Extra["xpath"]; ok {
		f = append(f, scanFinding{"xpath_injection", "high", fmt.Sprintf("%v", xpath)})
	}
	if protoPollution, ok := report.Extra["prototype_pollution"]; ok {
		f = append(f, scanFinding{"prototype_pollution", "high", fmt.Sprintf("%v", protoPollution)})
	}
	if s3, ok := report.Extra["s3"]; ok {
		f = append(f, scanFinding{"s3_misconfiguration", "high", fmt.Sprintf("%v", s3)})
	}
	if takeovers, ok := report.Extra["takeovers"]; ok {
		f = append(f, scanFinding{"subdomain_takeover", "critical", fmt.Sprintf("%v", takeovers)})
	}
	if email, ok := report.Extra["email"]; ok {
		f = append(f, scanFinding{"email_security", "medium", fmt.Sprintf("%v", email)})
	}
	if services, ok := report.Extra["services"]; ok {
		f = append(f, scanFinding{"exposed_services", "high", fmt.Sprintf("%v", services)})
	}
	if graphql, ok := report.Extra["graphql"]; ok {
		f = append(f, scanFinding{"graphql", "medium", fmt.Sprintf("%v", graphql)})
	}
	if websocket, ok := report.Extra["websocket"]; ok {
		f = append(f, scanFinding{"websocket", "medium", fmt.Sprintf("%v", websocket)})
	}
	if api, ok := report.Extra["api_endpoints"]; ok {
		f = append(f, scanFinding{"api_exposure", "medium", fmt.Sprintf("%v", api)})
	}
	if ssti, ok := report.Extra["ssti"]; ok {
		f = append(f, scanFinding{"template_injection", "critical", fmt.Sprintf("%v", ssti)})
	}
	if fileUpload, ok := report.Extra["file_upload"]; ok {
		f = append(f, scanFinding{"file_upload", "high", fmt.Sprintf("%v", fileUpload)})
	}

	return f
}

type reqDef struct {
	framework   ComplianceFramework
	controlID   string
	title       string
	description string
	severity    string
	categories  []string
}

func buildRequirements() []reqDef {
	return []reqDef{
		// PCI-DSS v4.0
		{PCI_DSS_v4, "1.2.1", "Network Segmentation", "Restrict inbound/outbound traffic to cardholder data", "critical", []string{"exposed_services", "port_scan"}},
		{PCI_DSS_v4, "2.2.2", "Configuration Standards", "Disable insecure services and protocols", "high", []string{"ssl", "smuggling", "http_methods"}},
		{PCI_DSS_v4, "4.2.1", "Encryption of Cardholder Data", "Strong cryptography for transmission", "critical", []string{"ssl"}},
		{PCI_DSS_v4, "6.2.1", "Vulnerability Management", "Address critical vulns within 30 days", "critical", []string{"cves", "command_injection", "sql_injection"}},
		{PCI_DSS_v4, "6.4.1", "Public-Facing Web Protection", "Protect public web apps from attacks", "critical", []string{"xss", "csrf", "ssrf", "xxe"}},
		{PCI_DSS_v4, "7.2.1", "Access Control", "Restrict access to cardholder data", "high", []string{"idor", "cors", "jwt"}},
		{PCI_DSS_v4, "8.3.1", "Authentication", "Multi-factor authentication for remote access", "critical", []string{"csrf", "jwt", "cookies"}},
		{PCI_DSS_v4, "10.2.1", "Audit Logs", "Implement audit logging for all access", "high", []string{"ratelimit"}},
		{PCI_DSS_v4, "11.3.1", "Penetration Testing", "Test segmentation controls every 6 months", "high", []string{"exposed_services"}},
		{PCI_DSS_v4, "12.3.1", "Security Awareness", "Train personnel in security awareness", "medium", []string{"email_security"}},

		// HIPAA Security Rule
		{HIPAA, "164.308(a)(1)", "Security Management", "Risk analysis and management", "critical", []string{"cves", "exposed_services"}},
		{HIPAA, "164.308(a)(4)", "Access Control", "Implement access authorization", "critical", []string{"idor", "cors", "jwt", "csrf"}},
		{HIPAA, "164.308(a)(5)", "Security Awareness", "Security training for workforce", "medium", []string{"email_security"}},
		{HIPAA, "164.308(a)(6)", "Contingency Planning", "Data backup and disaster recovery", "high", []string{"s3_misconfiguration"}},
		{HIPAA, "164.312(a)(1)", "Access Control", "Unique user identification", "high", []string{"authentication", "jwt"}},
		{HIPAA, "164.312(b)", "Audit Controls", "Record and examine access activity", "high", []string{"ratelimit"}},
		{HIPAA, "164.312(c)(1)", "Integrity Controls", "Protect ePHI from improper alteration", "critical", []string{"xxe", "ssrf", "command_injection"}},
		{HIPAA, "164.312(d)", "Person/Entity Authentication", "Verify identity before access", "critical", []string{"authentication", "csrf"}},
		{HIPAA, "164.312(e)(1)", "Transmission Security", "Encrypt ePHI in transit", "critical", []string{"ssl"}},

		// ISO 27001:2022
		{ISO_27001, "A.5.1", "Information Security Policy", "Define and maintain security policy", "medium", []string{"security_headers"}},
		{ISO_27001, "A.5.14", "Information Transfer", "Protect information in transit", "critical", []string{"ssl"}},
		{ISO_27001, "A.5.15", "Access Control", "Control access to information", "high", []string{"idor", "jwt", "cors"}},
		{ISO_27001, "A.5.17", "Authentication", "Strong authentication methods", "critical", []string{"authentication", "csrf", "cookies"}},
		{ISO_27001, "A.5.20", "Supplier Relationships", "Monitor supplier access", "medium", []string{"s3_misconfiguration"}},
		{ISO_27001, "A.5.33", "Protection of Records", "Protect records from loss or damage", "high", []string{"s3_misconfiguration"}},
		{ISO_27001, "A.7.10", "Capacity Management", "Monitor system capacity", "low", []string{""}},
		{ISO_27001, "A.7.14", "Secure Development", "Secure coding and testing", "high", []string{"xss", "csrf", "sql_injection", "command_injection"}},
		{ISO_27001, "A.7.27", "Vulnerability Management", "Timely patching of vulnerabilities", "critical", []string{"cves"}},
		{ISO_27001, "A.7.30", "Penetration Testing", "Regular security testing", "high", []string{""}},

		// NIST SP 800-53
		{NIST_800_53, "AC-2", "Account Management", "Manage information system accounts", "high", []string{"jwt", "authentication"}},
		{NIST_800_53, "AC-3", "Access Enforcement", "Enforce approved authorizations", "critical", []string{"idor", "cors"}},
		{NIST_800_53, "AC-6", "Least Privilege", "Employ least privilege principle", "high", []string{"exposed_services", "s3_misconfiguration"}},
		{NIST_800_53, "AC-17", "Remote Access", "Control remote access sessions", "high", []string{"exposed_services"}},
		{NIST_800_53, "AU-2", "Audit Events", "Identify auditable events", "medium", []string{"ratelimit"}},
		{NIST_800_53, "CM-6", "Configuration Settings", "Configure security settings", "high", []string{"security_headers", "cookies", "ssl"}},
		{NIST_800_53, "CP-9", "System Backup", "Backup user-level information", "medium", []string{"s3_misconfiguration"}},
		{NIST_800_53, "IA-2", "Identification/Auth", "Identify and authenticate users", "critical", []string{"authentication", "csrf", "jwt"}},
		{NIST_800_53, "RA-5", "Vulnerability Scanning", "Scan for vulnerabilities", "high", []string{"cves"}},
		{NIST_800_53, "SC-8", "Transmission Confidentiality", "Protect transmitted information", "critical", []string{"ssl", "smuggling"}},
		{NIST_800_53, "SC-13", "Cryptographic Protection", "Use FIPS-validated cryptography", "critical", []string{"ssl", "jwt"}},
		{NIST_800_53, "SC-28", "Protection at Rest", "Protect stored information", "high", []string{"xxe", "ssrf"}},
		{NIST_800_53, "SI-3", "Malicious Code Protection", "Detect and block malicious code", "high", []string{"xss", "command_injection"}},
		{NIST_800_53, "SI-10", "Information Input Validation", "Validate input to prevent injection", "critical", []string{"xss", "sql_injection", "command_injection", "xxe", "ssrf", "ldap_injection", "nosql_injection", "crlf_injection", "ssi_injection", "xpath_injection", "ognl_injection", "template_injection", "http_parameter_pollution"}},

		// SWIFT CSP
		{SWIFT_CSP, "1.1", "SWIFT Environment Protection", "Restrict logical access to SWIFT environment", "critical", []string{"exposed_services", "idor"}},
		{SWIFT_CSP, "1.2", "Operating System Security", "Harden underlying OS", "high", []string{"ssl", "cves"}},
		{SWIFT_CSP, "1.3", "Virtualization Security", "Secure virtualized SWIFT components", "high", []string{""}},
		{SWIFT_CSP, "1.4", "Network Segmentation", "Segregate SWIFT from corporate network", "critical", []string{"exposed_services", "cors"}},
		{SWIFT_CSP, "2.1", "Internal Access Control", "Control internal access to SWIFT systems", "critical", []string{"idor", "jwt", "authentication"}},
		{SWIFT_CSP, "2.2", "Privileged Accounts", "Manage privileged accounts securely", "high", []string{"authentication"}},
		{SWIFT_CSP, "2.3", "Authentication", "Strong authentication for SWIFT access", "critical", []string{"csrf", "cookies", "jwt"}},
		{SWIFT_CSP, "2.4", "Session Management", "Secure session handling", "high", []string{"cookies", "csrf"}},
		{SWIFT_CSP, "3.1", "Incident Detection", "Detect anomalous activity", "high", []string{"ratelimit", "race_condition"}},
		{SWIFT_CSP, "3.2", "Logging and Monitoring", "Comprehensive audit logging", "high", []string{""}},
		{SWIFT_CSP, "4.1", "Change Management", "Controlled change management process", "medium", []string{""}},
		{SWIFT_CSP, "4.2", "Physical Security", "Secure physical access to SWIFT infrastructure", "medium", []string{""}},
		{SWIFT_CSP, "5.1", "Penetration Testing", "Annual penetration testing of SWIFT environment", "critical", []string{""}},
	}
}

func evaluateRequirements(reqs []reqDef, findings []scanFinding) []ComplianceRequirement {
	var results []ComplianceRequirement

	for _, req := range reqs {
		r := ComplianceRequirement{
			Framework:   req.framework,
			ControlID:   req.controlID,
			Title:       req.title,
			Description: req.description,
			Severity:    req.severity,
			Status:      "compliant",
		}

		findingsByCat := map[string][]scanFinding{}
		for _, f := range findings {
			findingsByCat[f.category] = append(findingsByCat[f.category], f)
		}

		for _, cat := range req.categories {
			if cat == "" {
				continue
			}
			if matches, ok := findingsByCat[cat]; ok {
				r.Status = "non_compliant"
				for _, m := range matches {
					val := m.detail
					if len(val) > 120 {
						val = val[:120]
					}
					r.Findings = append(r.Findings, fmt.Sprintf("[%s] %s", m.severity, val))
				}
			}
		}

		if len(req.categories) == 0 || (len(req.categories) == 1 && req.categories[0] == "") {
			r.Status = "unknown"
		}

		results = append(results, r)
	}

	return results
}

func computeSummary(reqs []ComplianceRequirement) struct {
	PCI_DSS struct {
		Total      int     `json:"total"`
		Passed     int     `json:"passed"`
		Failed     int     `json:"failed"`
		Compliance float64 `json:"compliance_pct"`
	} `json:"pci_dss"`
	HIPAA struct {
		Total      int     `json:"total"`
		Passed     int     `json:"passed"`
		Failed     int     `json:"failed"`
		Compliance float64 `json:"compliance_pct"`
	} `json:"hipaa"`
	ISO27001 struct {
		Total      int     `json:"total"`
		Passed     int     `json:"passed"`
		Failed     int     `json:"failed"`
		Compliance float64 `json:"compliance_pct"`
	} `json:"iso27001"`
	NIST struct {
		Total      int     `json:"total"`
		Passed     int     `json:"passed"`
		Failed     int     `json:"failed"`
		Compliance float64 `json:"compliance_pct"`
	} `json:"nist"`
	SWIFT struct {
		Total      int     `json:"total"`
		Passed     int     `json:"passed"`
		Failed     int     `json:"failed"`
		Compliance float64 `json:"compliance_pct"`
	} `json:"swift"`
	OverallCompliance float64 `json:"overall_compliance"`
	RiskLevel         string  `json:"risk_level"`
} {
	var s struct {
		PCI_DSS struct {
			Total      int     `json:"total"`
			Passed     int     `json:"passed"`
			Failed     int     `json:"failed"`
			Compliance float64 `json:"compliance_pct"`
		} `json:"pci_dss"`
		HIPAA struct {
			Total      int     `json:"total"`
			Passed     int     `json:"passed"`
			Failed     int     `json:"failed"`
			Compliance float64 `json:"compliance_pct"`
		} `json:"hipaa"`
		ISO27001 struct {
			Total      int     `json:"total"`
			Passed     int     `json:"passed"`
			Failed     int     `json:"failed"`
			Compliance float64 `json:"compliance_pct"`
		} `json:"iso27001"`
		NIST struct {
			Total      int     `json:"total"`
			Passed     int     `json:"passed"`
			Failed     int     `json:"failed"`
			Compliance float64 `json:"compliance_pct"`
		} `json:"nist"`
		SWIFT struct {
			Total      int     `json:"total"`
			Passed     int     `json:"passed"`
			Failed     int     `json:"failed"`
			Compliance float64 `json:"compliance_pct"`
		} `json:"swift"`
		OverallCompliance float64 `json:"overall_compliance"`
		RiskLevel         string  `json:"risk_level"`
	}

	frameworkMap := map[ComplianceFramework]*struct{ total, passed, failed int }{
		PCI_DSS_v4:  {total: 0, passed: 0, failed: 0},
		HIPAA:       {total: 0, passed: 0, failed: 0},
		ISO_27001:   {total: 0, passed: 0, failed: 0},
		NIST_800_53: {total: 0, passed: 0, failed: 0},
		SWIFT_CSP:   {total: 0, passed: 0, failed: 0},
	}

	totalReqs := 0
	totalPassed := 0

	for _, req := range reqs {
		fw, ok := frameworkMap[req.Framework]
		if !ok {
			continue
		}
		fw.total++
		totalReqs++
		if req.Status == "compliant" {
			fw.passed++
			totalPassed++
		} else if req.Status == "non_compliant" {
			fw.failed++
		}
	}

	for fw, stats := range frameworkMap {
		if stats.total > 0 {
			pct := float64(stats.passed) / float64(stats.total) * 100
			switch fw {
			case PCI_DSS_v4:
				s.PCI_DSS.Total = stats.total
				s.PCI_DSS.Passed = stats.passed
				s.PCI_DSS.Failed = stats.failed
				s.PCI_DSS.Compliance = pct
			case HIPAA:
				s.HIPAA.Total = stats.total
				s.HIPAA.Passed = stats.passed
				s.HIPAA.Failed = stats.failed
				s.HIPAA.Compliance = pct
			case ISO_27001:
				s.ISO27001.Total = stats.total
				s.ISO27001.Passed = stats.passed
				s.ISO27001.Failed = stats.failed
				s.ISO27001.Compliance = pct
			case NIST_800_53:
				s.NIST.Total = stats.total
				s.NIST.Passed = stats.passed
				s.NIST.Failed = stats.failed
				s.NIST.Compliance = pct
			case SWIFT_CSP:
				s.SWIFT.Total = stats.total
				s.SWIFT.Passed = stats.passed
				s.SWIFT.Failed = stats.failed
				s.SWIFT.Compliance = pct
			}
		}
	}

	if totalReqs > 0 {
		s.OverallCompliance = float64(totalPassed) / float64(totalReqs) * 100
	}
	switch {
	case s.OverallCompliance >= 90:
		s.RiskLevel = "low"
	case s.OverallCompliance >= 70:
		s.RiskLevel = "medium"
	case s.OverallCompliance >= 50:
		s.RiskLevel = "high"
	default:
		s.RiskLevel = "critical"
	}

	return s
}

func (cr *ComplianceReport) String() string {
	var b strings.Builder
	b.WriteString("\n  ┌─────────────────────────────────────────────────────┐\n")
	b.WriteString("  │  COMPLIANCE ASSESSMENT REPORT                        │\n")
	b.WriteString("  └─────────────────────────────────────────────────────┘\n\n")

	totalPCI := cr.Summary.PCI_DSS.Total
	passedPCI := cr.Summary.PCI_DSS.Passed
	b.WriteString(fmt.Sprintf("  PCI-DSS v4.0:    %d/%d passed (%.0f%%)\n", passedPCI, totalPCI, cr.Summary.PCI_DSS.Compliance))

	totalHIPAA := cr.Summary.HIPAA.Total
	passedHIPAA := cr.Summary.HIPAA.Passed
	b.WriteString(fmt.Sprintf("  HIPAA:           %d/%d passed (%.0f%%)\n", passedHIPAA, totalHIPAA, cr.Summary.HIPAA.Compliance))

	totalISO := cr.Summary.ISO27001.Total
	passedISO := cr.Summary.ISO27001.Passed
	b.WriteString(fmt.Sprintf("  ISO 27001:       %d/%d passed (%.0f%%)\n", passedISO, totalISO, cr.Summary.ISO27001.Compliance))

	totalNIST := cr.Summary.NIST.Total
	passedNIST := cr.Summary.NIST.Passed
	b.WriteString(fmt.Sprintf("  NIST SP 800-53:  %d/%d passed (%.0f%%)\n", passedNIST, totalNIST, cr.Summary.NIST.Compliance))

	totalSWIFT := cr.Summary.SWIFT.Total
	passedSWIFT := cr.Summary.SWIFT.Passed
	b.WriteString(fmt.Sprintf("  SWIFT CSP:       %d/%d passed (%.0f%%)\n", passedSWIFT, totalSWIFT, cr.Summary.SWIFT.Compliance))

	b.WriteString(fmt.Sprintf("\n  Overall Compliance: %.0f%%\n", cr.Summary.OverallCompliance))
	b.WriteString(fmt.Sprintf("  Risk Level: %s\n", cr.Summary.RiskLevel))
	return b.String()
}
