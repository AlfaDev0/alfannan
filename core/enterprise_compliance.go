package core

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

type ComplianceStandard string

const (
	PCI_DSS  ComplianceStandard = "PCI-DSS"
	ISO_27001 ComplianceStandard = "ISO 27001"
	HIPAA    ComplianceStandard = "HIPAA"
	SOC2     ComplianceStandard = "SOC 2"
	NIST     ComplianceStandard = "NIST 800-53"
	GDPR     ComplianceStandard = "GDPR"
	OWASP    ComplianceStandard = "OWASP Top 10"
)

type ComplianceControl struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Description  string `json:"description"`
	Status       string `json:"status"` // pass, fail, warning, not_tested
	Severity     string `json:"severity"`
	Remediation  string `json:"remediation"`
	Evidence     string `json:"evidence"`
}

type ComplianceFramework struct {
	Standard ComplianceStandard    `json:"standard"`
	Version  string                `json:"version"`
	Controls []ComplianceControl   `json:"controls"`
	ScanID   string                `json:"scan_id"`
	Target   string                `json:"target"`
	Date     time.Time             `json:"date"`
	Score    float64               `json:"score"`
}

type ComplianceReport struct {
	Title      string                          `json:"title"`
	Client     string                          `json:"client"`
	Date       time.Time                       `json:"date"`
	Frameworks map[ComplianceStandard]*ComplianceFramework `json:"frameworks"`
	Summary    ComplianceSummary                `json:"summary"`
}

type ComplianceSummary struct {
	TotalControls   int     `json:"total_controls"`
	Passed          int     `json:"passed"`
	Failed          int     `json:"failed"`
	Warnings        int     `json:"warnings"`
	NotTested       int     `json:"not_tested"`
	OverallScore    float64 `json:"overall_score"`
	CompliancePct   float64 `json:"compliance_pct"`
}

func NewComplianceReport(client, target string) *ComplianceReport {
	return &ComplianceReport{
		Title:      fmt.Sprintf("Compliance Assessment Report - %s", client),
		Client:     client,
		Date:       time.Now(),
		Frameworks: make(map[ComplianceStandard]*ComplianceFramework),
	}
}

func (cr *ComplianceReport) AddFramework(std ComplianceStandard) *ComplianceFramework {
	fw := &ComplianceFramework{
		Standard: std,
		Version:  "1.0",
		Target:   cr.Client,
		Date:     time.Now(),
	}
	switch std {
	case PCI_DSS:
		fw.Controls = pciDSSControls()
	case ISO_27001:
		fw.Controls = iso27001Controls()
	case HIPAA:
		fw.Controls = hipaaControls()
	case SOC2:
		fw.Controls = soc2Controls()
	case NIST:
		fw.Controls = nistControls()
	case GDPR:
		fw.Controls = gdprControls()
	case OWASP:
		fw.Controls = owaspControls()
	}
	cr.Frameworks[std] = fw
	return fw
}

func (cr *ComplianceReport) SetControlStatus(std ComplianceStandard, controlID, status, evidence string) {
	if fw, ok := cr.Frameworks[std]; ok {
		for i, c := range fw.Controls {
			if c.ID == controlID {
				fw.Controls[i].Status = status
				if evidence != "" {
					fw.Controls[i].Evidence = evidence
				}
				break
			}
		}
	}
}

func (cr *ComplianceReport) Calculate() {
	total := 0
	passed := 0
	failed := 0
	warnings := 0
	notTested := 0
	totalScore := 0.0

	for _, fw := range cr.Frameworks {
		fwScore := 0.0
		total += len(fw.Controls)
		for _, c := range fw.Controls {
			switch c.Status {
			case "pass":
				passed++
				fwScore += 100
			case "fail":
				failed++
				fwScore += 0
			case "warning":
				warnings++
				fwScore += 50
			default:
				notTested++
			}
		}
		if len(fw.Controls) > 0 {
			fw.Score = fwScore / float64(len(fw.Controls))
		}
		totalScore += fw.Score
	}

	if len(cr.Frameworks) > 0 {
		cr.Summary.OverallScore = totalScore / float64(len(cr.Frameworks))
	}
	cr.Summary.TotalControls = total
	cr.Summary.Passed = passed
	cr.Summary.Failed = failed
	cr.Summary.Warnings = warnings
	cr.Summary.NotTested = notTested
	if total > 0 {
		cr.Summary.CompliancePct = float64(passed) / float64(total) * 100
	}
}

func (cr *ComplianceReport) Markdown() string {
	var out strings.Builder
	out.WriteString(fmt.Sprintf("# %s\n\n", cr.Title))
	out.WriteString(fmt.Sprintf("**Client:** %s  \n", cr.Client))
	out.WriteString(fmt.Sprintf("**Date:** %s  \n", cr.Date.Format(time.RFC1123)))
	out.WriteString(fmt.Sprintf("**Overall Score:** %.1f%%\n\n", cr.Summary.OverallScore))

	out.WriteString("## Executive Summary\n\n")
	out.WriteString(fmt.Sprintf("| Metric | Value |\n|---|---|\n"))
	out.WriteString(fmt.Sprintf("| Total Controls | %d |\n", cr.Summary.TotalControls))
	out.WriteString(fmt.Sprintf("| Passed | %d |\n", cr.Summary.Passed))
	out.WriteString(fmt.Sprintf("| Failed | %d |\n", cr.Summary.Failed))
	out.WriteString(fmt.Sprintf("| Warnings | %d |\n", cr.Summary.Warnings))
	out.WriteString(fmt.Sprintf("| Not Tested | %d |\n", cr.Summary.NotTested))
	out.WriteString(fmt.Sprintf("| Compliance Score | %.1f%% |\n", cr.Summary.CompliancePct))
	out.WriteString("\n")

	for std, fw := range cr.Frameworks {
		out.WriteString(fmt.Sprintf("## %s (v%s)\n\n", std, fw.Version))
		out.WriteString(fmt.Sprintf("**Score:** %.1f%%\n\n", fw.Score))
		out.WriteString("| ID | Control | Status | Severity | Evidence |\n|---|---|---|---|---|\n")

		sortedControls := make([]ComplianceControl, len(fw.Controls))
		copy(sortedControls, fw.Controls)
		sort.Slice(sortedControls, func(i, j int) bool {
			return sortedControls[i].ID < sortedControls[j].ID
		})

		for _, c := range sortedControls {
			statusEmoji := "⚪"
			switch c.Status {
			case "pass":
				statusEmoji = "✅"
			case "fail":
				statusEmoji = "❌"
			case "warning":
				statusEmoji = "⚠️"
			default:
				statusEmoji = "⏳"
			}
			ev := c.Evidence
			if ev == "" {
				ev = "-"
			}
			if len(ev) > 40 {
				ev = ev[:37] + "..."
			}
			out.WriteString(fmt.Sprintf("| %s | %s | %s %s | %s | %s |\n",
				c.ID, c.Name, statusEmoji, c.Status, c.Severity, ev))
		}
		out.WriteString("\n")

		out.WriteString("### Failed Controls - Remediation\n\n")
		for _, c := range sortedControls {
			if c.Status == "fail" {
				out.WriteString(fmt.Sprintf("- **%s** (%s): %s\n", c.ID, c.Name, c.Remediation))
			}
		}
		out.WriteString("\n")
	}

	return out.String()
}

func (cr *ComplianceReport) Save(path string) error {
	return os.WriteFile(path, []byte(cr.Markdown()), 0644)
}

func (cr *ComplianceReport) PrintSummary() {
	fmt.Printf("\n  %sCompliance Report: %s%s\n", Bold+Cyan, cr.Client, Reset)
	fmt.Printf("  %s\n", strings.Repeat("═", 55))
	fmt.Printf("  Overall Score: %s%.1f%%%s\n",
		map[bool]string{true: Green, false: Red}[cr.Summary.OverallScore >= 70],
		cr.Summary.OverallScore, Reset)
	fmt.Printf("  Total Controls: %d\n", cr.Summary.TotalControls)
	fmt.Printf("  %sPassed: %d%s  %sFailed: %d%s  %sWarnings: %d%s  %sNot Tested: %d%s\n",
		Green, cr.Summary.Passed, Reset,
		Red, cr.Summary.Failed, Reset,
		Yellow, cr.Summary.Warnings, Reset,
		BrightBlack, cr.Summary.NotTested, Reset)
	fmt.Println()

	for std, fw := range cr.Frameworks {
		pct := fw.Score
		color := Green
		if pct < 50 {
			color = Red
		} else if pct < 75 {
			color = Yellow
		}
		fmt.Printf("  %s%-12s%s %s%.1f%%%s\n", Bold, std, Reset, color, pct, Reset)
	}

	DrawVulnBreakdown(map[string]int{
		"Passed": cr.Summary.Passed,
		"Failed": cr.Summary.Failed,
		"Warning": cr.Summary.Warnings,
	})
	fmt.Println()
}

func pciDSSControls() []ComplianceControl {
	return []ComplianceControl{
		{ID: "PCI-1.1", Name: "Firewall Configuration", Description: "Firewalls properly configured", Severity: "critical", Status: "not_tested", Remediation: "Review and harden firewall rules"},
		{ID: "PCI-2.1", Name: "Default Passwords", Description: "No default passwords on systems", Severity: "critical", Status: "not_tested", Remediation: "Change all default credentials"},
		{ID: "PCI-3.1", Name: "Cardholder Data Protection", Description: "CHD encryption at rest", Severity: "critical", Status: "not_tested", Remediation: "Encrypt stored cardholder data"},
		{ID: "PCI-4.1", Name: "Transmission Encryption", Description: "CHD encryption in transit", Severity: "critical", Status: "not_tested", Remediation: "Use TLS 1.2+ for all data in transit"},
		{ID: "PCI-5.1", Name: "Anti-Malware", Description: "Anti-malware on all systems", Severity: "high", Status: "not_tested", Remediation: "Deploy and maintain anti-malware"},
		{ID: "PCI-6.1", Name: "Secure Coding", Description: "Secure coding practices", Severity: "high", Status: "not_tested", Remediation: "Implement secure SDLC"},
		{ID: "PCI-7.1", Name: "Access Control", Description: "Need-to-know access controls", Severity: "high", Status: "not_tested", Remediation: "Implement role-based access control"},
		{ID: "PCI-8.1", Name: "Authentication", Description: "Unique IDs for access", Severity: "high", Status: "not_tested", Remediation: "Enforce unique user IDs"},
		{ID: "PCI-9.1", Name: "Physical Security", Description: "Physical access controls", Severity: "medium", Status: "not_tested", Remediation: "Secure physical access to systems"},
		{ID: "PCI-10.1", Name: "Logging", Description: "Audit logging enabled", Severity: "high", Status: "not_tested", Remediation: "Enable comprehensive audit logging"},
		{ID: "PCI-11.1", Name: "Vulnerability Scanning", Description: "Regular vulnerability scans", Severity: "high", Status: "not_tested", Remediation: "Run quarterly external and internal scans"},
		{ID: "PCI-12.1", Name: "Security Policies", Description: "Security policies documented", Severity: "medium", Status: "not_tested", Remediation: "Document and maintain security policies"},
	}
}

func iso27001Controls() []ComplianceControl {
	return []ComplianceControl{
		{ID: "ISO-A.5", Name: "Information Security Policies", Severity: "high", Status: "not_tested", Remediation: "Establish ISMS policy framework"},
		{ID: "ISO-A.6", Name: "Organization of Security", Severity: "high", Status: "not_tested", Remediation: "Assign security roles and responsibilities"},
		{ID: "ISO-A.7", Name: "Human Resource Security", Severity: "medium", Status: "not_tested", Remediation: "Implement background checks and security training"},
		{ID: "ISO-A.8", Name: "Asset Management", Severity: "high", Status: "not_tested", Remediation: "Inventory and classify all assets"},
		{ID: "ISO-A.9", Name: "Access Control", Severity: "critical", Status: "not_tested", Remediation: "Implement RBAC with periodic reviews"},
		{ID: "ISO-A.10", Name: "Cryptography", Severity: "critical", Status: "not_tested", Remediation: "Use approved encryption algorithms"},
		{ID: "ISO-A.11", Name: "Physical Security", Severity: "medium", Status: "not_tested", Remediation: "Secure facilities with access control"},
		{ID: "ISO-A.12", Name: "Operations Security", Severity: "high", Status: "not_tested", Remediation: "Implement change management and capacity planning"},
		{ID: "ISO-A.13", Name: "Communications Security", Severity: "high", Status: "not_tested", Remediation: "Secure network segregation and encryption"},
		{ID: "ISO-A.14", Name: "System Acquisition", Severity: "high", Status: "not_tested", Remediation: "Security requirements in development lifecycle"},
		{ID: "ISO-A.15", Name: "Supplier Relations", Severity: "medium", Status: "not_tested", Remediation: "Security requirements for third-party access"},
		{ID: "ISO-A.16", Name: "Incident Management", Severity: "high", Status: "not_tested", Remediation: "Establish incident response process"},
		{ID: "ISO-A.17", Name: "Business Continuity", Severity: "high", Status: "not_tested", Remediation: "DRP and BCP with regular testing"},
		{ID: "ISO-A.18", Name: "Compliance", Severity: "high", Status: "not_tested", Remediation: "Regular compliance audits"},
	}
}

func hipaaControls() []ComplianceControl {
	return []ComplianceControl{
		{ID: "HIPAA-164.306", Name: "Security Management", Severity: "critical", Status: "not_tested", Remediation: "Risk analysis and management process"},
		{ID: "HIPAA-164.308", Name: "Administrative Safeguards", Severity: "high", Status: "not_tested", Remediation: "Security officer, workforce training, contingency plan"},
		{ID: "HIPAA-164.310", Name: "Physical Safeguards", Severity: "high", Status: "not_tested", Remediation: "Facility access, workstation security, device controls"},
		{ID: "HIPAA-164.312", Name: "Technical Safeguards", Severity: "critical", Status: "not_tested", Remediation: "Access control, audit controls, integrity, transmission security"},
		{ID: "HIPAA-164.314", Name: "Business Associates", Severity: "high", Status: "not_tested", Remediation: "BA agreements and oversight"},
		{ID: "HIPAA-164.316", Name: "Documentation", Severity: "medium", Status: "not_tested", Remediation: "Written policies and procedures retained for 6 years"},
	}
}

func soc2Controls() []ComplianceControl {
	return []ComplianceControl{
		{ID: "SOC2-CC1", Name: "Control Environment", Severity: "high", Status: "not_tested", Remediation: "Ethical values, board oversight, org structure"},
		{ID: "SOC2-CC2", Name: "Communication", Severity: "high", Status: "not_tested", Remediation: "Internal and external communication of responsibilities"},
		{ID: "SOC2-CC3", Name: "Risk Assessment", Severity: "critical", Status: "not_tested", Remediation: "Risk identification, analysis, and response"},
		{ID: "SOC2-CC4", Name: "Monitoring", Severity: "high", Status: "not_tested", Remediation: "Ongoing monitoring of controls"},
		{ID: "SOC2-CC5", Name: "Control Activities", Severity: "high", Status: "not_tested", Remediation: "Control activities integrated with risk assessment"},
		{ID: "SOC2-A1", Name: "Availability", Severity: "medium", Status: "not_tested", Remediation: "System availability meets commitments"},
		{ID: "SOC2-C1", Name: "Confidentiality", Severity: "critical", Status: "not_tested", Remediation: "Information classified and protected"},
		{ID: "SOC2-P1", Name: "Processing Integrity", Severity: "high", Status: "not_tested", Remediation: "Processing complete, accurate, authorized"},
		{ID: "SOC2-P4", Name: "Privacy", Severity: "critical", Status: "not_tested", Remediation: "Personal information collection and use"},
	}
}

func nistControls() []ComplianceControl {
	return []ComplianceControl{
		{ID: "NIST-AC-1", Name: "Access Control Policy", Severity: "high", Status: "not_tested", Remediation: "Access control policy and procedures"},
		{ID: "NIST-AC-2", Name: "Account Management", Severity: "high", Status: "not_tested", Remediation: "Account creation, modification, review, disable"},
		{ID: "NIST-AC-6", Name: "Least Privilege", Severity: "critical", Status: "not_tested", Remediation: "Enforce least privilege access"},
		{ID: "NIST-AU-2", Name: "Audit Events", Severity: "high", Status: "not_tested", Remediation: "Define auditable events"},
		{ID: "NIST-AU-3", Name: "Audit Content", Severity: "high", Status: "not_tested", Remediation: "Detailed audit records"},
		{ID: "NIST-AU-12", Name: "Audit Generation", Severity: "high", Status: "not_tested", Remediation: "Automated audit record generation"},
		{ID: "NIST-CM-2", Name: "Baseline Configuration", Severity: "high", Status: "not_tested", Remediation: "Configuration baselines for all systems"},
		{ID: "NIST-CM-8", Name: "System Inventory", Severity: "high", Status: "not_tested", Remediation: "Component inventory tracking"},
		{ID: "NIST-IA-2", Name: "Identification/Auth", Severity: "critical", Status: "not_tested", Remediation: "Unique identification and MFA"},
		{ID: "NIST-IR-4", Name: "Incident Handling", Severity: "high", Status: "not_tested", Remediation: "Incident handling and reporting"},
		{ID: "NIST-RA-3", Name: "Risk Assessment", Severity: "high", Status: "not_tested", Remediation: "Regular risk assessments"},
		{ID: "NIST-SC-7", Name: "Boundary Protection", Severity: "critical", Status: "not_tested", Remediation: "Network segmentation and monitoring"},
		{ID: "NIST-SC-8", Name: "Transmission Integrity", Severity: "high", Status: "not_tested", Remediation: "Encrypted communications"},
		{ID: "NIST-SI-2", Name: "Flaw Remediation", Severity: "critical", Status: "not_tested", Remediation: "Patch management program"},
		{ID: "NIST-SI-4", Name: "System Monitoring", Severity: "high", Status: "not_tested", Remediation: "Continuous monitoring"},
	}
}

func gdprControls() []ComplianceControl {
	return []ComplianceControl{
		{ID: "GDPR-5", Name: "Lawful Processing", Severity: "critical", Status: "not_tested", Remediation: "Valid legal basis for processing"},
		{ID: "GDPR-7", Name: "Data Protection by Design", Severity: "high", Status: "not_tested", Remediation: "Privacy by design and default"},
		{ID: "GDPR-15", Name: "Data Access Rights", Severity: "high", Status: "not_tested", Remediation: "Data subject access request process"},
		{ID: "GDPR-17", Name: "Right to Erasure", Severity: "high", Status: "not_tested", Remediation: "Right to be forgotten process"},
		{ID: "GDPR-25", Name: "Data Portability", Severity: "medium", Status: "not_tested", Remediation: "Data portability mechanisms"},
		{ID: "GDPR-32", Name: "Security of Processing", Severity: "critical", Status: "not_tested", Remediation: "Appropriate technical measures"},
		{ID: "GDPR-33", Name: "Breach Notification", Severity: "high", Status: "not_tested", Remediation: "72-hour breach notification"},
		{ID: "GDPR-35", Name: "DPIA", Severity: "high", Status: "not_tested", Remediation: "Data protection impact assessments"},
		{ID: "GDPR-37", Name: "DPO", Severity: "medium", Status: "not_tested", Remediation: "Designate data protection officer"},
	}
}

func owaspControls() []ComplianceControl {
	return []ComplianceControl{
		{ID: "OWASP-A1", Name: "Broken Access Control", Severity: "critical", Status: "not_tested", Remediation: "RBAC, deny by default, CORS validation"},
		{ID: "OWASP-A2", Name: "Cryptographic Failures", Severity: "critical", Status: "not_tested", Remediation: "Use TLS 1.3, strong ciphers, no hardcoded keys"},
		{ID: "OWASP-A3", Name: "Injection", Severity: "critical", Status: "not_tested", Remediation: "Parameterized queries, input validation, WAF"},
		{ID: "OWASP-A4", Name: "Insecure Design", Severity: "high", Status: "not_tested", Remediation: "Threat modeling, secure design patterns"},
		{ID: "OWASP-A5", Name: "Security Misconfiguration", Severity: "high", Status: "not_tested", Remediation: "Hardening, minimal config, automated scanners"},
		{ID: "OWASP-A6", Name: "Vulnerable Components", Severity: "high", Status: "not_tested", Remediation: "SBOM, dependency scanning, patch management"},
		{ID: "OWASP-A7", Name: "Auth Failures", Severity: "critical", Status: "not_tested", Remediation: "MFA, session management, password policies"},
		{ID: "OWASP-A8", Name: "Data Integrity", Severity: "high", Status: "not_tested", Remediation: "CI/CD security, signed artifacts"},
		{ID: "OWASP-A9", Name: "Logging/Monitoring", Severity: "medium", Status: "not_tested", Remediation: "Centralized logging, SIEM, alerting"},
		{ID: "OWASP-A10", Name: "SSRF", Severity: "high", Status: "not_tested", Remediation: "URL validation, allow lists, network segmentation"},
	}
}

func GenerateComplianceReport(client string, scanResults map[string]string) *ComplianceReport {
	cr := NewComplianceReport(client, client)
	cr.AddFramework(PCI_DSS)
	cr.AddFramework(ISO_27001)
	cr.AddFramework(HIPAA)
	cr.AddFramework(SOC2)
	cr.AddFramework(NIST)
	cr.AddFramework(GDPR)
	cr.AddFramework(OWASP)

	for key, val := range scanResults {
		for std := range cr.Frameworks {
			for _, c := range cr.Frameworks[std].Controls {
				if strings.Contains(strings.ToLower(c.Name), strings.ToLower(key)) {
					cr.SetControlStatus(std, c.ID, val, "Auto-assigned from scan")
				}
			}
		}
	}

	cr.Calculate()
	return cr
}

func PrintComplianceSummary(report *ComplianceReport) {
	report.PrintSummary()
}

func PrintAllComplianceFrameworks() {
	standards := []ComplianceStandard{PCI_DSS, ISO_27001, HIPAA, SOC2, NIST, GDPR, OWASP}
	for _, std := range standards {
		fmt.Printf("\n  %s%s%s\n", Bold+Cyan, std, Reset)
		fmt.Printf("  %s\n", strings.Repeat("─", 40))
		cr := NewComplianceReport("reference", "reference")
		cr.AddFramework(std)
		cr.Calculate()
		for _, c := range cr.Frameworks[std].Controls {
			fmt.Printf("  %-15s %s\n", c.ID, c.Name)
		}
	}
	fmt.Println()
}
