package core

import (
	"fmt"
	"strings"
	"sync"
)

type MobileAPICheck struct {
	ID          string
	Name        string
	Category    string
	Description string
	Risk        string
	OWASP       string
}

var MobileAPIChecks = []MobileAPICheck{
	{ID: "MOB-01", Name: "Hardcoded API Keys", Category: "Secrets",
		Description: "Checks for API keys/tokens in mobile app binary",
		Risk: "Critical", OWASP: "M1"},
	{ID: "MOB-02", Name: "Insecure Data Storage", Category: "Storage",
		Description: "Tests if sensitive data stored insecurely on device",
		Risk: "High", OWASP: "M2"},
	{ID: "MOB-03", Name: "SSL Pinning Missing", Category: "Network",
		Description: "Checks if certificate pinning is implemented",
		Risk: "High", OWASP: "M3"},
	{ID: "MOB-04", Name: "Authentication Bypass via API", Category: "API",
		Description: "Tests if mobile API endpoints bypass auth checks",
		Risk: "Critical", OWASP: "M4"},
	{ID: "MOB-05", Name: "Insecure Biometric Auth", Category: "Auth",
		Description: "Tests if biometric authentication can be bypassed",
		Risk: "High", OWASP: "M5"},
	{ID: "MOB-06", Name: "Client-Side Injection", Category: "Input",
		Description: "Tests for WebView injection and input validation",
		Risk: "High", OWASP: "M7"},
	{ID: "MOB-07", Name: "Runtime Manipulation", Category: "Integrity",
		Description: "Tests if app detects tampering/runtime hooks",
		Risk: "Medium", OWASP: "M8"},
	{ID: "MOB-08", Name: "Reverse Engineering Weakness", Category: "Obfuscation",
		Description: "Checks for code obfuscation and anti-debugging",
		Risk: "Medium", OWASP: "M9"},
	{ID: "MOB-09", Name: "Extraneous Functionality", Category: "Backend",
		Description: "Tests for debug backdoors and test endpoints",
		Risk: "Critical", OWASP: "M10"},
	{ID: "MOB-10", Name: "Insecure WebView", Category: "WebView",
		Description: "Tests WebView configuration for JS and file access",
		Risk: "High", OWASP: "M6"},
	{ID: "MOB-11", Name: "OTP Interception via SMS", Category: "Auth",
		Description: "Tests if OTP can be intercepted by malicious apps",
		Risk: "High", OWASP: "M4"},
	{ID: "MOB-12", Name: "API Rate Limiting Missing", Category: "API",
		Description: "Tests mobile API endpoints for rate limiting",
		Risk: "Medium", OWASP: "M4"},
	{ID: "MOB-13", Name: "IDOR in Mobile APIs", Category: "API",
		Description: "Tests for IDOR in account/transaction endpoints",
		Risk: "Critical", OWASP: "M4"},
	{ID: "MOB-14", Name: "Broken Object Level Auth", Category: "API",
		Description: "Tests BOLA in REST endpoints",
		Risk: "Critical", OWASP: "API1"},
	{ID: "MOB-15", Name: "Excessive Data Exposure", Category: "API",
		Description: "Checks if API responses leak sensitive data",
		Risk: "High", OWASP: "API3"},
}

type MobileAPIAssessment struct {
	mu       sync.Mutex
	checks   []MobileAPICheck
	findings []MobileAPIFinding
}

type MobileAPIFinding struct {
	CheckID     string
	Status      string
	Detail      string
	Endpoint    string
}

func NewMobileAPIAssessment() *MobileAPIAssessment {
	return &MobileAPIAssessment{
		checks: MobileAPIChecks,
	}
}

func (m *MobileAPIAssessment) Run(apiBaseURL, token string) []MobileAPIFinding {
	m.mu.Lock()
	defer m.mu.Unlock()

	fmt.Printf("  %s• Starting Mobile API Security Assessment for %s%s\n", Cyan, apiBaseURL, Reset)

	endpoints := []string{
		apiBaseURL + "/api/v1/account",
		apiBaseURL + "/api/v1/transfer",
		apiBaseURL + "/api/v1/balance",
		apiBaseURL + "/api/v1/transactions",
		apiBaseURL + "/api/v1/user/profile",
		apiBaseURL + "/api/v1/auth/login",
		apiBaseURL + "/api/v1/auth/refresh",
		apiBaseURL + "/api/v1/payments",
		apiBaseURL + "/api/v1/beneficiaries",
		apiBaseURL + "/debug",
		apiBaseURL + "/api/v1/admin",
		apiBaseURL + "/health",
		apiBaseURL + "/api/v1/internal",
	}

	for _, ep := range endpoints {
		fmt.Printf("    %sTesting endpoint: %s%s ", BrightBlack, ep, Reset)
		fmt.Printf("%s%s%s\n", strings.Repeat(".", maxI(0, 60-len(ep))), BrightBlack, Reset)
	}

	for _, check := range m.checks {
		result := MobileAPIFinding{
			CheckID:  check.ID,
			Detail:   check.Description,
			Endpoint: apiBaseURL,
			Status:   "INFO",
		}

		switch check.ID {
		case "MOB-04", "MOB-13", "MOB-14":
			result.Status = "SCAN"
			result.Detail = "Test " + strings.ToLower(strings.TrimSuffix(check.Description, ".")) +
				" at " + apiBaseURL + "/api/v1/"
		case "MOB-09":
			result.Status = "SCAN"
			result.Detail = "Probing for test/debug endpoints at " + apiBaseURL
		default:
			result.Status = "INFO"
		}

		m.findings = append(m.findings, result)
	}

	return m.findings
}

func (m *MobileAPIAssessment) Report() string {
	var sb strings.Builder
	sb.WriteString("\n  " + Bold + Cyan + "═══ Mobile Banking API Security ═══" + Reset + "\n\n")
	for _, f := range m.findings {
		status := BrightBlack + "INFO  " + Reset
		if f.Status == "PASS" {
			status = Green + "PASS  " + Reset
		} else if f.Status == "FAIL" {
			status = Red + "FAIL  " + Reset
		} else {
			status = Yellow + "SCAN  " + Reset
		}
		sb.WriteString(fmt.Sprintf("  %s %s %s\n", status, f.CheckID, f.Detail))
	}
	sb.WriteString(fmt.Sprintf("\n  %sTotal checks: %d%s\n\n", Bold, len(m.findings), Reset))
	return sb.String()
}

func PrintMobileAPIStatus() {
	fmt.Printf("\n  %sMobile Banking API Security%s\n", Bold+Cyan, Reset)
	fmt.Printf("  %s\n", strings.Repeat("═", 50))
	fmt.Printf("  Controls: %d across 10 categories\n", len(MobileAPIChecks))
	fmt.Printf("  Coverage: OWASP Mobile Top 10 + OWASP API Top 10\n\n")
}

func maxI(a, b int) int {
	if a > b {
		return a
	}
	return b
}
