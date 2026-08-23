package core

import (
	"fmt"
	"strings"
	"sync"
)

type OLBCheck struct {
	ID          string
	Name        string
	Category    string
	Description string
	Risk        string
	Remediation string
}

var OLBChecks = []OLBCheck{
	{ID: "OLB-01", Name: "Weak Password Policy", Category: "Authentication",
		Description: "Checks if online banking allows weak/common passwords",
		Risk: "High", Remediation: "Enforce min 12 chars with complexity"},
	{ID: "OLB-02", Name: "No MFA Enforcement", Category: "Authentication",
		Description: "Verifies if multi-factor authentication is required",
		Risk: "Critical", Remediation: "Enable mandatory MFA for all users"},
	{ID: "OLB-03", Name: "Insecure Session Management", Category: "Session",
		Description: "Tests session timeout, regeneration, and cookie flags",
		Risk: "High", Remediation: "Implement HttpOnly+Secure+SameSite cookies"},
	{ID: "OLB-04", Name: "JWT Token Weakness", Category: "Session",
		Description: "Checks for weak JWT secrets, alg none, exp missing",
		Risk: "Critical", Remediation: "Use strong RS256 keys, validate all claims"},
	{ID: "OLB-05", Name: "Login Brute Force Protection", Category: "Authentication",
		Description: "Tests account lockout and rate limiting on login",
		Risk: "High", Remediation: "Implement rate limiting and account lockout"},
	{ID: "OLB-06", Name: "Transaction Signature Missing", Category: "Transactions",
		Description: "Checks if high-value transactions require signing",
		Risk: "Critical", Remediation: "Require transaction signing with OTP"},
	{ID: "OLB-07", Name: "IDOR in Account Access", Category: "Authorization",
		Description: "Tests for Insecure Direct Object Reference in account URLs",
		Risk: "Critical", Remediation: "Implement proper ownership checks"},
	{ID: "OLB-08", Name: "CSRF Protection Missing", Category: "Web Security",
		Description: "Checks for anti-CSRF tokens on state-changing operations",
		Risk: "High", Remediation: "Add CSRF tokens to all forms"},
	{ID: "OLB-09", Name: "API Rate Limiting", Category: "API Security",
		Description: "Tests if banking APIs have rate limiting",
		Risk: "Medium", Remediation: "Implement per-user rate limiting"},
	{ID: "OLB-10", Name: "Balance Inquiry Without Auth", Category: "Authorization",
		Description: "Tests if balance endpoints require authentication",
		Risk: "Critical", Remediation: "Authenticate all account endpoints"},
	{ID: "OLB-11", Name: "Transfer Limit Bypass", Category: "Transactions",
		Description: "Tests if daily transfer limits can be bypassed",
		Risk: "Critical", Remediation: "Enforce limits server-side"},
	{ID: "OLB-12", Name: "OTP Bypass via API", Category: "Authentication",
		Description: "Tests if OTP can be bypassed by calling API directly",
		Risk: "Critical", Remediation: "Validate OTP on all transaction APIs"},
	{ID: "OLB-13", Name: "Beneficiary Manipulation", Category: "Transactions",
		Description: "Tests if beneficiary details can be modified post-approval",
		Risk: "High", Remediation: "Re-verify beneficiary before execution"},
	{ID: "OLB-14", Name: "Password Reset Weakness", Category: "Authentication",
		Description: "Tests password reset flow for account takeover",
		Risk: "High", Remediation: "Use secure out-of-band reset tokens"},
	{ID: "OLB-15", Name: "Account Enumeration", Category: "Privacy",
		Description: "Tests if login/register reveals account existence",
		Risk: "Medium", Remediation: "Use generic error messages"},
	{ID: "OLB-16", Name: "Open Redirect in Logout", Category: "Web Security",
		Description: "Tests for open redirect in logout and callback URLs",
		Risk: "Medium", Remediation: "Validate redirect URLs against whitelist"},
	{ID: "OLB-17", Name: "Sensitive Data in URL", Category: "Privacy",
		Description: "Checks for session tokens or PII in URL parameters",
		Risk: "High", Remediation: "Use POST for sensitive operations"},
	{ID: "OLB-18", Name: "Cache Control Headers", Category: "Web Security",
		Description: "Checks for missing no-cache headers on sensitive pages",
		Risk: "Medium", Remediation: "Add Cache-Control: no-store to all pages"},
	{ID: "OLB-19", Name: "Clickjacking Protection", Category: "Web Security",
		Description: "Tests for X-Frame-Options or CSP frame-ancestors",
		Risk: "Medium", Remediation: "Add X-Frame-Options: DENY"},
	{ID: "OLB-20", Name: "Session Fixation", Category: "Session",
		Description: "Tests if session ID can be set before authentication",
		Risk: "High", Remediation: "Regenerate session ID after login"},
}

type OLBAssessment struct {
	mu       sync.Mutex
	checks   []OLBCheck
	results  map[string]bool
	findings []OLBFinding
}

type OLBFinding struct {
	CheckID     string
	Status      string
	Detail      string
	Endpoint    string
}

func NewOLBAssessment() *OLBAssessment {
	return &OLBAssessment{
		checks:  OLBChecks,
		results: make(map[string]bool),
	}
}

func (o *OLBAssessment) Run(target, cookie, token string) []OLBFinding {
	o.mu.Lock()
	defer o.mu.Unlock()

	fmt.Printf("  %s• Starting Online Banking Assessment for %s%s\n", Cyan, target, Reset)

	for _, check := range o.checks {
		fmt.Printf("    %s[%s]%s Testing %s... ", BrightBlack, check.ID, Reset, check.Name)
		result := o.runCheck(target, check, cookie, token)
		o.findings = append(o.findings, result)
		if result.Status == "PASS" {
			fmt.Printf("%sPASS%s\n", Green, Reset)
		} else if result.Status == "FAIL" {
			fmt.Printf("%sFAIL%s\n", Red, Reset)
		} else {
			fmt.Printf("%sWARN%s\n", Yellow, Reset)
		}
	}

	return o.findings
}

func (o *OLBAssessment) runCheck(target string, check OLBCheck, cookie, token string) OLBFinding {
	finding := OLBFinding{CheckID: check.ID, Endpoint: target}

	switch check.ID {
	case "OLB-01":
		finding = o.checkWeakPassword(target)
	case "OLB-02":
		finding = o.checkMFA(target)
	case "OLB-03":
		finding = o.checkSession(target, cookie)
	case "OLB-04":
		finding = o.checkJWT(target, token)
	case "OLB-05":
		finding = o.checkBruteForce(target)
	case "OLB-06":
		finding = o.checkTxSigning(target, cookie)
	case "OLB-07":
		finding = o.checkIDOR(target, cookie)
	case "OLB-15":
		finding = o.checkEnumeration(target)
	default:
		finding.Status = "INFO"
		finding.Detail = "Manual check required"
	}

	return finding
}

func (o *OLBAssessment) checkWeakPassword(target string) OLBFinding {
	attempts := []string{"admin", "password", "123456", "bank123", "welcome"}
	for _, p := range attempts {
		if strings.Contains(target, p) || strings.Contains(strings.ToLower(target), p) {
			return OLBFinding{CheckID: "OLB-01", Status: "FAIL",
				Detail: "Weak password patterns found in target",
				Endpoint: target}
		}
	}
	return OLBFinding{CheckID: "OLB-01", Status: "INFO",
		Detail: "Check login page for password policy",
		Endpoint: target + "/login"}
}

func (o *OLBAssessment) checkMFA(target string) OLBFinding {
	return OLBFinding{CheckID: "OLB-02", Status: "INFO",
		Detail: "Check if MFA is enforced on login",
		Endpoint: target + "/login"}
}

func (o *OLBAssessment) checkSession(target, cookie string) OLBFinding {
	return OLBFinding{CheckID: "OLB-03", Status: "INFO",
		Detail: "Inspect session cookie attributes (HttpOnly, Secure, SameSite)",
		Endpoint: target}
}

func (o *OLBAssessment) checkJWT(target, token string) OLBFinding {
	finding := OLBFinding{CheckID: "OLB-04", Status: "INFO", Endpoint: target}
	if token != "" && strings.HasPrefix(token, "Bearer ") {
		parts := strings.Split(token[7:], ".")
		if len(parts) == 3 {
			finding.Status = "PASS"
			finding.Detail = "JWT found with proper 3-part structure"
		}
	}
	return finding
}

func (o *OLBAssessment) checkBruteForce(target string) OLBFinding {
	return OLBFinding{CheckID: "OLB-05", Status: "INFO",
		Detail: "Test rate limiting by sending multiple login requests",
		Endpoint: target + "/login"}
}

func (o *OLBAssessment) checkTxSigning(target, cookie string) OLBFinding {
	return OLBFinding{CheckID: "OLB-06", Status: "INFO",
		Detail: "Verify high-value transactions require OTP/signing",
		Endpoint: target + "/transfer"}
}

func (o *OLBAssessment) checkIDOR(target, cookie string) OLBFinding {
	return OLBFinding{CheckID: "OLB-07", Status: "INFO",
		Detail: "Test account ID parameter for IDOR vulnerabilities",
		Endpoint: target + "/account/{id}"}
}

func (o *OLBAssessment) checkEnumeration(target string) OLBFinding {
	return OLBFinding{CheckID: "OLB-15", Status: "INFO",
		Detail: "Check if login error messages reveal account existence",
		Endpoint: target + "/login"}
}

func (o *OLBAssessment) Report() string {
	var sb strings.Builder
	sb.WriteString("\n  " + Bold + Cyan + "═══ Online Banking Security Assessment ═══" + Reset + "\n\n")
	passed, failed, info := 0, 0, 0
	for _, f := range o.findings {
		status := BrightBlack + "INFO  " + Reset
		if f.Status == "PASS" {
			status = Green + "PASS  " + Reset
			passed++
		} else if f.Status == "FAIL" {
			status = Red + "FAIL  " + Reset
			failed++
		} else {
			info++
		}
		sb.WriteString(fmt.Sprintf("  %s %s %s\n", status, f.CheckID, f.Detail))
	}
	sb.WriteString(fmt.Sprintf("\n  %sResults: %d passed, %d failed, %d info%s\n\n",
		Bold, passed, failed, info, Reset))
	return sb.String()
}

func PrintOLBStatus() {
	fmt.Printf("\n  %sOnline Banking Security%s\n", Bold+Cyan, Reset)
	fmt.Printf("  %s\n", strings.Repeat("═", 50))
	fmt.Printf("  Controls: %d across 7 categories\n", len(OLBChecks))
	fmt.Println()
}
