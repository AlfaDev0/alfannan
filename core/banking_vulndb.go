package core

import (
	"fmt"
	"strings"
)

type BankingVulnDBEntry struct {
	ID          string
	Name        string
	Category    string
	SystemType  string
	Severity    string
	CVSS        float64
	CVE         string
	Description string
	Impact      string
	Detection   string
	Remediation string
	References  []string
}

var BankingVulnDB = []BankingVulnDBEntry{
	// ── Core Banking Systems ──
	{ID: "BANK-001", Name: "Oracle DBMS TNS Listener Poisoning", Category: "Database", SystemType: "Oracle",
		Severity: "Critical", CVSS: 9.8, CVE: "CVE-2020-2913",
		Description: "TNS Listener can be poisoned to redirect database connections to attacker-controlled server.",
		Impact: "Full database compromise, data exfiltration of all customer accounts.",
		Detection: "Test TNS Listener for unauthorized service registration.",
		Remediation: "Enable TNS Listener password, restrict registration to authorized nodes only.",
		References: []string{"https://www.oracle.com/security-alerts/alert-tls.html"}},
	{ID: "BANK-002", Name: "Oracle SID Bruteforce", Category: "Database", SystemType: "Oracle",
		Severity: "Medium", CVSS: 5.3, CVE: "",
		Description: "Oracle Database SIDs can be enumerated via TNS probe, revealing instance names.",
		Impact: "Reveals database instance names enabling targeted attacks.",
		Detection: "Send TNS connect packets with common SIDs and observe responses.",
		Remediation: "Disable TNS listener status commands, firewall restrict port 1521."},

	// ── SAP ──
	{ID: "BANK-003", Name: "SAP Router Piercing", Category: "Application", SystemType: "SAP",
		Severity: "Critical", CVSS: 9.8, CVE: "CVE-2021-21478",
		Description: "SAP Router can be used to bypass firewalls and connect to internal SAP systems.",
		Impact: "Unauthenticated access to internal SAP applications.",
		Detection: "Probe SAP Router port (3299) and request route table.",
		Remediation: "Apply SAP Security Note 3081467, restrict route table access."},
	{ID: "BANK-004", Name: "SAP RECON Vulnerability", Category: "Application", SystemType: "SAP",
		Severity: "Critical", CVSS: 9.8, CVE: "CVE-2020-6287",
		Description: "RECON - Unauthenticated access to SAP NetWeaver AS Java LM Configuration Wizard.",
		Impact: "Full system compromise, user creation, privilege escalation.",
		Detection: "Access /CTCWebService/CTCWebServiceBean endpoints on SAP Java stack.",
		Remediation: "Apply SAP Security Note 2934135 immediately."},
	{ID: "BANK-005", Name: "SAP RFC Credential Harvesting", Category: "Application", SystemType: "SAP",
		Severity: "High", CVSS: 7.5, CVE: "",
		Description: "Default and weak RFC credentials can be used to extract user lists and system info.",
		Impact: "Unauthorized RFC access, user enumeration, system information disclosure.",
		Detection: "Attempt RFC_SYSTEM_INFO, BAPI_USER_GETLIST with default credentials.",
		Remediation: "Change all default passwords, restrict RFC access via SMT1."},

	// ── SWIFT ──
	{ID: "BANK-006", Name: "SWIFT Network Segregation Bypass", Category: "Network", SystemType: "SWIFT",
		Severity: "Critical", CVSS: 9.5, CVE: "",
		Description: "SWIFT environment connected to corporate network without proper segmentation.",
		Impact: "Pivot from corporate network to SWIFT transaction systems.",
		Detection: "Scan for SWIFT components from corporate network segments.",
		Remediation: "Implement strict network segmentation per CSCF 2.1."},
	{ID: "BANK-007", Name: "SWIFT HSM Key Extraction", Category: "Crypto", SystemType: "SWIFT",
		Severity: "Critical", CVSS: 9.0, CVE: "",
		Description: "Weak or default HSM keys for SWIFT message signing.",
		Impact: "Forgery of SWIFT messages, unauthorized fund transfers.",
		Detection: "Verify HSM key strength and key generation procedures.",
		Remediation: "Use FIPS 140-2 Level 3 HSMs with strong key schemes."},

	// ── ISO 8583 / ATM ──
	{ID: "BANK-008", Name: "ISO 8583 Message Manipulation", Category: "Protocol", SystemType: "ISO 8583",
		Severity: "Critical", CVSS: 9.1, CVE: "",
		Description: "Unencrypted ISO 8583 messages can be intercepted and modified in transit.",
		Impact: "Transaction tampering, amount modification, replay attacks.",
		Detection: "Intercept ISO 8583 traffic and verify message integrity.",
		Remediation: "Use TLS encryption and MAC for all ISO 8583 messages."},
	{ID: "BANK-009", Name: "ATM Cash Dispenser Command Injection", Category: "Protocol", SystemType: "ATM",
		Severity: "Critical", CVSS: 9.5, CVE: "",
		Description: "Direct NDC/DDC commands sent to ATM dispenser without authentication.",
		Impact: "Unauthorized cash dispensing (jackpotting).",
		Detection: "Test direct TCP connection to ATM dispenser port 5500.",
		Remediation: "Encrypted communication between ATM PC and dispenser unit."},
	{ID: "BANK-010", Name: "ATM Black Box Attack", Category: "Physical", SystemType: "ATM",
		Severity: "Critical", CVSS: 9.0, CVE: "",
		Description: "Physical device connected to ATM dispenser bypasses security controls.",
		Impact: "All cash in cassettes dispensed without authorization.",
		Detection: "Monitor for physical tampering, unplanned maintenance mode entries.",
		Remediation: "Physical tamper detection, encrypted dispenser protocol."},

	// ── HSM ──
	{ID: "BANK-011", Name: "HSM Weak Key Generation", Category: "Crypto", SystemType: "HSM",
		Severity: "High", CVSS: 7.5, CVE: "",
		Description: "HSM generates keys with insufficient entropy or weak algorithms.",
		Impact: "Encryption keys can be brute-forced, compromising all protected data.",
		Detection: "Verify key generation algorithm, key length, and entropy source.",
		Remediation: "Use HSM with FIPS 140-2 Level 3+, minimum AES-256."},
	{ID: "BANK-012", Name: "HSM PIN Block Translation Abuse", Category: "Crypto", SystemType: "HSM",
		Severity: "High", CVSS: 7.8, CVE: "",
		Description: "Unrestricted PIN block translation between formats enables PIN harvesting.",
		Impact: "Customer PIN compromise, unauthorized ATM transactions.",
		Detection: "Monitor PIN translation requests for unusual patterns.",
		Remediation: "Restrict PIN translation to authorized systems only."},

	// ── Online Banking ──
	{ID: "BANK-013", Name: "OLB Session Hijacking via Weak Cookies", Category: "Web", SystemType: "Online Banking",
		Severity: "Critical", CVSS: 8.7, CVE: "",
		Description: "Session cookies without HttpOnly, Secure, or SameSite flags.",
		Impact: "Session theft, account takeover, unauthorized transactions.",
		Detection: "Inspect cookie attributes in HTTP response headers.",
		Remediation: "Set HttpOnly, Secure, SameSite=Lax for all session cookies."},
	{ID: "BANK-014", Name: "OLB Weak JWT Secret", Category: "Web", SystemType: "Online Banking",
		Severity: "Critical", CVSS: 9.1, CVE: "",
		Description: "JWT tokens signed with weak or default secrets can be forged.",
		Impact: "Authentication bypass, privilege escalation, account takeover.",
		Detection: "Extract JWT and attempt to crack the secret key.",
		Remediation: "Use RS256 asymmetric keys, store private key securely."},
	{ID: "BANK-015", Name: "OLB Account Enumeration", Category: "Web", SystemType: "Online Banking",
		Severity: "Medium", CVSS: 5.3, CVE: "",
		Description: "Login and password reset responses reveal whether an account exists.",
		Impact: "Account enumeration enabling targeted phishing and brute-force.",
		Detection: "Analyze response differences for valid vs invalid accounts.",
		Remediation: "Use generic error messages for all authentication outcomes."},

	// ── Payment Gateways ──
	{ID: "BANK-016", Name: "Payment Gateway IDOR", Category: "Web", SystemType: "Payment Gateway",
		Severity: "Critical", CVSS: 9.5, CVE: "",
		Description: "Direct object reference in payment transaction IDs.",
		Impact: "View and modify other customers payment transactions.",
		Detection: "Iterate transaction IDs and verify authorization.",
		Remediation: "Implement ownership validation for all transaction endpoints."},
	{ID: "BANK-017", Name: "PCI-DSS Card Data in Logs", Category: "Compliance", SystemType: "Payment Gateway",
		Severity: "Critical", CVSS: 8.5, CVE: "",
		Description: "Full PAN/credit card numbers logged in plaintext.",
		Impact: "PCI-DSS non-compliance, data breach liability.",
		Detection: "Scan log files for credit card number patterns.",
		Remediation: "Mask PAN in logs, implement data loss prevention."},

	// ── Mobile Banking ──
	{ID: "BANK-018", Name: "Mobile API BOLA (Broken Object Level Auth)", Category: "API", SystemType: "Mobile Banking",
		Severity: "Critical", CVSS: 9.5, CVE: "",
		Description: "Mobile API endpoints fail to validate object ownership.",
		Impact: "Access other users accounts, transactions, personal data.",
		Detection: "Test API endpoints with other users account IDs.",
		Remediation: "Implement proper authorization checks on all object access."},
	{ID: "BANK-019", Name: "Mobile App Hardcoded API Keys", Category: "Mobile", SystemType: "Mobile Banking",
		Severity: "High", CVSS: 7.8, CVE: "",
		Description: "API keys, tokens, or secrets found in mobile application binary.",
		Impact: "Unauthorized API access, backend data exposure.",
		Detection: "Decompile app and search for hardcoded credentials.",
		Remediation: "Use runtime key delivery, token exchange, app attestation."},

	// ── Active Directory ──
	{ID: "BANK-020", Name: "Domain Admin Kerberoasting", Category: "AD", SystemType: "Active Directory",
		Severity: "High", CVSS: 7.5, CVE: "",
		Description: "Service accounts with weak passwords in domain can be cracked offline.",
		Impact: "Domain admin compromise, full network takeover.",
		Detection: "Request TGS tickets for SPNs and crack offline.",
		Remediation: "Use managed service accounts (gMSA), strong random passwords."},
	{ID: "BANK-021", Name: "DCSync Attack", Category: "AD", SystemType: "Active Directory",
		Severity: "Critical", CVSS: 9.5, CVE: "",
		Description: "Domain controller replication abused to dump all password hashes.",
		Impact: "Complete domain compromise, all accounts exposed.",
		Detection: "Monitor for abnormal DRSUAPI replication requests.",
		Remediation: "Restrict DS-Replication-Get-Changes rights to authorized DCs only."},
}

func GetBankingVulnsBySystem(systemType string) []BankingVulnDBEntry {
	result := make([]BankingVulnDBEntry, 0)
	for _, v := range BankingVulnDB {
		if v.SystemType == systemType {
			result = append(result, v)
		}
	}
	return result
}

func GetBankingVulnsBySeverity(severity string) []BankingVulnDBEntry {
	result := make([]BankingVulnDBEntry, 0)
	for _, v := range BankingVulnDB {
		if v.Severity == severity {
			result = append(result, v)
		}
	}
	return result
}

func GetBankingVulnByID(id string) *BankingVulnDBEntry {
	for _, v := range BankingVulnDB {
		if v.ID == id {
			return &v
		}
	}
	return nil
}

func SearchBankingVulns(query string) []BankingVulnDBEntry {
	q := strings.ToLower(query)
	result := make([]BankingVulnDBEntry, 0)
	for _, v := range BankingVulnDB {
		if strings.Contains(strings.ToLower(v.Name), q) || strings.Contains(strings.ToLower(v.Description), q) ||
			strings.Contains(strings.ToLower(v.Category), q) || strings.Contains(strings.ToLower(v.SystemType), q) ||
			strings.Contains(strings.ToLower(v.CVE), q) || strings.Contains(strings.ToLower(v.ID), q) {
			result = append(result, v)
		}
	}
	return result
}

func GetBankingVulnerabilityCount() int {
	return len(BankingVulnDB)
}

func PrintBankingVulnDBStats() {
	fmt.Printf("\n  Banking Vulnerability Knowledge Base\n")
	fmt.Printf("  %s\n", strings.Repeat("═", 50))
	fmt.Printf("  Total entries: %d\n", len(BankingVulnDB))
	systems := map[string]int{}
	categories := map[string]int{}
	for _, v := range BankingVulnDB {
		systems[v.SystemType]++
		categories[v.Category]++
	}
	fmt.Println()
	fmt.Printf("  By System:\n")
	for s, c := range systems {
		fmt.Printf("    %-20s %d\n", s, c)
	}
	fmt.Println()
	fmt.Printf("  By Category:\n")
	for cat, c := range categories {
		fmt.Printf("    %-20s %d\n", cat, c)
	}
	fmt.Println()
}


