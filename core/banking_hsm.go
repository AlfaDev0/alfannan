package core

import (
	"fmt"
	"strings"
)

type HSMModel struct {
	Vendor    string `json:"vendor"`
	Model     string `json:"model"`
	Type      string `json:"type"`
	Interface string `json:"interface"`
}

type HSMTest struct {
	Name        string `json:"name"`
	Category    string `json:"category"`
	Severity    string `json:"severity"`
	Standard    string `json:"standard"`
}

type HSMAssessment struct {
	models []HSMModel
}

var GlobalHSM *HSMAssessment

func init() {
	GlobalHSM = &HSMAssessment{
		models: []HSMModel{
			{Vendor: "Thales", Model: "payShield 9000", Type: "Payment HSM", Interface: "CAPI/XML/JCE"},
			{Vendor: "Thales", Model: "payShield 10K", Type: "Payment HSM", Interface: "CAPI/XML/JCE"},
			{Vendor: "Utimaco", Model: "SecurityServer Se60", Type: "General Purpose", Interface: "JCE/PKCS#11"},
			{Vendor: "Utimaco", Model: "Atalla AT1000", Type: "Payment HSM", Interface: "Vital/TPKI"},
			{Vendor: "IBM", Model: "4769 (PCIe)", Type: "Crypto Card", Interface: "CCA/PKCS#11"},
			{Vendor: "IBM", Model: "4768 (PCIe)", Type: "Crypto Card", Interface: "CCA/PKCS#11"},
			{Vendor: "Futurex", Model: "Vectera Plus", Type: "Enterprise HSM", Interface: "REST/SOAP/JCE"},
			{Vendor: "Dell", Model: "SafeNet Luna SA7", Type: "Network HSM", Interface: "JCE/PKCS#11"},
			{Vendor: "Amazon", Model: "CloudHSM", Type: "Cloud HSM", Interface: "PKCS#11/JCE"},
			{Vendor: "Azure", Model: "Dedicated HSM", Type: "Cloud HSM", Interface: "PKCS#11/JCE"},
		},
	}
}

func (h *HSMAssessment) GetTests() []HSMTest {
	return []HSMTest{
		{Name: "Key export control", Category: "Key Management", Severity: "CRITICAL", Standard: "PCI HSM v3.0"},
		{Name: "Tamper response verification", Category: "Physical", Severity: "CRITICAL", Standard: "FIPS 140-2 L3/L4"},
		{Name: "Management port access", Category: "Network", Severity: "CRITICAL", Standard: "PCI HSM v3.0"},
		{Name: "Default credentials (admin)", Category: "Access", Severity: "CRITICAL", Standard: "NIST SP 800-57"},
		{Name: "Firmware integrity checks", Category: "System", Severity: "HIGH", Standard: "FIPS 140-2"},
		{Name: "Dual control enforcement", Category: "Operations", Severity: "HIGH", Standard: "PCI HSM v3.0"},
		{Name: "LMK/PWK key management", Category: "Key Management", Severity: "HIGH", Standard: "PCI HSM v3.0"},
		{Name: "Audit log review", Category: "Audit", Severity: "HIGH", Standard: "PCI HSM v3.0"},
		{Name: "SNMP community exposure", Category: "Network", Severity: "MEDIUM", Standard: "NIST SP 800-57"},
		{Name: "Side-channel analysis", Category: "Crypto", Severity: "MEDIUM", Standard: "FIPS 140-2"},
		{Name: "Remote management exposure", Category: "Network", Severity: "HIGH", Standard: "PCI HSM v3.0"},
		{Name: "Key ceremony procedures", Category: "Operations", Severity: "HIGH", Standard: "PCI HSM v3.0"},
	}
}

func (h *HSMAssessment) AttackVectors() map[string]string {
	return map[string]string{
		"LMK Extraction":          "Differential power analysis → extract Local Master Keys",
		"Key Injection":           "Intercept key injection ceremony → load attacker keys",
		"API Abuse":               "CAPI/XML command injection → unauthorized key operations",
		"Downgrade Attack":        "Force HSM into FIPS 140-2 L1 mode → weaker crypto",
		"Firmware Rollback":       "Flash old firmware → known vulnerabilities",
		"Management Port Access":  "Crack admin → export keys in clear",
		"Timing Attack":           "Timing analysis on PIN verification → enumerate PINs",
		"Relay Attack":            "Man-in-the-middle between HSM and banking app",
	}
}

func (h *HSMAssessment) GenerateAudit() string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("\n  %sHSM Security Assessment%s\n", Bold+Cyan, Reset))
	b.WriteString(fmt.Sprintf("  %s\n", strings.Repeat("═", 55)))

	for _, m := range h.models {
		b.WriteString(fmt.Sprintf("  %s%-8s%s %-20s %s\n", Cyan, m.Vendor, Reset, m.Model, BrightBlack+m.Interface+Reset))
	}

	b.WriteString(fmt.Sprintf("  %s\n", strings.Repeat("─", 55)))
	attack := h.AttackVectors()
	for k, v := range attack {
		b.WriteString(fmt.Sprintf("  %s%s%s → %s\n", Yellow, k, Reset, v))
	}

	return b.String()
}

func PrintHSMStatus() {
	fmt.Printf("\n  %sHSM Security Testing%s\n", Bold+Cyan, Reset)
	fmt.Printf("  %s\n", strings.Repeat("═", 50))
	fmt.Printf("  Models:            %d (Thales, Utimaco, IBM, Futurex, Dell, AWS, Azure)\n", len(GlobalHSM.models))
	fmt.Printf("  Test Cases:        %d (key export, tamper, side-channel...)\n", len(GlobalHSM.GetTests()))
	fmt.Printf("  Attack Vectors:    %d (LMK extraction, API abuse, downgrade...)\n", len(GlobalHSM.AttackVectors()))
	fmt.Printf("  Standards:         PCI HSM v3.0, FIPS 140-2 L3/L4, NIST SP 800-57\n")
	fmt.Println()
}
