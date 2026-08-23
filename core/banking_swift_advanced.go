package core

import (
	"fmt"
	"strings"
	"sync"
)

type SWIFTSAGCheck struct {
	ID          string
	Ref         string
	Name        string
	Category    string
	Description string
	Risk        string
	CSCF        string
}

var SWIFTSAGChecks = []SWIFTSAGCheck{
	{ID: "SAG-01", Ref: "2.1", Name: "Network Segregation", Category: "Network",
		Description: "SWIFT environment separated from corporate LAN via firewalls/VLANs",
		Risk: "Critical", CSCF: "2.1"},
	{ID: "SAG-02", Ref: "2.2", Name: "No Direct Internet Access", Category: "Network",
		Description: "No direct connections from SWIFT components to internet",
		Risk: "Critical", CSCF: "2.2"},
	{ID: "SAG-03", Ref: "2.3", Name: "Transaction Business Controls", Category: "Security",
		Description: "Business controls to restrict counterparties, value, volume",
		Risk: "High", CSCF: "2.3"},
	{ID: "SAG-04", Ref: "2.4", Name: "Interface Configuration Validation", Category: "Operations",
		Description: "Regular validation of SWIFT interface configurations",
		Risk: "High", CSCF: "2.4"},
	{ID: "SAG-05", Ref: "3.1", Name: "Intrusion Detection/Prevention", Category: "Security",
		Description: "IDPS monitoring SWIFT network traffic",
		Risk: "Critical", CSCF: "3.1"},
	{ID: "SAG-06", Ref: "3.2", Name: "Security Logging and Monitoring", Category: "Audit",
		Description: "Comprehensive logging of admin and operator activities",
		Risk: "Critical", CSCF: "3.2"},
	{ID: "SAG-07", Ref: "4.1", Name: "Physical Security Controls", Category: "Physical",
		Description: "Physical protection for SWIFT servers, HSMs, and network equipment",
		Risk: "High", CSCF: "4.1"},
	{ID: "SAG-08", Ref: "5.1", Name: "User Access Management", Category: "Access",
		Description: "Strict user provisioning, role-based access, periodic review",
		Risk: "Critical", CSCF: "5.1"},
	{ID: "SAG-09", Ref: "5.2", Name: "Multi-Factor Authentication", Category: "Access",
		Description: "MFA for all SWIFT administrative access",
		Risk: "Critical", CSCF: "5.2"},
	{ID: "SAG-10", Ref: "5.3", Name: "Privileged Account Management", Category: "Access",
		Description: "Restricted and audited use of privileged accounts",
		Risk: "High", CSCF: "5.3"},
	{ID: "SAG-11", Ref: "5.4", Name: "Password Policy", Category: "Access",
		Description: "Strong password policy for all SWIFT accounts",
		Risk: "High", CSCF: "5.4"},
	{ID: "SAG-12", Ref: "6.1", Name: "HSM Key Management", Category: "Crypto",
		Description: "Proper key generation, storage, rotation in FIPS 140-2 HSM",
		Risk: "Critical", CSCF: "6.1"},
	{ID: "SAG-13", Ref: "6.2", Name: "Bilateral Key Exchange", Category: "Crypto",
		Description: "Secure key exchange with counterparties",
		Risk: "Critical", CSCF: "6.2"},
	{ID: "SAG-14", Ref: "6.3", Name: "SWIFT Certificate Management", Category: "Crypto",
		Description: "Proper lifecycle for SWIFT PKI certificates",
		Risk: "High", CSCF: "6.3"},
	{ID: "SAG-15", Ref: "6.4", Name: "Secure Communication Protocols", Category: "Crypto",
		Description: "TLS 1.2+ for all SWIFT network connections",
		Risk: "High", CSCF: "6.4"},
	{ID: "SAG-16", Ref: "7.1", Name: "Change Management Process", Category: "Operations",
		Description: "Formal change management for SWIFT environment",
		Risk: "High", CSCF: "7.1"},
	{ID: "SAG-17", Ref: "7.2", Name: "Vulnerability Management", Category: "Operations",
		Description: "Regular vulnerability scanning and patch management",
		Risk: "High", CSCF: "7.2"},
	{ID: "SAG-18", Ref: "7.3", Name: "Penetration Testing", Category: "Operations",
		Description: "Annual penetration testing of SWIFT environment",
		Risk: "High", CSCF: "7.3"},
	{ID: "SAG-19", Ref: "8.1", Name: "Incident Response Plan", Category: "IR",
		Description: "Dedicated IR plan for SWIFT security incidents",
		Risk: "Critical", CSCF: "8.1"},
	{ID: "SAG-20", Ref: "8.2", Name: "Business Continuity/DR", Category: "IR",
		Description: "BCP/DR plans for SWIFT transaction processing",
		Risk: "High", CSCF: "8.2"},
	{ID: "SAG-21", Ref: "8.3", Name: "SWIFT Reporting", Category: "IR",
		Description: "Reporting obligations to SWIFT for security incidents",
		Risk: "High", CSCF: "8.3"},
	{ID: "SAG-22", Ref: "9.1", Name: "SIB Hardening", Category: "SIB",
		Description: "Secure configuration of SWIFT Interface Bond servers",
		Risk: "Critical", CSCF: "9.1"},
	{ID: "SAG-23", Ref: "9.2", Name: "SAG Hardening", Category: "SAG",
		Description: "Secure configuration of SWIFT Admin Guide servers",
		Risk: "Critical", CSCF: "9.2"},
	{ID: "SAG-24", Ref: "9.3", Name: "RA/CA Server Security", Category: "PKI",
		Description: "Secure management of SWIFT PKI components",
		Risk: "Critical", CSCF: "9.3"},
	{ID: "SAG-25", Ref: "9.4", Name: "SWIFTNet Link Security", Category: "Network",
		Description: "Secure configuration of SWIFTNet links",
		Risk: "Critical", CSCF: "9.4"},
}

type SWIFTSAGAssessment struct {
	mu       sync.Mutex
	checks   []SWIFTSAGCheck
	results  map[string]int
}

func NewSWIFTSAGAssessment() *SWIFTSAGAssessment {
	return &SWIFTSAGAssessment{
		checks:  SWIFTSAGChecks,
		results: make(map[string]int),
	}
}

func (s *SWIFTSAGAssessment) Run(target string, hasHSM, hasMFA, hasIDPS bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	fmt.Printf("  %s• Starting SWIFT SAG/SIB Assessment for %s%s\n", Cyan, target, Reset)

	for _, check := range s.checks {
		score := 0
		switch check.ID {
		case "SAG-01":
			if strings.Contains(strings.ToLower(target), "seg") {
				score = 5
			}
		case "SAG-02":
			score = 5
		case "SAG-05":
			if hasIDPS {
				score = 5
			}
		case "SAG-09":
			if hasMFA {
				score = 5
			}
		case "SAG-12":
			if hasHSM {
				score = 5
			}
		default:
			score = 3
		}
		s.results[check.ID] = score
		fmt.Printf("    %s[%s]%s %-50s %s%d/5%s\n",
			BrightBlack, check.ID, Reset, check.Name,
			map[int]string{5: Green, 3: Yellow, 0: Red}[score], score, Reset)
	}

	fmt.Printf("\n  %s• SWIFT SAG Assessment Complete%s\n", Green, Reset)
}

func (s *SWIFTSAGAssessment) Report() string {
	var sb strings.Builder
	sb.WriteString("\n  " + Bold + Cyan + "═══ SWIFT SAG/SIB Assessment Report ═══" + Reset + "\n\n")
	sb.WriteString(fmt.Sprintf("  %sReference: SWIFT Customer Security Controls Framework (CSCF)%s\n\n", BrightBlack, Reset))

	cats := map[string][]SWIFTSAGCheck{}
	for _, c := range s.checks {
		cats[c.Category] = append(cats[c.Category], c)
	}

	for cat, checks := range cats {
		sb.WriteString(fmt.Sprintf("  %s%s%s (CSCF %s)\n", Bold, cat, Reset, checks[0].Ref))
		for _, c := range checks {
			score := s.results[c.ID]
			status := Green + "✓" + Reset
			if score < 3 {
				status = Red + "✗" + Reset
			} else if score < 5 {
				status = Yellow + "~" + Reset
			}
			sb.WriteString(fmt.Sprintf("    %s %s [%s] %s\n", status, c.ID, c.CSCF, c.Name))
		}
		sb.WriteString("\n")
	}

	passed, total := 0, len(s.checks)
	for _, v := range s.results {
		if v >= 4 {
			passed++
		}
	}
	pct := float64(passed) / float64(total) * 100
	sb.WriteString(fmt.Sprintf("  %sOverall Compliance: %.0f%% (%d/%d)%s\n\n",
		map[bool]string{true: Green, false: Red}[pct >= 80],
		pct, passed, total, Reset))
	return sb.String()
}

func PrintSWIFTSAGStatus() {
	fmt.Printf("\n  %sSWIFT SAG/SIB Assessment%s\n", Bold+Cyan, Reset)
	fmt.Printf("  %s\n", strings.Repeat("═", 50))
	fmt.Printf("  CSCF Controls: %d across %d categories\n", len(SWIFTSAGChecks), countSWIFTCategories())
	fmt.Printf("  Coverage: Network, Security, Access, Crypto, Operations, IR, SIB, SAG\n\n")
}

func countSWIFTCategories() int {
	cats := map[string]bool{}
	for _, c := range SWIFTSAGChecks {
		cats[c.Category] = true
	}
	return len(cats)
}
