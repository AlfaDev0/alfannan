package core

import (
	"fmt"
	"strings"
)

type SAPComponent struct {
	Name           string   `json:"name"`
	Service        string   `json:"service"`
	Ports          []int    `json:"ports"`
	Protocol       string   `json:"protocol"`
	DefaultCreds   bool     `json:"default_creds"`
}

type SAPVuln struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Severity    string `json:"severity"`
	CVSS        float64 `json:"cvss"`
	Component   string `json:"component"`
	Description string `json:"description"`
}

type SAPScanner struct {
	components []SAPComponent
	vulns      []SAPVuln
}

var GlobalSAP *SAPScanner

func init() {
	GlobalSAP = &SAPScanner{
		components: []SAPComponent{
			{Name: "SAP NetWeaver AS ABAP", Service: "Dispatcher", Ports: []int{3200, 3600, 8000, 50000}, Protocol: "DIAG/SAPGUI", DefaultCreds: true},
			{Name: "SAP NetWeaver AS Java", Service: "J2EE Engine", Ports: []int{50000, 50001, 50004, 50005, 44300}, Protocol: "HTTP/IIOP/P4", DefaultCreds: true},
			{Name: "SAP HANA", Service: "Database", Ports: []int{30015, 30017, 31015, 31017, 32015}, Protocol: "SQL/MDX/HTTP", DefaultCreds: true},
			{Name: "SAP S/4HANA", Service: "Fiori Gateway", Ports: []int{44300, 44301, 8080, 8443}, Protocol: "HTTPS/OData", DefaultCreds: false},
			{Name: "SAP Solution Manager", Service: "SOLMAN", Ports: []int{50000, 50001, 44300}, Protocol: "HTTP/SOAP", DefaultCreds: true},
			{Name: "SAP Business Objects", Service: "BOE CMS", Ports: []int{6400, 6410, 8080, 8443}, Protocol: "TCP/HTTP", DefaultCreds: true},
			{Name: "SAP Enterprise Portal", Service: "EP", Ports: []int{50000, 50001, 44300}, Protocol: "HTTP/HTTPS", DefaultCreds: false},
			{Name: "SAP Process Integration", Service: "PI", Ports: []int{50000, 50001}, Protocol: "HTTP/SOAP/AEX", DefaultCreds: true},
			{Name: "SAP Business Warehouse", Service: "BW", Ports: []int{3200, 3600, 8000}, Protocol: "DIAG/RFC", DefaultCreds: false},
			{Name: "SAP Cloud Platform", Service: "CF", Ports: []int{443}, Protocol: "HTTPS", DefaultCreds: false},
			{Name: "SAP Router", Service: "SAPRouter", Ports: []int{3299}, Protocol: "NI", DefaultCreds: false},
			{Name: "SAP Gateway", Service: "IAG", Ports: []int{8080, 443}, Protocol: "HTTPS", DefaultCreds: false},
			{Name: "SAP Mobile Platform", Service: "SMP", Ports: []int{8080, 8443}, Protocol: "HTTP/HTTPS", DefaultCreds: false},
			{Name: "SAP Master Data Governance", Service: "MDG", Ports: []int{50000, 44300}, Protocol: "HTTP/SOAP", DefaultCreds: false},
			{Name: "SAP Web Dispatcher", Service: "WebDispatch", Ports: []int{44300, 44301}, Protocol: "HTTPS", DefaultCreds: false},
		},
		vulns: []SAPVuln{
			{ID: "SAP-001", Name: "SAPRouter Info Disclosure", Severity: "HIGH", CVSS: 7.5, Component: "SAP Router", Description: "SAPRouter ni protocol leaks internal network info"},
			{ID: "SAP-002", Name: "RFC Default Credentials (DDIC)", Severity: "CRITICAL", CVSS: 9.8, Component: "NetWeaver AS ABAP", Description: "DDIC/PASS default credentials allow full RFC access"},
			{ID: "SAP-003", Name: "SAP_J2EE Default Admin", Severity: "CRITICAL", CVSS: 9.1, Component: "NetWeaver AS Java", Description: "J2EE administrator/administrator default creds"},
			{ID: "SAP-004", Name: "SAP HANA XS Engine RCE", Severity: "CRITICAL", CVSS: 9.0, Component: "SAP HANA", Description: "XS Engine path traversal leading to RCE"},
			{ID: "SAP-005", Name: "Remote Function Call Injection", Severity: "CRITICAL", CVSS: 9.8, Component: "NetWeaver AS ABAP", Description: "RFC command injection via malicious RFC calls"},
			{ID: "SAP-006", Name: "Solution Manager Backdoor", Severity: "HIGH", CVSS: 8.5, Component: "Solution Manager", Description: "SOLMAN_SETTINGS backdoor access"},
			{ID: "SAP-007", Name: "ICM Buffer Overflow", Severity: "HIGH", CVSS: 8.0, Component: "NetWeaver AS ABAP", Description: "Internet Communication Manager buffer overflow"},
			{ID: "SAP-008", Name: "DIAG Protocol Directory Traversal", Severity: "HIGH", CVSS: 7.5, Component: "NetWeaver AS ABAP", Description: "DIAG protocol path traversal in file download"},
			{ID: "SAP-009", Name: "Fiori Gateway SSRF", Severity: "HIGH", CVSS: 7.0, Component: "S/4HANA", Description: "OData service SSRF to internal SAP systems"},
			{ID: "SAP-010", Name: "BOE CMS Authentication Bypass", Severity: "CRITICAL", CVSS: 9.0, Component: "Business Objects", Description: "CMS authentication bypass via CORBA"},
			{ID: "SAP-011", Name: "PI/SI Adapter RCE", Severity: "CRITICAL", CVSS: 9.0, Component: "Process Integration", Description: "Adapter Framework remote code execution"},
			{ID: "SAP-012", Name: "Web Dispatcher Path Traversal", Severity: "HIGH", CVSS: 7.5, Component: "Web Dispatcher", Description: "Path traversal to internal SAP URLs"},
			{ID: "SAP-013", Name: "EP Portal Sensitive Data Exposure", Severity: "MEDIUM", CVSS: 5.5, Component: "Enterprise Portal", Description: "KM folder misconfiguration exposes sensitive docs"},
			{ID: "SAP-014", Name: "RFC ABAP Doc Injection", Severity: "HIGH", CVSS: 7.5, Component: "NetWeaver AS ABAP", Description: "RFC_ABAP_DOCU path injection"},
			{ID: "SAP-015", Name: "Unsecured GW MON Service", Severity: "MEDIUM", CVSS: 5.0, Component: "Gateway", Description: "GW_MON service enumerable via SAPRouter"},
			{ID: "SAP-016", Name: "SAP HANA SQL Injection", Severity: "HIGH", CVSS: 8.0, Component: "SAP HANA", Description: "XSJS parameter SQL injection"},
			{ID: "SAP-017", Name: "Message Server Protocol Weakness", Severity: "MEDIUM", CVSS: 5.5, Component: "NetWeaver AS ABAP", Description: "MS protocol no auth information disclosure"},
			{ID: "SAP-018", Name: "SAP Start Service RCE", Severity: "CRITICAL", CVSS: 9.0, Component: "NetWeaver AS ABAP", Description: "sapstartsrv SOAP RCE via profile parameter"},
			{ID: "SAP-019", Name: "BC Config File Disclosure", Severity: "MEDIUM", CVSS: 5.0, Component: "SAP HANA", Description: "Backup config files accessible without auth"},
			{ID: "SAP-020", Name: "SAP Crystal Reports Gateway", Severity: "HIGH", CVSS: 7.0, Component: "Business Objects", Description: "Crystal Reports gateway remote command execution"},
		},
	}
}

func (s *SAPScanner) GetComponents() []SAPComponent {
	return s.components
}

func (s *SAPScanner) GetVulns() []SAPVuln {
	return s.vulns
}

func (s *SAPScanner) GetCriticalVulns() []SAPVuln {
	var critical []SAPVuln
	for _, v := range s.vulns {
		if v.Severity == "CRITICAL" {
			critical = append(critical, v)
		}
	}
	return critical
}

func (s *SAPScanner) GetAttackVectors() map[string]string {
	return map[string]string{
		"SAPRouter Piercing":        "Use saprouter to bypass firewall → reach internal SAP systems",
		"RFC Login Dump":            "Extract SNC/credentials via RFC_LOGIN_DUMP",
		"JCo Function Hijacking":    "Abuse JCo RFC destination to execute BAPI remotely",
		"ST-PI Default Credentials": "DDIC/PASS on SAP*, SAP*, DDIC users → full SAP takeover",
		"SAPGUI Script Injection":   "Inject VBS into SAPGUI scripting → SAP user compromise",
		"Kernel Parameter Injection": "Modify SAP profile via rsadmin → kernel RCE",
		"SMLG Table Manipulation":   "Logon group manipulation → traffic redirection",
		"SE93 Transaction Spoof":    "Create fake transaction with malicious code",
		"SM30 Table Bypass":         "Direct table modification via SM30 for privilege escalation",
		"ABAP Heap Overflow":        "Overflow ABAP memory → execute OS commands",
	}
}

func (s *SAPScanner) PortScanChecklist() string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("\n  %sSAP Port Scan Checklist%s\n", Bold+Cyan, Reset))
	b.WriteString(fmt.Sprintf("  %s\n", strings.Repeat("═", 55)))
	for _, comp := range s.components {
		b.WriteString(fmt.Sprintf("  %s%-30s%s (%s)\n", Cyan, comp.Name, Reset, comp.Service))
		portStr := ""
		for _, p := range comp.Ports {
			portStr += fmt.Sprintf("%d, ", p)
		}
		b.WriteString(fmt.Sprintf("    Ports: %s%-15s%s Proto: %s%s%s Creds: %t\n",
			Yellow, portStr[:len(portStr)-2], Reset,
			BrightBlack, comp.Protocol, Reset, comp.DefaultCreds))
	}
	return b.String()
}

func PrintSAPStatus() {
	fmt.Printf("\n  %sSAP/R3 Security Assessment%s\n", Bold+Cyan, Reset)
	fmt.Printf("  %s\n", strings.Repeat("═", 55))
	fmt.Printf("  Components:        %d (NetWeaver, HANA, S/4HANA, SOLMAN, BO, PI, Portal...)\n", len(GlobalSAP.components))
	fmt.Printf("  Known Vulns:       %d (Critical: %d)\n",
		len(GlobalSAP.vulns), len(GlobalSAP.GetCriticalVulns()))
	fmt.Printf("  Attack Vectors:    %d (Router piercing, RFC injection, ST-PI...)\n", len(GlobalSAP.GetAttackVectors()))
	fmt.Printf("  Top Vulns:\n")
	for _, v := range GlobalSAP.GetCriticalVulns()[:4] {
		fmt.Printf("    \033[31m%s\033[0m  CVSS %.1f - %s\n", v.ID, v.CVSS, v.Name)
	}
	fmt.Println()
}
