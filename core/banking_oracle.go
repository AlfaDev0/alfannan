package core

import (
	"fmt"
	"strings"
)

type OracleComponent struct {
	Name        string   `json:"name"`
	Service     string   `json:"service"`
	Ports       []int    `json:"ports"`
	DefaultCreds map[string]string `json:"default_creds"`
}

type OracleVuln struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Severity    string  `json:"severity"`
	CVSS        float64 `json:"cvss"`
	Component   string  `json:"component"`
	PatchNumber string  `json:"patch_number"`
}

type OracleScanner struct {
	components []OracleComponent
	vulns      []OracleVuln
}

var GlobalOracle *OracleScanner

func init() {
	GlobalOracle = &OracleScanner{
		components: []OracleComponent{
			{Name: "Oracle Database EE", Service: "TNS Listener", Ports: []int{1521, 1522, 1526, 2483, 2484},
				DefaultCreds: map[string]string{"SYS": "change_on_install", "SYSTEM": "manager", "DBSNMP": "dbsnmp", "OUTLN": "outln"}},
			{Name: "Oracle RAC/ASM", Service: "CSSD/ASM", Ports: []int{1521, 6020, 6021},
				DefaultCreds: map[string]string{"ORACLE": "oracle", "ASMSNMP": "asmsnmp"}},
			{Name: "Oracle DataGuard", Service: "DG Broker", Ports: []int{1521},
				DefaultCreds: map[string]string{}},
			{Name: "Oracle GoldenGate", Service: "GGSCI/MGR", Ports: []int{7809, 7810, 7811},
				DefaultCreds: map[string]string{"OGGADMIN": "oggadmin"}},
			{Name: "Oracle E-Business Suite", Service: "EBS Apps", Ports: []int{8000, 8010, 8020, 8030, 7001, 7002},
				DefaultCreds: map[string]string{"APPLSYS": "apps", "SYSTEM": "manager", "GUEST": "guest"}},
			{Name: "Oracle PeopleSoft", Service: "PSFT", Ports: []int{8000, 8443, 9000},
				DefaultCreds: map[string]string{"PS": "psft", "VP1": "vp1"}},
			{Name: "Oracle Siebel CRM", Service: "Siebel GW", Ports: []int{2320, 2321, 8080, 443},
				DefaultCreds: map[string]string{"SADMIN": "sadmin"}},
			{Name: "Oracle JD Edwards", Service: "JDE", Ports: []int{6015, 6016, 6017, 8989, 8990},
				DefaultCreds: map[string]string{"JDE": "jde", "DEMO": "demo"}},
			{Name: "Oracle WebLogic", Service: "WLS Admin", Ports: []int{7001, 7002, 7011, 7012},
				DefaultCreds: map[string]string{"weblogic": "welcome1", "system": "system"}},
			{Name: "Oracle HTTP Server", Service: "OHS", Ports: []int{7777, 7778, 7877, 7878},
				DefaultCreds: map[string]string{}},
			{Name: "Oracle Enterprise Manager", Service: "OEM GC", Ports: []int{4903, 4904, 7799, 7800},
				DefaultCreds: map[string]string{"sysman": "oem_temp"}},
			{Name: "Oracle ZFS Storage", Service: "ZFS/HTTP", Ports: []int{215, 443},
				DefaultCreds: map[string]string{"root": "root", "admin": "admin"}},
		},
		vulns: []OracleVuln{
			{ID: "ORA-001", Name: "TNS Listener Poisoning (CVE-2012-1675)", Severity: "CRITICAL", CVSS: 9.0, Component: "Database EE", PatchNumber: "CPUApr2012"},
			{ID: "ORA-002", Name: "DBMS_METADATA RFU", Severity: "HIGH", CVSS: 7.5, Component: "Database EE", PatchNumber: "CPUJul2023"},
			{ID: "ORA-003", Name: "WebLogic RCE via T3 (CVE-2020-14825)", Severity: "CRITICAL", CVSS: 9.8, Component: "WebLogic", PatchNumber: "CPUOct2020"},
			{ID: "ORA-004", Name: "WebLogic IIOP Deserialization", Severity: "CRITICAL", CVSS: 9.8, Component: "WebLogic", PatchNumber: "CPUJan2024"},
			{ID: "ORA-005", Name: "EBS SQL Injection in FNDCPGGE", Severity: "CRITICAL", CVSS: 9.1, Component: "E-Business Suite", PatchNumber: "CPUOct2023"},
			{ID: "ORA-006", Name: "Oracle DB TNS Auth Bypass (CVE-2023-22053)", Severity: "CRITICAL", CVSS: 9.0, Component: "Database EE", PatchNumber: "CPUJul2023"},
			{ID: "ORA-007", Name: "XML DB RCE (CVE-2023-22065)", Severity: "HIGH", CVSS: 8.0, Component: "Database EE", PatchNumber: "CPUOct2023"},
			{ID: "ORA-008", Name: "PeopleSoft PeopleTools RCE", Severity: "CRITICAL", CVSS: 9.0, Component: "PeopleSoft", PatchNumber: "CPUJan2024"},
			{ID: "ORA-009", Name: "Siebel CRM Open Redirect", Severity: "MEDIUM", CVSS: 5.5, Component: "Siebel CRM", PatchNumber: "CPUApr2023"},
			{ID: "ORA-010", Name: "GoldenGate Manager RCE (CVE-2023-22099)", Severity: "HIGH", CVSS: 8.5, Component: "GoldenGate", PatchNumber: "CPUOct2023"},
			{ID: "ORA-011", Name: "EM Agent Privilege Escalation", Severity: "HIGH", CVSS: 7.5, Component: "Enterprise Manager", PatchNumber: "CPUJul2023"},
			{ID: "ORA-012", Name: "JD Edwards AS RCE", Severity: "HIGH", CVSS: 8.0, Component: "JD Edwards", PatchNumber: "CPUOct2023"},
			{ID: "ORA-013", Name: "Oracle DB Privilege Escalation via CREATE ANY", Severity: "HIGH", CVSS: 7.0, Component: "Database EE", PatchNumber: "N/A"},
			{ID: "ORA-014", Name: "OHS Heartbleed (CVE-2014-0160)", Severity: "HIGH", CVSS: 7.5, Component: "HTTP Server", PatchNumber: "Jan2015"},
			{ID: "ORA-015", Name: "TNS SID Brute Force", Severity: "HIGH", CVSS: 7.0, Component: "Database EE", PatchNumber: "N/A"},
			{ID: "ORA-016", Name: "Oracle RAC Interconnect Sniffing", Severity: "MEDIUM", CVSS: 6.0, Component: "RAC/ASM", PatchNumber: "N/A"},
			{ID: "ORA-017", Name: "ZFS Storage Appliance RCE", Severity: "CRITICAL", CVSS: 9.0, Component: "ZFS Storage", PatchNumber: "Patch147324"},
			{ID: "ORA-018", Name: "DataGuard Broker Command Injection", Severity: "HIGH", CVSS: 8.0, Component: "DataGuard", PatchNumber: "CPUJul2023"},
		},
	}
}

func (o *OracleScanner) GetComponents() []OracleComponent {
	return o.components
}

func (o *OracleScanner) GetVulns() []OracleVuln {
	return o.vulns
}

func (o *OracleScanner) GetAttackVectors() map[string]string {
	return map[string]string{
		"TNS Poisoning":      "Redirect DB connections via TNS poisoning → MITM all DB traffic",
		"ODCI Exploit":       "CREATE LIBRARY → OS command execution via external procedures",
		"SQL Injection":      "DBMS_METADATA RFU or FNDCPGGE → data exfiltration",
		"WebLogic T3/IIOP":   "Deserialization attack on WebLogic → full server compromise",
		"TNS SID Exploit":    "Brute force SID → gain SYS/SYSTEM access via known passwords",
		"ASM Privilege":      "ASMSNMP default password → full ASM disk group access",
		"GoldenGate Inject":  "OGGADMIN default → inject malicious trail file → DB corruption",
		"PeopleSoft PIA":     "PeopleTools PS_TOKEN → session hijacking of admin users",
		"Siebel GW Inject":   "Siebel gateway SQL injection → back-end DB compromise",
		"PL/SQL Gateway":     "Unauthenticated PL/SQL gateway → execute arbitrary SQL",
	}
}

func (o *OracleScanner) DefaultCredsMatrix() map[string]string {
	creds := make(map[string]string)
	for _, comp := range o.components {
		for user, pass := range comp.DefaultCreds {
			key := comp.Name + "/" + user
			creds[key] = pass
		}
	}
	return creds
}

func PrintOracleStatus() {
	fmt.Printf("\n  %sOracle Database Security%s\n", Bold+Cyan, Reset)
	fmt.Printf("  %s\n", strings.Repeat("═", 50))
	fmt.Printf("  Components:        %d (DB, WebLogic, EBS, PeopleSoft, Siebel, JDE...)\n", len(GlobalOracle.components))
	fmt.Printf("  Known Vulns:       %d (Critical: %d)\n",
		len(GlobalOracle.vulns), countOracleCritical(GlobalOracle.vulns))
	fmt.Printf("  Attack Vectors:    %d\n", len(GlobalOracle.GetAttackVectors()))
	fmt.Printf("  Default Creds:     %d known passwords\n", len(GlobalOracle.DefaultCredsMatrix()))
	fmt.Printf("  Top Vulns:\n")
	for _, v := range GlobalOracle.vulns {
		if v.Severity == "CRITICAL" {
			fmt.Printf("    \033[31m%s\033[0m  CVSS %.1f - %s\n", v.ID, v.CVSS, v.Name)
		}
	}
	fmt.Println()
}

func countOracleCritical(vulns []OracleVuln) int {
	count := 0
	for _, v := range vulns {
		if v.Severity == "CRITICAL" {
			count++
		}
	}
	return count
}
