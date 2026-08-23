package core_test

import (
	"os"
	"strings"
	"testing"

	"alfannan/core"
)

func TestBankingVulnDBCount(t *testing.T) {
	count := core.GetBankingVulnerabilityCount()
	if count != 21 {
		t.Fatalf("expected 21 vulns, got %d", count)
	}
}

func TestBankingVulnsBySystem(t *testing.T) {
	results := core.GetBankingVulnsBySystem("Oracle")
	if len(results) == 0 {
		t.Fatal("expected Oracle vulns")
	}
	for _, v := range results {
		if v.SystemType != "Oracle" {
			t.Fatalf("expected Oracle, got %s", v.SystemType)
		}
	}
}

func TestBankingVulnsBySeverity(t *testing.T) {
	results := core.GetBankingVulnsBySeverity("Critical")
	if len(results) == 0 {
		t.Fatal("expected Critical vulns")
	}
	for _, v := range results {
		if v.Severity != "Critical" {
			t.Fatalf("expected Critical, got %s", v.Severity)
		}
	}
}

func TestBankingVulnByID(t *testing.T) {
	v := core.GetBankingVulnByID("BANK-001")
	if v == nil {
		t.Fatal("expected BANK-001 to exist")
	}
	if v.Name != "Oracle DBMS TNS Listener Poisoning" {
		t.Fatalf("unexpected name: %s", v.Name)
	}

	v = core.GetBankingVulnByID("BANK-999")
	if v != nil {
		t.Fatal("expected BANK-999 to be nil")
	}
}

func TestSearchBankingVulns(t *testing.T) {
	results := core.SearchBankingVulns("Oracle")
	if len(results) == 0 {
		t.Fatal("expected results for 'Oracle'")
	}

	results = core.SearchBankingVulns("HSM")
	if len(results) == 0 {
		t.Fatal("expected results for 'HSM'")
	}

	results = core.SearchBankingVulns("NonexistentXYZ")
	if len(results) != 0 {
		t.Fatal("expected no results")
	}
}

func TestSearchBankingVulnsCaseInsensitive(t *testing.T) {
	results := core.SearchBankingVulns("oracle")
	if len(results) == 0 {
		t.Fatal("expected case-insensitive results for 'oracle'")
	}

	results = core.SearchBankingVulns("ORACLE")
	if len(results) == 0 {
		t.Fatal("expected case-insensitive results for 'ORACLE'")
	}
}

func TestBankingVulnDBStats(t *testing.T) {
	core.PrintBankingVulnDBStats()
}

func TestSIEMNewExporter(t *testing.T) {
	exporter := core.NewSIEMExporter("/tmp", core.SIEMSplunk)
	if exporter == nil {
		t.Fatal("expected exporter to be non-nil")
	}
	if len(exporter.Events) != 0 {
		t.Fatalf("expected 0 events, got %d", len(exporter.Events))
	}
}

func TestSIEMAddVuln(t *testing.T) {
	exporter := core.NewSIEMExporter("/tmp", core.SIEMSplunk)
	exporter.AddVulnerability("10.0.0.1", "10.0.0.2", 443, "Critical", "SQLI", "SQL Injection", "Fix input validation", "CVE-2024-0001")

	if len(exporter.Events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(exporter.Events))
	}
	ev := exporter.Events[0]
	if ev.Severity != "Critical" {
		t.Fatalf("expected Critical, got %s", ev.Severity)
	}
	if ev.VulnID != "SQLI" {
		t.Fatalf("expected SQLI, got %s", ev.VulnID)
	}
	if ev.TargetPort != 443 {
		t.Fatalf("expected port 443, got %d", ev.TargetPort)
	}
}

func TestSIEMAddOpenPort(t *testing.T) {
	exporter := core.NewSIEMExporter("/tmp", core.SIEMSplunk)
	exporter.AddOpenPort("10.0.0.1", "10.0.0.2", 8080, "http")

	if len(exporter.Events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(exporter.Events))
	}
	ev := exporter.Events[0]
	if ev.EventType != "open_port" {
		t.Fatalf("expected open_port, got %s", ev.EventType)
	}
	if ev.TargetPort != 8080 {
		t.Fatalf("expected port 8080, got %d", ev.TargetPort)
	}
}

func TestSIEMExportSplunk(t *testing.T) {
	exporter := core.NewSIEMExporter("/tmp", core.SIEMSplunk)
	exporter.AddVulnerability("10.0.0.1", "10.0.0.2", 443, "High", "XSS", "Cross-site scripting", "Sanitize input", "")

	tmpDir := t.TempDir()
	exporter.OutputDir = tmpDir
	path, err := exporter.Export()
	if err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	if !strings.Contains(content, "XSS") {
		t.Fatal("expected JSON output to contain XSS")
	}
	if !strings.Contains(content, "10.0.0.2") {
		t.Fatal("expected JSON output to contain target IP")
	}
}

func TestSIEMExportQRadar(t *testing.T) {
	exporter := core.NewSIEMExporter("/tmp", core.SIEMQRadar)
	exporter.AddVulnerability("10.0.0.1", "10.0.0.2", 443, "Medium", "WEAK_SSL", "Weak SSL cipher", "Upgrade TLS", "")

	tmpDir := t.TempDir()
	exporter.OutputDir = tmpDir
	path, err := exporter.Export()
	if err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	if !strings.Contains(content, "LEEF:2.0") {
		t.Fatal("expected LEEF header")
	}
	if !strings.Contains(content, "WEAK_SSL") {
		t.Fatal("expected LEEF to contain vuln name")
	}
}

func TestSIEMExportSentinel(t *testing.T) {
	exporter := core.NewSIEMExporter("/tmp", core.SIEMSentinel)
	exporter.AddVulnerability("10.0.0.1", "10.0.0.2", 443, "Critical", "RCE", "Remote code execution", "Patch system", "")

	tmpDir := t.TempDir()
	exporter.OutputDir = tmpDir
	path, err := exporter.Export()
	if err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	if !strings.Contains(content, "SecurityAlert") {
		t.Fatal("expected Sentinel SecurityAlert type")
	}
	if !strings.Contains(content, "RCE") {
		t.Fatal("expected Sentinel output to contain RCE")
	}
}

func TestSIEMExportCEF(t *testing.T) {
	exporter := core.NewSIEMExporter("/tmp", core.SIEMCEF)
	exporter.AddVulnerability("10.0.0.1", "10.0.0.2", 443, "High", "PORT_SCAN", "Open port detected", "Close unused ports", "")

	tmpDir := t.TempDir()
	exporter.OutputDir = tmpDir
	path, err := exporter.Export()
	if err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	if !strings.Contains(content, "CEF:0") {
		t.Fatal("expected CEF header")
	}
	if !strings.Contains(content, "PORT_SCAN") {
		t.Fatal("expected CEF to contain event name")
	}
}

func TestSIEMExportJSON(t *testing.T) {
	exporter := core.NewSIEMExporter("/tmp", core.SIEMJSON)
	exporter.AddVulnerability("10.0.0.1", "10.0.0.2", 443, "Low", "INFO", "Informational finding", "", "")

	tmpDir := t.TempDir()
	exporter.OutputDir = tmpDir
	path, err := exporter.Export()
	if err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	if !strings.Contains(content, "10.0.0.2") {
		t.Fatal("expected JSON output to contain target")
	}
}

func TestSIEMExportSyslog(t *testing.T) {
	exporter := core.NewSIEMExporter("/tmp", core.SIEMSyslog)
	exporter.AddVulnerability("10.0.0.1", "10.0.0.2", 443, "Critical", "RCE", "Remote code execution", "Patch", "")

	tmpDir := t.TempDir()
	exporter.OutputDir = tmpDir
	path, err := exporter.Export()
	if err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	if !strings.Contains(content, "Al-Fannan") {
		t.Fatal("expected syslog output to contain Al-Fannan")
	}
}

func TestSIEMExportToSIEM(t *testing.T) {
	tmpDir := t.TempDir()

	events := []core.SIEMExportEvent{
		{EventType: "vulnerability_found", TargetIP: "10.0.0.2", VulnName: "Test", Severity: "High"},
	}

	path, err := core.ExportToSIEM(events, tmpDir, core.SIEMJSON)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := os.Stat(path); os.IsNotExist(err) {
		t.Fatal("expected exported file to exist")
	}
}

func TestSIEMExportFormatError(t *testing.T) {
	exporter := core.NewSIEMExporter("/tmp", "unsupported")
	exporter.AddVulnerability("10.0.0.1", "10.0.0.2", 80, "Low", "T", "test", "", "")
	_, err := exporter.Export()
	if err == nil {
		t.Fatal("expected error for unsupported format")
	}
}

func TestEscapeLEEF(t *testing.T) {
	input := "a|b\\c\nd"
	expected := "a\\|b\\\\c\\nd"
	result := core.EscapeLEEF(input)
	if result != expected {
		t.Fatalf("expected %q, got %q", expected, result)
	}
}

func TestEscapeCEF(t *testing.T) {
	input := "a=b\\c\nd"
	expected := "a\\=b\\\\c\\nd"
	result := core.EscapeCEF(input)
	if result != expected {
		t.Fatalf("expected %q, got %q", expected, result)
	}
}

func TestBankingVulnAllFields(t *testing.T) {
	for _, v := range core.BankingVulnDB {
		if v.ID == "" {
			t.Fatal("found vuln with empty ID")
		}
		if v.Name == "" {
			t.Fatalf("vuln %s has empty Name", v.ID)
		}
		if v.Severity == "" {
			t.Fatalf("vuln %s has empty Severity", v.ID)
		}
		if v.Category == "" {
			t.Fatalf("vuln %s has empty Category", v.ID)
		}
		if v.SystemType == "" {
			t.Fatalf("vuln %s has empty SystemType", v.ID)
		}
		if v.Description == "" {
			t.Fatalf("vuln %s has empty Description", v.ID)
		}
		if v.Impact == "" {
			t.Fatalf("vuln %s has empty Impact", v.ID)
		}
		if v.Detection == "" {
			t.Fatalf("vuln %s has empty Detection", v.ID)
		}
		if v.Remediation == "" {
			t.Fatalf("vuln %s has empty Remediation", v.ID)
		}
	}
}

func TestBankingVulnByIDEdgeCases(t *testing.T) {
	v := core.GetBankingVulnByID("BANK-001")
	if v.CVSS != 9.8 {
		t.Fatalf("expected CVSS 9.8, got %f", v.CVSS)
	}
	if v.CVE != "CVE-2020-2913" {
		t.Fatalf("expected CVE-2020-2913, got %s", v.CVE)
	}
}

func TestSIEMExporterMultipleEvents(t *testing.T) {
	exporter := core.NewSIEMExporter("", core.SIEMJSON)
	exporter.AddVulnerability("10.0.0.1", "10.0.0.2", 80, "High", "V1", "D1", "R1", "Ref1")
	exporter.AddVulnerability("10.0.0.1", "10.0.0.3", 443, "Critical", "V2", "D2", "R2", "Ref2")
	exporter.AddOpenPort("10.0.0.1", "10.0.0.4", 22, "ssh")

	if len(exporter.Events) != 3 {
		t.Fatalf("expected 3 events, got %d", len(exporter.Events))
	}

	tmpDir := t.TempDir()
	exporter.OutputDir = tmpDir
	path, err := exporter.Export()
	if err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	if !strings.Contains(content, "V1") || !strings.Contains(content, "V2") {
		t.Fatal("expected output to contain all vulns")
	}
}
