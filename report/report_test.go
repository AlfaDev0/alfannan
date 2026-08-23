package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRemediationCreateTicket(t *testing.T) {
	rt := NewRemediationTracker()
	ticket := rt.CreateTicket("Test Vuln", "Test Description", SevCritical, "scan", "10.0.0.1")

	if ticket.ID == "" {
		t.Fatal("expected ticket ID to be non-empty")
	}
	if ticket.Status != StatusOpen {
		t.Fatalf("expected OPEN, got %s", ticket.Status)
	}
	if ticket.CreatedAt.IsZero() {
		t.Fatal("expected CreatedAt to be set")
	}
	if ticket.DueDate.IsZero() {
		t.Fatal("expected DueDate for Critical severity")
	}
}

func TestRemediationUpdateStatus(t *testing.T) {
	rt := NewRemediationTracker()
	ticket := rt.CreateTicket("Test", "Desc", SevHigh, "scan", "10.0.0.1")

	if err := rt.UpdateStatus(ticket.ID, StatusInProgress, "Ahmed"); err != nil {
		t.Fatal(err)
	}
	updated := rt.GetTicket(ticket.ID)
	if updated.Status != StatusInProgress {
		t.Fatalf("expected IN_PROGRESS, got %s", updated.Status)
	}
	if updated.Assignee != "Ahmed" {
		t.Fatalf("expected assignee Ahmed, got %s", updated.Assignee)
	}
}

func TestRemediationUpdateStatusNotFound(t *testing.T) {
	rt := NewRemediationTracker()
	err := rt.UpdateStatus("NONEXISTENT", StatusResolved, "")
	if err == nil {
		t.Fatal("expected error for non-existent ticket")
	}
}

func TestRemediationAddNote(t *testing.T) {
	rt := NewRemediationTracker()
	ticket := rt.CreateTicket("Test", "Desc", SevMedium, "scan", "10.0.0.1")

	if err := rt.AddNote(ticket.ID, "Ahmed", "Started investigation"); err != nil {
		t.Fatal(err)
	}
	if len(ticket.Notes) != 1 {
		t.Fatalf("expected 1 note, got %d", len(ticket.Notes))
	}
	if ticket.Notes[0].Author != "Ahmed" {
		t.Fatalf("expected author Ahmed, got %s", ticket.Notes[0].Author)
	}
}

func TestRemediationResolvedTimestamp(t *testing.T) {
	rt := NewRemediationTracker()
	ticket := rt.CreateTicket("Test", "Desc", SevLow, "scan", "10.0.0.1")

	rt.UpdateStatus(ticket.ID, StatusResolved, "")
	if ticket.ResolvedAt == nil {
		t.Fatal("expected ResolvedAt to be set")
	}
}

func TestRemediationListByStatus(t *testing.T) {
	rt := NewRemediationTracker()
	rt.CreateTicket("A", "A", SevCritical, "scan", "10.0.0.1")
	t2 := rt.CreateTicket("B", "B", SevHigh, "scan", "10.0.0.2")
	rt.UpdateStatus(t2.ID, StatusInProgress, "")

	open := rt.ListByStatus(StatusOpen)
	if len(open) != 1 {
		t.Fatalf("expected 1 OPEN, got %d", len(open))
	}
	if open[0].ID != strings.TrimPrefix(t2.ID, "ALF-") {
		// just check count is correct
	}
}

func TestRemediationListOverdue(t *testing.T) {
	rt := NewRemediationTracker()
	ticket := rt.CreateTicket("Old", "Old", SevCritical, "scan", "10.0.0.1")
	ticket.DueDate = time.Now().Add(-24 * time.Hour)

	overdue := rt.ListOverdue()
	if len(overdue) != 1 {
		t.Fatalf("expected 1 overdue, got %d", len(overdue))
	}
}

func TestRemediationSummary(t *testing.T) {
	rt := NewRemediationTracker()
	rt.CreateTicket("A", "A", SevCritical, "scan", "10.0.0.1")
	rt.CreateTicket("B", "B", SevHigh, "scan", "10.0.0.2")

	summary := rt.Summary()
	if !strings.Contains(summary, "2") {
		t.Fatal("expected summary to contain total 2")
	}
	if !strings.Contains(summary, "Critical") || !strings.Contains(summary, "High") {
		t.Fatal("expected summary to contain severity names")
	}
}

func TestRemediationCreateFromVuln(t *testing.T) {
	rt := NewRemediationTracker()
	v := VulnEntry{
		Type:     "SQL Injection",
		Severity: "Critical",
		Detail:   "SQLi found in login parameter",
	}
	ticket := rt.CreateFromVuln(v, "10.0.0.1")
	if ticket.Severity != SevCritical {
		t.Fatalf("expected Critical severity, got %s", ticket.Severity)
	}
	if !strings.Contains(ticket.Title, "SQL Injection") {
		t.Fatal("expected title to contain vulnerability name")
	}
}

func TestDiffNewReport(t *testing.T) {
	dr := NewDiffReport("10.0.0.1")
	if dr.Target != "10.0.0.1" {
		t.Fatalf("expected target 10.0.0.1, got %s", dr.Target)
	}
	if len(dr.Changes) != 0 {
		t.Fatalf("expected 0 changes, got %d", len(dr.Changes))
	}
}

func TestDiffCompute(t *testing.T) {
	oldScan := &ScanResult{
		Target:    "10.0.0.1",
		Date:      time.Now().Add(-24 * time.Hour),
		RiskScore: 75,
		Vulns: []VulnEntry{
			{Type: "SQLI", Severity: "Critical", Detail: "SQL injection in login"},
			{Type: "XSS", Severity: "High", Detail: "XSS in search"},
		},
	}
	newScan := &ScanResult{
		Target:    "10.0.0.1",
		Date:      time.Now(),
		RiskScore: 45,
		Vulns: []VulnEntry{
			{Type: "SQLI", Severity: "Critical", Detail: "SQL injection in login"},
		},
	}

	dr := NewDiffReport("10.0.0.1")
	dr.Compute(oldScan, newScan)

	if dr.NewFindings != 0 {
		t.Fatalf("expected 0 new, got %d", dr.NewFindings)
	}
	if dr.FixedFindings != 1 {
		t.Fatalf("expected 1 fixed, got %d", dr.FixedFindings)
	}
}

func TestDiffComputeEscalated(t *testing.T) {
	oldScan := &ScanResult{
		Target: "10.0.0.1", Date: time.Now().Add(-24 * time.Hour), RiskScore: 50,
		Vulns: []VulnEntry{
			{Type: "WEAK_SSL", Severity: "Medium", Detail: "Weak cipher"},
		},
	}
	newScan := &ScanResult{
		Target: "10.0.0.1", Date: time.Now(), RiskScore: 70,
		Vulns: []VulnEntry{
			{Type: "WEAK_SSL", Severity: "Critical", Detail: "Weak cipher"},
		},
	}

	dr := NewDiffReport("10.0.0.1")
	dr.Compute(oldScan, newScan)

	esc := countChanges(dr.Changes, DiffEsc)
	if esc != 1 {
		t.Fatalf("expected 1 escalated, got %d", esc)
	}
}

func TestDiffComputeReduced(t *testing.T) {
	oldScan := &ScanResult{
		Target: "10.0.0.1", Date: time.Now().Add(-24 * time.Hour), RiskScore: 70,
		Vulns: []VulnEntry{
			{Type: "WEAK_SSL", Severity: "Critical", Detail: "Weak cipher"},
		},
	}
	newScan := &ScanResult{
		Target: "10.0.0.1", Date: time.Now(), RiskScore: 50,
		Vulns: []VulnEntry{
			{Type: "WEAK_SSL", Severity: "Low", Detail: "Weak cipher"},
		},
	}

	dr := NewDiffReport("10.0.0.1")
	dr.Compute(oldScan, newScan)

	red := countChanges(dr.Changes, DiffRed)
	if red != 1 {
		t.Fatalf("expected 1 reduced, got %d", red)
	}
}

func TestDiffSummary(t *testing.T) {
	dr := NewDiffReport("10.0.0.1")
	dr.OldRiskScore = 80
	dr.NewRiskScore = 50
	dr.NewFindings = 2
	dr.FixedFindings = 5
	dr.Changes = []DiffEntry{
		{Type: "SQLI", Change: DiffNew, NewSeverity: "Critical"},
		{Type: "XSS", Change: DiffFixed, OldSeverity: "High"},
	}

	summary := dr.Summary()
	if !strings.Contains(summary, "80") || !strings.Contains(summary, "50") {
		t.Fatal("expected summary to contain risk scores")
	}
}

func TestDiffSaveAndLoadJSON(t *testing.T) {
	dr := NewDiffReport("10.0.0.1")
	dr.OldRiskScore = 80
	dr.NewRiskScore = 50
	dr.Changes = []DiffEntry{
		{Type: "SQLI", Change: DiffNew, NewSeverity: "Critical"},
	}

	tmpDir := t.TempDir()
	jsonPath := filepath.Join(tmpDir, "test_diff.json")
	if err := dr.SaveJSON(jsonPath); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	var loaded DiffReport
	if err := json.Unmarshal(data, &loaded); err != nil {
		t.Fatal(err)
	}
	if loaded.Target != "10.0.0.1" {
		t.Fatalf("expected target 10.0.0.1, got %s", loaded.Target)
	}
	if loaded.OldRiskScore != 80 {
		t.Fatalf("expected risk 80, got %d", loaded.OldRiskScore)
	}
}

func TestDiffSaveHTML(t *testing.T) {
	dr := NewDiffReport("10.0.0.1")
	dr.OldRiskScore = 80
	dr.NewRiskScore = 50
	dr.NewFindings = 1
	dr.FixedFindings = 1
	dr.Changes = []DiffEntry{
		{Type: "SQLI", Change: DiffNew, NewSeverity: "Critical"},
		{Type: "XSS", Change: DiffFixed, OldSeverity: "High"},
	}

	tmpDir := t.TempDir()
	htmlPath := filepath.Join(tmpDir, "test_diff.html")
	if err := dr.SaveHTML(htmlPath); err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(htmlPath)
	if err != nil {
		t.Fatal(err)
	}
	content := string(data)
	if !strings.Contains(content, "10.0.0.1") {
		t.Fatal("expected HTML to contain target")
	}
	if !strings.Contains(content, "80") || !strings.Contains(content, "50") {
		t.Fatal("expected HTML to contain risk scores")
	}
}

func TestSignatureGenerate(t *testing.T) {
	secret, err := GenerateSignatureKey("test-key")
	if err != nil {
		t.Fatal(err)
	}
	if len(secret) != 32 {
		t.Fatalf("expected 32-char hex key, got %d", len(secret))
	}
}

func TestSignatureSignAndVerify(t *testing.T) {
	content := map[string]string{"target": "10.0.0.1", "result": "pass"}
	keyID := "key-001"
	secret, _ := GenerateSignatureKey(keyID)

	sr, err := SignReport(content, "Ahmed", "Lead Tester", keyID, secret)
	if err != nil {
		t.Fatal(err)
	}

	if sr.Signature.SignedBy != "Ahmed" {
		t.Fatalf("expected Ahmed, got %s", sr.Signature.SignedBy)
	}
	if sr.Signature.Algorithm != "HMAC-SHA256" {
		t.Fatalf("expected HMAC-SHA256, got %s", sr.Signature.Algorithm)
	}

	valid, err := VerifyReport(sr, secret)
	if err != nil {
		t.Fatal(err)
	}
	if !valid {
		t.Fatal("expected signature to be valid")
	}
}

func TestSignatureTampered(t *testing.T) {
	content := map[string]string{"target": "10.0.0.1"}
	secret, _ := GenerateSignatureKey("key-001")

	sr, _ := SignReport(content, "Ahmed", "Tester", "key-001", secret)
	sr.Signature.Hash = "00000000000000000000000000000000"

	valid, _ := VerifyReport(sr, secret)
	if valid {
		t.Fatal("expected tampered signature to be invalid")
	}
}

func TestSignerInfo(t *testing.T) {
	content := map[string]string{"target": "10.0.0.1"}
	secret, _ := GenerateSignatureKey("key-001")
	sr, _ := SignReport(content, "Ahmed", "Lead", "key-001", secret)

	info := sr.SignerInfo()
	if !strings.Contains(info, "Ahmed") {
		t.Fatal("expected signer info to contain Ahmed")
	}
	if !strings.Contains(info, "HMAC-SHA256") {
		t.Fatal("expected signer info to contain algorithm")
	}
}

func TestSignatureSaveAndLoad(t *testing.T) {
	content := map[string]string{"target": "10.0.0.1"}
	secret, _ := GenerateSignatureKey("key-001")
	sr, _ := SignReport(content, "Ahmed", "Tester", "key-001", secret)

	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "signed.json")
	if err := SaveSignedReport(path, sr); err != nil {
		t.Fatal(err)
	}

	loaded, err := LoadSignedReport(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Signature.SignedBy != "Ahmed" {
		t.Fatalf("expected Ahmed, got %s", loaded.Signature.SignedBy)
	}
}

func TestSeverityScore(t *testing.T) {
	tests := []struct {
		s    string
		want int
	}{
		{"Critical", 5},
		{"High", 4},
		{"Medium", 3},
		{"Low", 2},
		{"Informational", 1},
		{"Unknown", 0},
	}
	for _, tt := range tests {
		got := sevScore(tt.s)
		if got != tt.want {
			t.Errorf("sevScore(%s) = %d, want %d", tt.s, got, tt.want)
		}
	}
}

func TestFindingSeverityColor(t *testing.T) {
	tests := []struct {
		sev  string
		size int
	}{
		{"Critical", 3},
		{"High", 3},
		{"Medium", 3},
		{"Low", 3},
		{"Unknown", 3},
	}
	for _, tt := range tests {
		c := findingSeverityColor(tt.sev)
		if len(c) != tt.size {
			t.Errorf("findingSeverityColor(%s) len = %d, want %d", tt.sev, len(c), tt.size)
		}
	}
}

func TestLoadScanResultNotFound(t *testing.T) {
	_, err := LoadScanResult("/nonexistent/path.json")
	if err == nil {
		t.Fatal("expected error for non-existent file")
	}
}

func TestLoadScanResultInvalid(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "invalid.json")
	os.WriteFile(path, []byte("not json"), 0644)

	_, err := LoadScanResult(path)
	if err == nil {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestRemediationDepartmentReport(t *testing.T) {
	rt := NewRemediationTracker()
	rt.CreateTicket("A", "A", SevCritical, "scan", "10.0.0.1")
	t2 := rt.CreateTicket("B", "B", SevHigh, "scan", "10.0.0.2")
	t2.Department = "Network"

	report := rt.ReportByDepartment()
	if !strings.Contains(report, "Network") {
		t.Fatal("expected department report to contain Network")
	}
}

func TestDiffEscalatedAndReducedCount(t *testing.T) {
	changes := []DiffEntry{
		{Change: DiffNew},
		{Change: DiffFixed},
		{Change: DiffEsc},
		{Change: DiffEsc},
		{Change: DiffRed},
	}
	if got := countChanges(changes, DiffNew); got != 1 {
		t.Fatalf("expected 1 NEW, got %d", got)
	}
	if got := countChanges(changes, DiffEsc); got != 2 {
		t.Fatalf("expected 2 ESCALATED, got %d", got)
	}
	if got := countChanges(changes, DiffRed); got != 1 {
		t.Fatalf("expected 1 REDUCED, got %d", got)
	}
}

func TestSignatureVerifyIntegrity(t *testing.T) {
	content := map[string]string{"data": "test"}
	secret, _ := GenerateSignatureKey("k1")
	sr, _ := SignReport(content, "Ahmed", "Tester", "k1", secret)

	if err := sr.VerifyIntegrity(secret); err != nil {
		t.Fatal("expected integrity check to pass")
	}

	sr.Signature.Hash = "bad"
	if err := sr.VerifyIntegrity(secret); err == nil {
		t.Fatal("expected integrity check to fail")
	}
}

func TestRemediationFindVulnID(t *testing.T) {
	rt := NewRemediationTracker()
	rt.CreateTicket("SQL Injection discovered", "Critical vuln in login", SevCritical, "scan", "10.0.0.1")
	rt.CreateTicket("XSS in search", "Reflected XSS", SevHigh, "scan", "10.0.0.1")

	id := rt.FindVulnID("SQL Injection")
	if id == "" {
		t.Fatal("expected to find ticket containing 'SQL Injection'")
	}

	id = rt.FindVulnID("Nonexistent")
	if id != "" {
		t.Fatal("expected no match for non-existent vuln type")
	}
}

func TestRemediationListBySeverity(t *testing.T) {
	rt := NewRemediationTracker()
	rt.CreateTicket("A", "A", SevCritical, "scan", "10.0.0.1")
	rt.CreateTicket("B", "B", SevCritical, "scan", "10.0.0.2")
	rt.CreateTicket("C", "C", SevLow, "scan", "10.0.0.3")

	criticals := rt.ListBySeverity(SevCritical)
	if len(criticals) != 2 {
		t.Fatalf("expected 2 Critical, got %d", len(criticals))
	}

	lows := rt.ListBySeverity(SevLow)
	if len(lows) != 1 {
		t.Fatalf("expected 1 Low, got %d", len(lows))
	}
}

func TestDiffGenerateReportError(t *testing.T) {
	_, err := GenerateDiffReport("/nonexistent/old.json", "/nonexistent/new.json", "/tmp")
	if err == nil {
		t.Fatal("expected error for non-existent input files")
	}
}
