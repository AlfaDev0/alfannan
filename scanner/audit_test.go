package scanner

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAuditEnableDisable(t *testing.T) {
	outputDir := t.TempDir()
	EnableAudit(outputDir)

	if !IsAuditEnabled() {
		t.Error("expected audit to be enabled")
	}

	DisableAudit()
	if IsAuditEnabled() {
		t.Error("expected audit to be disabled")
	}
}

func TestAuditRecordRequest(t *testing.T) {
	outputDir := t.TempDir()
	EnableAudit(outputDir)
	defer DisableAudit()

	req, _ := http.NewRequest("GET", "https://example.com/test", nil)
	req.Header.Set("Authorization", "Bearer test123")

	resp := &http.Response{
		StatusCode: 200,
		Header:     make(http.Header),
	}
	resp.Header.Set("Content-Type", "application/json")

	RecordRequest("GET", "https://example.com/test", "sqli", req, resp, `{"status":"ok"}`, 50*time.Millisecond, "test")

	path := FlushAudit()
	if path == "" {
		t.Fatal("expected non-empty audit path")
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit file: %v", err)
	}

	content := string(data)
	if !strings.Contains(content, "example.com") {
		t.Errorf("expected example.com in audit, got: %s", content)
	}
	if !strings.Contains(content, "Bearer test123") {
		t.Errorf("expected auth header in audit, got: %s", content)
	}
	if !strings.Contains(content, "sqli") {
		t.Errorf("expected sqli module tag, got: %s", content)
	}
	if !strings.Contains(content, "total_requests") {
		t.Errorf("expected total_requests in summary, got: %s", content)
	}
}

func TestAuditEmptyFlush(t *testing.T) {
	outputDir := t.TempDir()
	EnableAudit(outputDir)
	// clear entries by disabling + re-enabling
	DisableAudit()
	path := FlushAudit()
	if path != "" {
		t.Errorf("expected empty path when no entries, got: %s", path)
	}
}

func TestAuditDirectoryCreation(t *testing.T) {
	outputDir := filepath.Join(t.TempDir(), "nested", "path")
	EnableAudit(outputDir)

	auditDir := filepath.Join(outputDir, "audit")
	if _, err := os.Stat(auditDir); os.IsNotExist(err) {
		t.Error("expected audit directory to be created")
	}

	DisableAudit()
}
