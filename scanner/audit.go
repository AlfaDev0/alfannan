package scanner

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type AuditEntry struct {
	Timestamp   string            `json:"timestamp"`
	RequestID   int64             `json:"request_id"`
	Method      string            `json:"method"`
	URL         string            `json:"url"`
	ReqHeaders  map[string]string `json:"request_headers"`
	ReqBody     string            `json:"request_body,omitempty"`
	StatusCode  int               `json:"status_code"`
	RespHeaders map[string]string `json:"response_headers"`
	RespBody    string            `json:"response_body,omitempty"`
	RespSize    int               `json:"response_size"`
	DurationMs  int64             `json:"duration_ms"`
	Module      string            `json:"module"`
	Tags        []string          `json:"tags,omitempty"`
}

type AuditLog struct {
	mu       sync.Mutex
	entries  []AuditEntry
	seq      int64
	enabled  bool
	outputDir string
}

var GlobalAudit = &AuditLog{}

func EnableAudit(outputDir string) {
	GlobalAudit.mu.Lock()
	defer GlobalAudit.mu.Unlock()
	GlobalAudit.enabled = true
	GlobalAudit.outputDir = outputDir
	GlobalAudit.entries = nil
	GlobalAudit.seq = 0

	auditDir := filepath.Join(outputDir, "audit")
	os.MkdirAll(auditDir, 0755)
}

func DisableAudit() {
	GlobalAudit.mu.Lock()
	defer GlobalAudit.mu.Unlock()
	GlobalAudit.enabled = false
}

func IsAuditEnabled() bool {
	GlobalAudit.mu.Lock()
	defer GlobalAudit.mu.Unlock()
	return GlobalAudit.enabled
}

func RecordRequest(method, url, module string, req *http.Request, resp *http.Response, respBody string, duration time.Duration, tags ...string) {
	GlobalAudit.mu.Lock()
	enabled := GlobalAudit.enabled
	GlobalAudit.mu.Unlock()

	if !enabled {
		return
	}

	entry := AuditEntry{
		Timestamp:  time.Now().UTC().Format(time.RFC3339Nano),
		RequestID:  GlobalAudit.nextSeq(),
		Method:     method,
		URL:        url,
		Module:     module,
		StatusCode: 0,
		DurationMs: duration.Milliseconds(),
		Tags:       tags,
	}

	if req != nil {
		entry.ReqHeaders = flattenHeaders(req.Header)
		if req.Body != nil {
			buf := make([]byte, 4096)
			n, _ := req.Body.Read(buf)
			if n > 0 {
				entry.ReqBody = string(buf[:n])
			}
		}
	}

	if resp != nil {
		entry.StatusCode = resp.StatusCode
		entry.RespHeaders = flattenHeaders(resp.Header)
		entry.RespBody = respBody
		entry.RespSize = len(respBody)
	}

	GlobalAudit.mu.Lock()
	GlobalAudit.entries = append(GlobalAudit.entries, entry)
	GlobalAudit.mu.Unlock()
}

func (al *AuditLog) nextSeq() int64 {
	al.mu.Lock()
	defer al.mu.Unlock()
	al.seq++
	return al.seq
}

func FlushAudit() string {
	GlobalAudit.mu.Lock()
	entries := GlobalAudit.entries
	dir := GlobalAudit.outputDir
	enabled := GlobalAudit.enabled
	GlobalAudit.mu.Unlock()

	if !enabled || len(entries) == 0 || dir == "" {
		return ""
	}

	auditDir := filepath.Join(dir, "audit")
	os.MkdirAll(auditDir, 0755)
	timestamp := time.Now().UTC().Format("20060102_150405")
	path := filepath.Join(auditDir, fmt.Sprintf("audit_%s.json", timestamp))

	// Group by module for readability
	byModule := make(map[string][]AuditEntry)
	for _, e := range entries {
		byModule[e.Module] = append(byModule[e.Module], e)
	}
	moduleNames := make([]string, 0, len(byModule))
	for m := range byModule {
		moduleNames = append(moduleNames, m)
	}
	sort.Strings(moduleNames)

	summary := map[string]interface{}{
		"tool":           "Alfannan",
		"generated":      time.Now().UTC().Format(time.RFC3339),
		"total_requests": len(entries),
		"modules":        moduleNames,
		"entries":        entries,
	}

	data, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		return ""
	}

	f, err := os.Create(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	f.Write(data)

	return path
}

func flattenHeaders(h http.Header) map[string]string {
	result := make(map[string]string)
	for k, v := range h {
		result[k] = strings.Join(v, "; ")
	}
	return result
}
