package core

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type AuditEventType string

const (
	EventLogin        AuditEventType = "login"
	EventLogout       AuditEventType = "logout"
	EventScanStart    AuditEventType = "scan_start"
	EventScanEnd      AuditEventType = "scan_end"
	EventExploitRun   AuditEventType = "exploit_run"
	EventConfigChange AuditEventType = "config_change"
	EventUserCreate   AuditEventType = "user_create"
	EventUserDelete   AuditEventType = "user_delete"
	EventUserModify   AuditEventType = "user_modify"
	EventTeamChange   AuditEventType = "team_change"
	EventReportGen    AuditEventType = "report_generate"
	EventPolicyChange AuditEventType = "policy_change"
	EventExport       AuditEventType = "data_export"
	EventError        AuditEventType = "error"
	EventSessionInteract AuditEventType = "session_interact"
	EventInfo         AuditEventType = "info"
	EventProject      AuditEventType = "project"
	EventSchedule     AuditEventType = "schedule"
	EventWebhook      AuditEventType = "webhook"
	EventIntegration  AuditEventType = "integration"
)

type AuditEvent struct {
	ID        string         `json:"id"`
	Timestamp time.Time      `json:"timestamp"`
	EventType AuditEventType `json:"event_type"`
	UserID    string         `json:"user_id"`
	Username  string         `json:"username"`
	Target    string         `json:"target"`
	Detail    string         `json:"detail"`
	Severity  string         `json:"severity"`
	IP        string         `json:"ip"`
	SessionID string         `json:"session_id"`
	Data      map[string]string `json:"data"`
}

type AuditLog struct {
	mu        sync.RWMutex
	events    []AuditEvent
	maxEvents int
	dataDir   string
	enabled   bool
}

var GlobalAuditLog *AuditLog

func init() {
	homeDir, _ := os.UserHomeDir()
	dataDir := filepath.Join(homeDir, ".alfannan", "audit")
	os.MkdirAll(dataDir, 0700)
	GlobalAuditLog = NewAuditLog(dataDir, 100000)
	GlobalAuditLog.Load()
}

func NewAuditLog(dataDir string, maxEvents int) *AuditLog {
	return &AuditLog{
		events:    make([]AuditEvent, 0),
		maxEvents: maxEvents,
		dataDir:   dataDir,
		enabled:   true,
	}
}

func (al *AuditLog) Log(eventType AuditEventType, userID, username, target, detail, severity string) *AuditEvent {
	if !al.enabled {
		return nil
	}

	al.mu.Lock()
	defer al.mu.Unlock()

	event := &AuditEvent{
		ID:        generateID(),
		Timestamp: time.Now(),
		EventType: eventType,
		UserID:    userID,
		Username:  username,
		Target:    target,
		Detail:    detail,
		Severity:  severity,
		Data:      make(map[string]string),
	}
	al.events = append(al.events, *event)

	if len(al.events) > al.maxEvents {
		al.events = al.events[len(al.events)-al.maxEvents:]
	}

	return event
}

func (al *AuditLog) LogWithData(eventType AuditEventType, userID, username, target, detail, severity string, data map[string]string) *AuditEvent {
	event := al.Log(eventType, userID, username, target, detail, severity)
	if event != nil && data != nil {
		al.mu.Lock()
		for idx, e := range al.events {
			if e.ID == event.ID {
				al.events[idx].Data = data
				break
			}
		}
		al.mu.Unlock()
	}
	return event
}

func (al *AuditLog) Query(eventType AuditEventType, since time.Time) []AuditEvent {
	al.mu.RLock()
	defer al.mu.RUnlock()

	var results []AuditEvent
	for _, e := range al.events {
		if e.EventType == eventType && e.Timestamp.After(since) {
			results = append(results, e)
		}
	}
	return results
}

func (al *AuditLog) QueryByUser(userID string, limit int) []AuditEvent {
	al.mu.RLock()
	defer al.mu.RUnlock()

	var results []AuditEvent
	for i := len(al.events) - 1; i >= 0 && len(results) < limit; i-- {
		if al.events[i].UserID == userID {
			results = append(results, al.events[i])
		}
	}
	return results
}

func (al *AuditLog) QueryByTarget(target string, limit int) []AuditEvent {
	al.mu.RLock()
	defer al.mu.RUnlock()

	var results []AuditEvent
	for i := len(al.events) - 1; i >= 0 && len(results) < limit; i-- {
		if al.events[i].Target == target {
			results = append(results, al.events[i])
		}
	}
	return results
}

func (al *AuditLog) Search(query string) []AuditEvent {
	al.mu.RLock()
	defer al.mu.RUnlock()

	q := strings.ToLower(query)
	var results []AuditEvent
	for _, e := range al.events {
		if strings.Contains(strings.ToLower(e.Detail), q) ||
			strings.Contains(strings.ToLower(e.Username), q) ||
			strings.Contains(strings.ToLower(e.Target), q) {
			results = append(results, e)
		}
	}
	return results
}

func (al *AuditLog) Recent(count int) []AuditEvent {
	al.mu.RLock()
	defer al.mu.RUnlock()

	if count > len(al.events) {
		count = len(al.events)
	}
	results := make([]AuditEvent, count)
	copy(results, al.events[len(al.events)-count:])
	return results
}

func (al *AuditLog) Stats() map[string]int {
	al.mu.RLock()
	defer al.mu.RUnlock()

	stats := map[string]int{
		"total": len(al.events),
	}
	for _, e := range al.events {
		stats[string(e.EventType)]++
		if _, ok := stats[e.Severity]; !ok {
			stats[e.Severity] = 0
		}
		stats[e.Severity]++
	}
	return stats
}

func (al *AuditLog) Export(path string) error {
	al.mu.RLock()
	defer al.mu.RUnlock()

	data, err := json.MarshalIndent(al.events, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}

func (al *AuditLog) Clear() {
	al.mu.Lock()
	al.events = make([]AuditEvent, 0)
	al.mu.Unlock()
}

func (al *AuditLog) Enable() {
	al.mu.Lock()
	al.enabled = true
	al.mu.Unlock()
}

func (al *AuditLog) Disable() {
	al.mu.Lock()
	al.enabled = false
	al.mu.Unlock()
}

func (al *AuditLog) Save() {
	al.mu.RLock()
	defer al.mu.RUnlock()

	path := filepath.Join(al.dataDir, fmt.Sprintf("audit_%s.json", time.Now().Format("2006-01")))
	data, _ := json.Marshal(al.events)
	os.WriteFile(path, data, 0600)
}

func (al *AuditLog) Load() {
	files, _ := filepath.Glob(filepath.Join(al.dataDir, "audit_*.json"))
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var events []AuditEvent
		if err := json.Unmarshal(data, &events); err == nil {
			al.mu.Lock()
			al.events = append(al.events, events...)
			if len(al.events) > al.maxEvents {
				al.events = al.events[len(al.events)-al.maxEvents:]
			}
			al.mu.Unlock()
		}
	}
}

func (al *AuditLog) PrintRecent(count int) {
	events := al.Recent(count)
	if len(events) == 0 {
		fmt.Printf("  %sNo audit events%s\n\n", BrightBlack, Reset)
		return
	}

	fmt.Printf("\n  %sRecent Audit Events%s\n", Bold+Cyan, Reset)
	fmt.Printf("  %s\n", strings.Repeat("═", 70))

	for _, e := range events {
		sevColor := BrightBlack
		switch e.Severity {
		case "critical":
			sevColor = Red
		case "high":
			sevColor = RedTeam["orange"]
		case "medium":
			sevColor = Yellow
		case "low":
			sevColor = Green
		}
		fmt.Printf("  %s[%s]%s %s %s%-15s%s %s -> %s\n",
			BrightBlack, e.Timestamp.Format("15:04:05"), Reset,
			sevColor+e.Severity+Reset,
			Cyan, e.EventType, Reset,
			e.Username, e.Target)
	}
	fmt.Printf("\n  %sTotal events: %d%s\n\n", BrightBlack, len(events), Reset)
}

func (al *AuditLog) PrintStats() {
	stats := al.Stats()
	fmt.Printf("\n  %sAudit Statistics%s\n", Bold+Cyan, Reset)
	fmt.Printf("  %s\n", strings.Repeat("═", 40))
	fmt.Printf("  Total Events: %d\n", stats["total"])
	fmt.Println()
	fmt.Printf("  By Event Type:\n")
	for k, v := range stats {
		if k == "total" || k == "info" || k == "low" || k == "medium" || k == "high" || k == "critical" || k == "" {
			continue
		}
		fmt.Printf("    %-20s %d\n", k, v)
	}
	fmt.Println()
	fmt.Printf("  By Severity:\n")
	for _, s := range []string{"critical", "high", "medium", "low", "info"} {
		if v, ok := stats[s]; ok {
			color := BrightBlack
			switch s {
			case "critical":
				color = Red
			case "high":
				color = RedTeam["orange"]
			case "medium":
				color = Yellow
			case "low":
				color = Green
			}
			fmt.Printf("    %s%-10s%s %d\n", color, s, Reset, v)
		}
	}
	fmt.Println()
}

func AuditLogEvent(eventType AuditEventType, detail, severity string) {
	user := ""
	if GlobalAuth != nil {
		users := GlobalAuth.ListUsers()
		if len(users) > 0 {
			user = users[0].Username
		}
	}
	GlobalAuditLog.Log(eventType, "", user, "", detail, severity)
}

func AuditLogScanStart(target string) {
	AuditLogEvent(EventScanStart, "Scan started: "+target, "info")
}

func AuditLogScanEnd(target string, findings int) {
	AuditLogEvent(EventScanEnd, fmt.Sprintf("Scan completed: %s (%d findings)", target, findings), "info")
}

func AuditLogExploit(target, module string) {
	AuditLogEvent(EventExploitRun, fmt.Sprintf("Exploit %s -> %s", module, target), "high")
}

func AuditLogError(detail string) {
	AuditLogEvent(EventError, detail, "high")
}
