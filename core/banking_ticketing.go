package core

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

type TicketingSystem string

const (
	TicketServiceNow TicketingSystem = "servicenow"
	TicketJira       TicketingSystem = "jira"
	TicketLinear     TicketingSystem = "linear"
)

type TicketConfig struct {
	System   TicketingSystem `json:"system"`
	Endpoint string          `json:"endpoint"`
	Username string          `json:"username"`
	Password string          `json:"password"`
	Project  string          `json:"project"`
}

type Ticket struct {
	ID          string      `json:"id"`
	Summary     string      `json:"summary"`
	Description string      `json:"description"`
	Priority    string      `json:"priority"`
	Severity    string      `json:"severity"`
	Status      string      `json:"status"`
	Assignee    string      `json:"assignee"`
	Labels      []string    `json:"labels"`
	CreatedAt   time.Time   `json:"created_at"`
	Source      string      `json:"source"`
}

type TicketingManager struct {
	mu      sync.RWMutex
	config  *TicketConfig
	client  *http.Client
}

var GlobalTickets *TicketingManager

func init() {
	GlobalTickets = &TicketingManager{
		client: &http.Client{Timeout: 30 * time.Second},
	}
}

func (tm *TicketingManager) Configure(cfg TicketConfig) {
	tm.mu.Lock()
	tm.config = &cfg
	tm.mu.Unlock()
	fmt.Printf("  %sTicketing configured: %s @ %s%s\n", Green, cfg.System, cfg.Endpoint, Reset)
}

func (tm *TicketingManager) IsConfigured() bool {
	tm.mu.RLock()
	defer tm.mu.RUnlock()
	return tm.config != nil
}

func (tm *TicketingManager) CreateTicket(t Ticket) (string, error) {
	tm.mu.RLock()
	cfg := tm.config
	tm.mu.RUnlock()

	if cfg == nil {
		return "", fmt.Errorf("ticketing not configured")
	}

	t.CreatedAt = time.Now()
	t.Source = string(cfg.System)

	switch cfg.System {
	case TicketServiceNow:
		return tm.createServiceNow(cfg, t)
	case TicketJira:
		return tm.createJira(cfg, t)
	default:
		return tm.createGeneric(cfg, t)
	}
}

func (tm *TicketingManager) createServiceNow(cfg *TicketConfig, t Ticket) (string, error) {
	payload := map[string]interface{}{
		"short_description": t.Summary,
		"description":       t.Description,
		"urgency":           map[string]string{"CRITICAL": "1", "HIGH": "2", "MEDIUM": "3", "LOW": "4"}[t.Severity],
		"impact":            "2",
		"category":          "Security",
		"caller_id":         t.Assignee,
	}

	data, _ := json.Marshal(payload)
	url := strings.TrimRight(cfg.Endpoint, "/") + "/api/now/table/incident"

	req, err := http.NewRequest("POST", url, bytes.NewBuffer(data))
	if err != nil {
		return "", err
	}
	req.SetBasicAuth(cfg.Username, cfg.Password)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := tm.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("servicenow api error: %v", err)
	}
	defer resp.Body.Close()

	var result struct {
		Result struct {
			SysID    string `json:"sys_id"`
			Number   string `json:"number"`
		} `json:"result"`
	}
	json.NewDecoder(resp.Body).Decode(&result)

	return fmt.Sprintf("%s (%s)", result.Result.Number, result.Result.SysID), nil
}

func (tm *TicketingManager) createJira(cfg *TicketConfig, t Ticket) (string, error) {
	projectKey := cfg.Project
	if projectKey == "" {
		projectKey = "SEC"
	}

	priorityID := map[string]string{"CRITICAL": "1", "HIGH": "2", "MEDIUM": "3", "LOW": "4"}[t.Severity]
	if priorityID == "" {
		priorityID = "3"
	}

	labels := t.Labels
	if labels == nil {
		labels = []string{"security", "alfannan"}
	}

	payload := map[string]interface{}{
		"fields": map[string]interface{}{
			"project":     map[string]string{"key": projectKey},
			"summary":     fmt.Sprintf("[Alfannan] %s", t.Summary),
			"description": t.Description,
			"issuetype":   map[string]string{"name": "Bug"},
			"priority":    map[string]string{"id": priorityID},
			"labels":      labels,
		},
	}

	auth := cfg.Username + ":" + cfg.Password

	data, _ := json.Marshal(payload)
	url := strings.TrimRight(cfg.Endpoint, "/") + "/rest/api/2/issue"

	req, err := http.NewRequest("POST", url, bytes.NewBuffer(data))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Basic "+auth)
	req.Header.Set("Content-Type", "application/json")

	resp, err := tm.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("jira api error: %v", err)
	}
	defer resp.Body.Close()

	var result struct {
		ID  string `json:"id"`
		Key string `json:"key"`
	}
	json.NewDecoder(resp.Body).Decode(&result)

	return result.Key, nil
}

func (tm *TicketingManager) createGeneric(cfg *TicketConfig, t Ticket) (string, error) {
	payload := map[string]interface{}{
		"title":       t.Summary,
		"description": t.Description,
		"severity":    t.Severity,
		"labels":      t.Labels,
		"source":      "alfannan",
	}
	data, _ := json.Marshal(payload)
	resp, err := tm.client.Post(cfg.Endpoint+"/api/tickets", "application/json", bytes.NewBuffer(data))
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	ticketID := resp.Header.Get("X-Ticket-Id")
	if ticketID == "" {
		ticketID = fmt.Sprintf("TICKET-%d", time.Now().Unix())
	}
	return ticketID, nil
}

func (tm *TicketingManager) CreateVulnTicket(vuln map[string]interface{}) (string, error) {
	t := Ticket{
		Summary:     fmt.Sprintf("Vulnerability: %v", vuln["title"]),
		Description: fmt.Sprintf("Target: %v\nSeverity: %v\nDetail: %v\nSolution: %v", vuln["target"], vuln["severity"], vuln["detail"], vuln["remediation"]),
		Priority:    map[string]string{"CRITICAL": "Highest", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low"}[fmt.Sprintf("%v", vuln["severity"])],
		Severity:    fmt.Sprintf("%v", vuln["severity"]),
		Labels:      []string{"security", "alfannan", "vulnerability"},
	}
	return tm.CreateTicket(t)
}

func PrintTicketingStatus() {
	fmt.Printf("\n  %sTicketing Integration%s\n", Bold+Cyan, Reset)
	fmt.Printf("  %s\n", strings.Repeat("═", 50))
	if GlobalTickets.IsConfigured() {
		GlobalTickets.mu.RLock()
		cfg := GlobalTickets.config
		GlobalTickets.mu.RUnlock()
		fmt.Printf("  System:    %s%s%s\n", Green, cfg.System, Reset)
		fmt.Printf("  Endpoint:  %s\n", cfg.Endpoint)
		fmt.Printf("  Project:   %s\n", cfg.Project)
	} else {
		fmt.Printf("  Status:    %sNot configured (use 'ticketing configure')%s\n", Yellow, Reset)
	}
	fmt.Printf("  Supported: ServiceNow, Jira, Generic REST\n")
	fmt.Println()
}
