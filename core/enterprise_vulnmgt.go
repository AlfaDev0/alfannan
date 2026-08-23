package core

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// ─── Vulnerability Management ─────────────────────────────────

type VulnStatus string

const (
	VulnStatusOpen      VulnStatus = "open"
	VulnStatusInReview  VulnStatus = "in_review"
	VulnStatusInProgress VulnStatus = "in_progress"
	VulnStatusFixed     VulnStatus = "fixed"
	VulnStatusAccepted  VulnStatus = "accepted"
	VulnStatusFalsePos  VulnStatus = "false_positive"
)

type SLALevel string

const (
	SLACritical SLALevel = "24h"   // fix within 24 hours
	SLAHigh     SLALevel = "72h"   // fix within 3 days
	SLAMedium   SLALevel = "168h"  // fix within 7 days
	SLALow      SLALevel = "720h"  // fix within 30 days
)

type VulnRecord struct {
	ID            string            `json:"id"`
	ProjectID     string            `json:"project_id"`
	TeamID        string            `json:"team_id"`
	Target        string            `json:"target"`
	Type          string            `json:"type"`
	Severity      string            `json:"severity"`
	Title         string            `json:"title"`
	Description   string            `json:"description"`
	Remediation   string            `json:"remediation"`
	URL           string            `json:"url"`
	Param         string            `json:"param,omitempty"`
	Status        VulnStatus        `json:"status"`
	AssignedTo    string            `json:"assigned_to,omitempty"`
	AssignedName  string            `json:"assigned_name,omitempty"`
	CreatedAt     time.Time         `json:"created_at"`
	UpdatedAt     time.Time         `json:"updated_at"`
	FixedAt       *time.Time        `json:"fixed_at,omitempty"`
	DueBy         time.Time         `json:"due_by"`
	SLA           SLALevel          `json:"sla"`
	SLABreached   bool              `json:"sla_breached"`
	Comments      []VulnComment     `json:"comments,omitempty"`
	Evidence      string            `json:"evidence,omitempty"`
	CVSS          float64           `json:"cvss,omitempty"`
	CVE           string            `json:"cve,omitempty"`
}

type VulnComment struct {
	ID        string    `json:"id"`
	UserID    string    `json:"user_id"`
	Username  string    `json:"username"`
	Body      string    `json:"body"`
	CreatedAt time.Time `json:"created_at"`
}

type VulnManager struct {
	mu       sync.RWMutex
	vulns    map[string]*VulnRecord
	byTeam   map[string][]string
	byStatus map[VulnStatus][]string
}

var GlobalVulnManager *VulnManager

func InitVulnManager() {
	GlobalVulnManager = &VulnManager{
		vulns:    make(map[string]*VulnRecord),
		byTeam:   make(map[string][]string),
		byStatus: make(map[VulnStatus][]string),
	}
	// Start SLA checker
	go GlobalVulnManager.slaLoop()
}

func severityToSLA(severity string) SLALevel {
	switch severity {
	case "critical":
		return SLACritical
	case "high":
		return SLAHigh
	case "medium":
		return SLAMedium
	case "low", "info":
		return SLALow
	}
	return SLAMedium
}

func slaLimit(sla SLALevel) time.Duration {
	switch sla {
	case SLACritical:
		return 24 * time.Hour
	case SLAHigh:
		return 72 * time.Hour
	case SLAMedium:
		return 7 * 24 * time.Hour
	case SLALow:
		return 30 * 24 * time.Hour
	}
	return 7 * 24 * time.Hour
}

func (vm *VulnManager) Create(projectID, teamID, target, vulnType, severity, title, description, remediation, urlStr string) *VulnRecord {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	now := time.Now()
	sla := severityToSLA(severity)
	v := &VulnRecord{
		ID:          generateID(),
		ProjectID:   projectID,
		TeamID:      teamID,
		Target:      target,
		Type:        vulnType,
		Severity:    severity,
		Title:       title,
		Description: description,
		Remediation: remediation,
		URL:         urlStr,
		Status:      VulnStatusOpen,
		CreatedAt:   now,
		UpdatedAt:   now,
		DueBy:       now.Add(slaLimit(sla)),
		SLA:         sla,
		Comments:    []VulnComment{},
	}
	vm.vulns[v.ID] = v
	vm.byTeam[teamID] = append(vm.byTeam[teamID], v.ID)
	vm.byStatus[VulnStatusOpen] = append(vm.byStatus[VulnStatusOpen], v.ID)
	return v
}

func (vm *VulnManager) Get(id string) *VulnRecord {
	vm.mu.RLock()
	defer vm.mu.RUnlock()
	return vm.vulns[id]
}

func (vm *VulnManager) ListByTeam(teamID string, status VulnStatus) []*VulnRecord {
	vm.mu.RLock()
	defer vm.mu.RUnlock()
	var out []*VulnRecord
	for _, vid := range vm.byTeam[teamID] {
		if v := vm.vulns[vid]; v != nil {
			if status == "" || v.Status == status {
				out = append(out, v)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		sevOrder := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
		return sevOrder[out[i].Severity] < sevOrder[out[j].Severity]
	})
	return out
}

func (vm *VulnManager) Assign(vulnID, userID, userName string) error {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	v := vm.vulns[vulnID]
	if v == nil {
		return fmt.Errorf("vulnerability not found")
	}
	v.AssignedTo = userID
	v.AssignedName = userName
	v.Status = VulnStatusInReview
	v.UpdatedAt = time.Now()
	return nil
}

func (vm *VulnManager) UpdateStatus(vulnID string, status VulnStatus, comment string, userID, username string) error {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	v := vm.vulns[vulnID]
	if v == nil {
		return fmt.Errorf("vulnerability not found")
	}
	oldStatus := v.Status
	v.Status = status
	v.UpdatedAt = time.Now()

	// Remove from old status list
	oldList := vm.byStatus[oldStatus]
	for i, id := range oldList {
		if id == vulnID {
			vm.byStatus[oldStatus] = append(oldList[:i], oldList[i+1:]...)
			break
		}
	}
	// Add to new status list
	vm.byStatus[status] = append(vm.byStatus[status], vulnID)

	if status == VulnStatusFixed {
		now := time.Now()
		v.FixedAt = &now
	}

	if comment != "" {
		v.Comments = append(v.Comments, VulnComment{
			ID:        generateID(),
			UserID:    userID,
			Username:  username,
			Body:      comment,
			CreatedAt: time.Now(),
		})
	}
	return nil
}

func (vm *VulnManager) AddComment(vulnID, userID, username, body string) error {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	v := vm.vulns[vulnID]
	if v == nil {
		return fmt.Errorf("vulnerability not found")
	}
	v.Comments = append(v.Comments, VulnComment{
		ID:        generateID(),
		UserID:    userID,
		Username:  username,
		Body:      body,
		CreatedAt: time.Now(),
	})
	v.UpdatedAt = time.Now()
	return nil
}

func (vm *VulnManager) Stats(teamID string) map[string]interface{} {
	vm.mu.RLock()
	defer vm.mu.RUnlock()
	stats := map[string]interface{}{
		"total":         0,
		"open":          0,
		"in_review":     0,
		"in_progress":   0,
		"fixed":         0,
		"accepted":      0,
		"false_positive": 0,
		"critical":      0,
		"high":          0,
		"medium":        0,
		"low":           0,
		"sla_breached":  0,
	}
	totalOpen := 0
	for _, vid := range vm.byTeam[teamID] {
		if v := vm.vulns[vid]; v != nil {
			stats["total"] = stats["total"].(int) + 1
			switch v.Status {
			case VulnStatusOpen:
				stats["open"] = stats["open"].(int) + 1
				totalOpen++
				if v.SLABreached {
					stats["sla_breached"] = stats["sla_breached"].(int) + 1
				}
			case VulnStatusInReview:
				stats["in_review"] = stats["in_review"].(int) + 1
			case VulnStatusInProgress:
				stats["in_progress"] = stats["in_progress"].(int) + 1
			case VulnStatusFixed:
				stats["fixed"] = stats["fixed"].(int) + 1
			case VulnStatusAccepted:
				stats["accepted"] = stats["accepted"].(int) + 1
			case VulnStatusFalsePos:
				stats["false_positive"] = stats["false_positive"].(int) + 1
			}
			switch v.Severity {
			case "critical":
				stats["critical"] = stats["critical"].(int) + 1
			case "high":
				stats["high"] = stats["high"].(int) + 1
			case "medium":
				stats["medium"] = stats["medium"].(int) + 1
			case "low", "info":
				stats["low"] = stats["low"].(int) + 1
			}
		}
	}
	return stats
}

func (vm *VulnManager) slaLoop() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		vm.mu.Lock()
		now := time.Now()
		for _, v := range vm.vulns {
			if (v.Status == VulnStatusOpen || v.Status == VulnStatusInReview || v.Status == VulnStatusInProgress) && now.After(v.DueBy) {
				v.SLABreached = true
			}
		}
		vm.mu.Unlock()
	}
}

// ─── Scan-to-Vuln bridge ──────────────────────────────────────

func ImportScanResultsToVulnManager(projectID, teamID string, scanResult interface{}) int {
	if GlobalVulnManager == nil {
		return 0
	}
	count := 0
	if result, ok := scanResult.(map[string]interface{}); ok {
		if findings, ok := result["findings"].([]interface{}); ok {
			for _, f := range findings {
				if fm, ok := f.(map[string]interface{}); ok {
					sev, _ := fm["severity"].(string)
					if sev == "info" {
						continue
					}
					rtype, _ := fm["type"].(string)
					name, _ := fm["name"].(string)
					detail, _ := fm["detail"].(string)
					target, _ := result["target"].(string)
					if target == "" {
						target, _ = fm["url"].(string)
					}
					GlobalVulnManager.Create(projectID, teamID, target, rtype, sev, name, detail, "", target)
					count++
				}
			}
		}
	}
	return count
}

// ─── API Handlers ─────────────────────────────────────────────

func (ea *EnterpriseAPI) registerEnterpriseVulnRoutes() {
	ea.mux.HandleFunc("/api/v1/vulns", ea.handleVulns)
	ea.mux.HandleFunc("/api/v1/vulns/", ea.handleVulnByID)
	ea.mux.HandleFunc("/api/v1/vulns/stats", ea.handleVulnStats)
}

func (ea *EnterpriseAPI) handleVulns(w http.ResponseWriter, r *http.Request) {
	user, err := ea.authenticate(r)
	if err != nil {
		ea.writeError(w, 401, "Unauthorized")
		return
	}
	teamID := r.URL.Query().Get("team_id")
	if teamID == "" {
		teamID = user.TeamID
	}
	statusFilter := VulnStatus(r.URL.Query().Get("status"))

	switch r.Method {
	case "GET":
		vulns := GlobalVulnManager.ListByTeam(teamID, statusFilter)
		ea.writeJSON(w, vulns)
	case "POST":
		var req struct {
			ProjectID   string `json:"project_id"`
			Target      string `json:"target"`
			Type        string `json:"type"`
			Severity    string `json:"severity"`
			Title       string `json:"title"`
			Description string `json:"description"`
			Remediation string `json:"remediation"`
			URL         string `json:"url"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		v := GlobalVulnManager.Create(req.ProjectID, teamID, req.Target, req.Type, req.Severity, req.Title, req.Description, req.Remediation, req.URL)
		GlobalAuditLog.Log(EventInfo, user.ID, user.Username, v.ID, fmt.Sprintf("Vuln %s created: %s", req.Severity, req.Title), req.Severity)
		GlobalWebhookManager.Fire("vuln.found", v)
		ea.writeJSON(w, v)
	default:
		ea.writeError(w, 405, "Method not allowed")
	}
}

func (ea *EnterpriseAPI) handleVulnByID(w http.ResponseWriter, r *http.Request) {
	user, err := ea.authenticate(r)
	if err != nil {
		ea.writeError(w, 401, "Unauthorized")
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/vulns/")
	id = strings.Split(id, "/")[0]

	switch r.Method {
	case "GET":
		v := GlobalVulnManager.Get(id)
		if v == nil {
			ea.writeError(w, 404, "Not found")
			return
		}
		ea.writeJSON(w, v)
	case "POST":
		sub := strings.TrimPrefix(r.URL.Path, "/api/v1/vulns/"+id+"/")
		switch sub {
		case "assign":
			var req struct {
				UserID   string `json:"user_id"`
				UserName string `json:"user_name"`
			}
			json.NewDecoder(r.Body).Decode(&req)
			err := GlobalVulnManager.Assign(id, req.UserID, req.UserName)
			if err != nil {
				ea.writeError(w, 400, err.Error())
				return
			}
			ea.writeJSON(w, map[string]string{"status": "assigned"})
		case "status":
			var req struct {
				Status  VulnStatus `json:"status"`
				Comment string     `json:"comment"`
			}
			json.NewDecoder(r.Body).Decode(&req)
			err := GlobalVulnManager.UpdateStatus(id, req.Status, req.Comment, user.ID, user.Username)
			if err != nil {
				ea.writeError(w, 400, err.Error())
				return
			}
			if req.Status == VulnStatusFixed {
				GlobalWebhookManager.Fire("vuln.fixed", map[string]string{"id": id})
			}
			ea.writeJSON(w, map[string]string{"status": string(req.Status)})
		case "comment":
			var req struct {
				Body string `json:"body"`
			}
			json.NewDecoder(r.Body).Decode(&req)
			err := GlobalVulnManager.AddComment(id, user.ID, user.Username, req.Body)
			if err != nil {
				ea.writeError(w, 400, err.Error())
				return
			}
			ea.writeJSON(w, map[string]string{"status": "commented"})
		default:
			ea.writeError(w, 400, "Unknown action")
		}
	default:
		ea.writeError(w, 405, "Method not allowed")
	}
}

func (ea *EnterpriseAPI) handleVulnStats(w http.ResponseWriter, r *http.Request) {
	user, err := ea.authenticate(r)
	if err != nil {
		ea.writeError(w, 401, "Unauthorized")
		return
	}
	teamID := r.URL.Query().Get("team_id")
	if teamID == "" {
		teamID = user.TeamID
	}
	stats := GlobalVulnManager.Stats(teamID)
	ea.writeJSON(w, stats)
}
