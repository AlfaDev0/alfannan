package core

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// ─── Project (scan grouping within a team) ────────────────────

type Project struct {
	ID          string    `json:"id"`
	TeamID      string    `json:"team_id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Target      string    `json:"target"`
	Tags        []string  `json:"tags"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	ScanCount   int       `json:"scan_count"`
	LastScan    time.Time `json:"last_scan"`
}

type ProjectManager struct {
	mu       sync.RWMutex
	projects map[string]*Project
	byTeam   map[string][]string // teamID -> []projectID
}

var GlobalProjectManager *ProjectManager

func InitProjectManager() {
	GlobalProjectManager = &ProjectManager{
		projects: make(map[string]*Project),
		byTeam:   make(map[string][]string),
	}
	GlobalProjectManager.LoadFromDB()
	if GlobalAuditLog != nil {
		GlobalAuditLog.Log(EventInfo, "system", "system", "projects", "Projects loaded from DB", "info")
	}
}

func (pm *ProjectManager) Create(teamID, name, description, target string, tags []string) *Project {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	p := &Project{
		ID:          generateID(),
		TeamID:      teamID,
		Name:        name,
		Description: description,
		Target:      target,
		Tags:        tags,
		CreatedAt:   time.Now(),
		UpdatedAt:   time.Now(),
	}
	pm.projects[p.ID] = p
	pm.byTeam[teamID] = append(pm.byTeam[teamID], p.ID)
	pm.saveToDB()
	return p
}

func (pm *ProjectManager) Get(id string) *Project {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	return pm.projects[id]
}

func (pm *ProjectManager) ListByTeam(teamID string) []*Project {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	var out []*Project
	for _, pid := range pm.byTeam[teamID] {
		if p := pm.projects[pid]; p != nil {
			out = append(out, p)
		}
	}
	return out
}

func (pm *ProjectManager) Delete(id string) {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	if p := pm.projects[id]; p != nil {
		delete(pm.projects, id)
		ids := pm.byTeam[p.TeamID]
		for i, pid := range ids {
			if pid == id {
				pm.byTeam[p.TeamID] = append(ids[:i], ids[i+1:]...)
				break
			}
		}
		pm.deleteFromDB(id)
	}
}

func (pm *ProjectManager) RecordScan(projectID string) {
	pm.mu.Lock()
	defer pm.mu.Unlock()
	if p := pm.projects[projectID]; p != nil {
		p.ScanCount++
		p.LastScan = time.Now()
		p.UpdatedAt = time.Now()
		pm.saveToDB()
	}
}

// ─── Schedule (periodic scan) ─────────────────────────────────

type Schedule struct {
	ID          string    `json:"id"`
	ProjectID   string    `json:"project_id"`
	TeamID      string    `json:"team_id"`
	Interval    string    `json:"interval"` // "daily", "weekly", "monthly", "custom"
	CronExpr    string    `json:"cron_expr"`
	ScanType    string    `json:"scan_type"` // "quick", "deep", "full"
	Target      string    `json:"target"`
	Enabled     bool      `json:"enabled"`
	LastRun     time.Time `json:"last_run"`
	NextRun     time.Time `json:"next_run"`
	CreatedBy   string    `json:"created_by"`
	CreatedAt   time.Time `json:"created_at"`
}

type Scheduler struct {
	mu        sync.RWMutex
	schedules map[string]*Schedule
	byTeam    map[string][]string
	stopCh    chan struct{}
}

var GlobalScheduler *Scheduler

func InitScheduler() {
	GlobalScheduler = &Scheduler{
		schedules: make(map[string]*Schedule),
		byTeam:    make(map[string][]string),
		stopCh:    make(chan struct{}),
	}
	GlobalScheduler.LoadFromDB()
	go GlobalScheduler.loop()
}

func (s *Scheduler) Create(projectID, teamID, interval, scanType, target, createdBy string) *Schedule {
	s.mu.Lock()
	defer s.mu.Unlock()
	sch := &Schedule{
		ID:        generateID(),
		ProjectID: projectID,
		TeamID:    teamID,
		Interval:  interval,
		ScanType:  scanType,
		Target:    target,
		Enabled:   true,
		NextRun:   s.calcNextRun(interval),
		CreatedBy: createdBy,
		CreatedAt: time.Now(),
	}
	s.schedules[sch.ID] = sch
	s.byTeam[teamID] = append(s.byTeam[teamID], sch.ID)
	s.saveToDB()
	return sch
}

func (s *Scheduler) Get(id string) *Schedule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.schedules[id]
}

func (s *Scheduler) ListByTeam(teamID string) []*Schedule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []*Schedule
	for _, sid := range s.byTeam[teamID] {
		if sch := s.schedules[sid]; sch != nil {
			out = append(out, sch)
		}
	}
	return out
}

func (s *Scheduler) Toggle(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sch := s.schedules[id]; sch != nil {
		sch.Enabled = !sch.Enabled
		s.saveToDB()
	}
}

func (s *Scheduler) Delete(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sch := s.schedules[id]; sch != nil {
		delete(s.schedules, id)
		ids := s.byTeam[sch.TeamID]
		for i, sid := range ids {
			if sid == id {
				s.byTeam[sch.TeamID] = append(ids[:i], ids[i+1:]...)
				break
			}
		}
		s.deleteFromDB(id)
	}
}

func (s *Scheduler) calcNextRun(interval string) time.Time {
	now := time.Now()
	switch interval {
	case "hourly":
		return now.Add(time.Hour)
	case "daily":
		return time.Date(now.Year(), now.Month(), now.Day(), 2, 0, 0, 0, now.Location()).Add(24 * time.Hour)
	case "weekly":
		daysUntilMonday := (7 - int(now.Weekday()) + 1) % 7
		if daysUntilMonday == 0 {
			daysUntilMonday = 7
		}
		return time.Date(now.Year(), now.Month(), now.Day(), 2, 0, 0, 0, now.Location()).AddDate(0, 0, daysUntilMonday)
	case "monthly":
		return time.Date(now.Year(), now.Month(), 1, 2, 0, 0, 0, now.Location()).AddDate(0, 1, 0)
	default:
		return now.Add(24 * time.Hour)
	}
}

func (s *Scheduler) loop() {
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case now := <-ticker.C:
			s.mu.RLock()
			var due []*Schedule
			for _, sch := range s.schedules {
				if sch.Enabled && now.After(sch.NextRun) {
					due = append(due, sch)
				}
			}
			s.mu.RUnlock()
			for _, sch := range due {
				s.execute(sch)
			}
		}
	}
}

func (s *Scheduler) execute(sch *Schedule) {
	if WebUIScanFn == nil {
		return
	}
	opts, _ := json.Marshal(map[string]interface{}{
		"all":      sch.ScanType == "full",
		"deep":     sch.ScanType == "deep" || sch.ScanType == "full",
		"schedule": sch.ID,
	})
	go func() {
		_, _, _ = WebUIScanFn(sch.Target, opts, func(msg string) {
			GlobalAuditLog.Log(EventInfo, "system", "scheduler", "schedule:"+sch.ID, msg, "info")
		})
		s.mu.Lock()
		if sched := s.schedules[sch.ID]; sched != nil {
			sched.LastRun = time.Now()
			sched.NextRun = s.calcNextRun(sched.Interval)
		}
		s.mu.Unlock()
	}()
}

func (s *Scheduler) Stop() {
	close(s.stopCh)
}

// ─── Webhook / Integration ────────────────────────────────────

type Webhook struct {
	ID       string            `json:"id"`
	TeamID   string            `json:"team_id"`
	Name     string            `json:"name"`
	URL      string            `json:"url"`
	Secret   string            `json:"-"`
	Events   []string          `json:"events"` // "scan.complete", "vuln.found", "schedule.run"
	Headers  map[string]string `json:"headers"`
	Enabled  bool              `json:"enabled"`
	LastSent time.Time         `json:"last_sent"`
	LastErr  string            `json:"last_error,omitempty"`
	Created  time.Time         `json:"created"`
}

type WebhookManager struct {
	mu       sync.RWMutex
	webhooks map[string]*Webhook
	client   *http.Client
}

var GlobalWebhookManager *WebhookManager

func InitWebhookManager() {
	GlobalWebhookManager = &WebhookManager{
		webhooks: make(map[string]*Webhook),
		client:   &http.Client{Timeout: 10 * time.Second},
	}
	GlobalWebhookManager.LoadFromDB()
}

func (wm *WebhookManager) Create(teamID, name, url, secret string, events []string) *Webhook {
	wm.mu.Lock()
	defer wm.mu.Unlock()
	w := &Webhook{
		ID:      generateID(),
		TeamID:  teamID,
		Name:    name,
		URL:     url,
		Secret:  secret,
		Events:  events,
		Headers: make(map[string]string),
		Enabled: true,
		Created: time.Now(),
	}
	wm.webhooks[w.ID] = w
	wm.saveToDB()
	return w
}

func (wm *WebhookManager) ListByTeam(teamID string) []*Webhook {
	wm.mu.RLock()
	defer wm.mu.RUnlock()
	var out []*Webhook
	for _, w := range wm.webhooks {
		if w.TeamID == teamID {
			out = append(out, w)
		}
	}
	return out
}

func (wm *WebhookManager) Delete(id string) {
	wm.mu.Lock()
	defer wm.mu.Unlock()
	delete(wm.webhooks, id)
	wm.deleteFromDB(id)
}

func (wm *WebhookManager) Fire(event string, payload interface{}) {
	wm.mu.RLock()
	var targets []*Webhook
	for _, w := range wm.webhooks {
		if w.Enabled {
			for _, e := range w.Events {
				if e == event || e == "*" {
					targets = append(targets, w)
					break
				}
			}
		}
	}
	wm.mu.RUnlock()

	data, _ := json.Marshal(map[string]interface{}{
		"event":   event,
		"payload": payload,
		"time":    time.Now().UTC(),
	})

	for _, w := range targets {
		go func(wh *Webhook) {
			req, err := http.NewRequest("POST", wh.URL, strings.NewReader(string(data)))
			if err != nil {
				wh.LastErr = err.Error()
				return
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Alfannan-Event", event)
			if wh.Secret != "" {
				req.Header.Set("X-Alfannan-Signature", wh.Secret)
			}
			for k, v := range wh.Headers {
				req.Header.Set(k, v)
			}
			resp, err := wm.client.Do(req)
			wh.LastSent = time.Now()
			if err != nil {
				wh.LastErr = err.Error()
			} else {
				resp.Body.Close()
				wh.LastErr = ""
			}
		}(w)
	}
}

// ─── Jira integration ─────────────────────────────────────────

type JiraConfig struct {
	URL      string `json:"url"`
	Username string `json:"username"`
	APIToken string `json:"api_token"`
	Project  string `json:"project"`
	IssueType string `json:"issue_type"` // "Bug", "Task", "Story"
}

type JiraIntegration struct {
	mu        sync.RWMutex
	config    *JiraConfig
	client    *http.Client
	Configured bool `json:"configured"`
}

var GlobalJira *JiraIntegration

func InitJiraIntegration() {
	GlobalJira = &JiraIntegration{
		client: &http.Client{Timeout: 15 * time.Second},
	}
}

func (ji *JiraIntegration) Configure(cfg *JiraConfig) {
	ji.mu.Lock()
	defer ji.mu.Unlock()
	ji.config = cfg
}

func (ji *JiraIntegration) CreateIssue(summary, description, severity, findingType string) (string, error) {
	ji.mu.RLock()
	cfg := ji.config
	ji.mu.RUnlock()
	if cfg == nil || cfg.URL == "" {
		return "", fmt.Errorf("Jira not configured")
	}
	priority := "Medium"
	switch severity {
	case "critical":
		priority = "Highest"
	case "high":
		priority = "High"
	case "medium":
		priority = "Medium"
	case "low":
		priority = "Low"
	}
	body := map[string]interface{}{
		"fields": map[string]interface{}{
			"project":     map[string]string{"key": cfg.Project},
			"summary":     fmt.Sprintf("[Alfannan] %s - %s", findingType, summary),
			"description": description,
			"issuetype":   map[string]string{"name": cfg.IssueType},
			"priority":    map[string]string{"name": priority},
		},
	}
	data, _ := json.Marshal(body)
	req, err := http.NewRequest("POST", cfg.URL+"/rest/api/2/issue", strings.NewReader(string(data)))
	if err != nil {
		return "", err
	}
	req.SetBasicAuth(cfg.Username, cfg.APIToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := ji.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var result struct {
		ID  string `json:"id"`
		Key string `json:"key"`
	}
	json.NewDecoder(resp.Body).Decode(&result)
	if result.Key != "" {
		return result.Key, nil
	}
	return "", fmt.Errorf("Jira response status: %d", resp.StatusCode)
}

// ─── ServiceNow integration ───────────────────────────────────

type ServiceNowConfig struct {
	URL      string `json:"url"`
	Username string `json:"username"`
	Password string `json:"password"`
	Table    string `json:"table"` // "incident", "problem", "change_request"
}

type ServiceNowIntegration struct {
	mu        sync.RWMutex
	config    *ServiceNowConfig
	client    *http.Client
	Configured bool `json:"configured"`
}

var GlobalServiceNow *ServiceNowIntegration

func InitServiceNowIntegration() {
	GlobalServiceNow = &ServiceNowIntegration{
		client: &http.Client{Timeout: 15 * time.Second},
	}
}

func (sn *ServiceNowIntegration) Configure(cfg *ServiceNowConfig) {
	sn.mu.Lock()
	defer sn.mu.Unlock()
	sn.config = cfg
}

func (sn *ServiceNowIntegration) CreateIncident(shortDesc, description, severity, findingType, target string) (string, error) {
	sn.mu.RLock()
	cfg := sn.config
	sn.mu.RUnlock()
	if cfg == nil || cfg.URL == "" {
		return "", fmt.Errorf("ServiceNow not configured")
	}
	impact := "3"
	urgency := "3"
	switch severity {
	case "critical":
		impact = "1"
		urgency = "1"
	case "high":
		impact = "2"
		urgency = "2"
	case "medium":
		impact = "2"
		urgency = "2"
	}
	body := map[string]interface{}{
		"short_description": fmt.Sprintf("[Alfannan] %s on %s", shortDesc, target),
		"description":       description,
		"impact":            impact,
		"urgency":           urgency,
		"caller_id":         "alfannan",
	}
	data, _ := json.Marshal(body)
	table := cfg.Table
	if table == "" {
		table = "incident"
	}
	req, err := http.NewRequest("POST", cfg.URL+"/api/now/table/"+table, strings.NewReader(string(data)))
	if err != nil {
		return "", err
	}
	req.SetBasicAuth(cfg.Username, cfg.Password)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := sn.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var result struct {
		Result struct {
			SysID string `json:"sys_id"`
			Number string `json:"number"`
		} `json:"result"`
	}
	json.NewDecoder(resp.Body).Decode(&result)
	if result.Result.Number != "" {
		return result.Result.Number, nil
	}
	return "", fmt.Errorf("ServiceNow response status: %d", resp.StatusCode)
}

// ─── API Handlers ─────────────────────────────────────────────

func (ea *EnterpriseAPI) registerEnterpriseProjectRoutes() {
	ea.mux.HandleFunc("/api/v1/projects", ea.handleProjects)
	ea.mux.HandleFunc("/api/v1/projects/", ea.handleProjectByID)
	ea.mux.HandleFunc("/api/v1/schedules", ea.handleSchedules)
	ea.mux.HandleFunc("/api/v1/schedules/", ea.handleScheduleByID)
	ea.mux.HandleFunc("/api/v1/webhooks", ea.handleWebhooks)
	ea.mux.HandleFunc("/api/v1/webhooks/", ea.handleWebhookByID)
	ea.mux.HandleFunc("/api/v1/integrations/jira", ea.handleJiraConfig)
	ea.mux.HandleFunc("/api/v1/integrations/servicenow", ea.handleServiceNowConfig)
}

func (ea *EnterpriseAPI) handleProjects(w http.ResponseWriter, r *http.Request) {
	user, err := ea.authenticate(r)
	if err != nil {
		ea.writeError(w, 401, "Unauthorized")
		return
	}
	teamID := r.URL.Query().Get("team_id")
	if teamID == "" {
		teamID = user.TeamID
	}
	switch r.Method {
	case "GET":
		projects := GlobalProjectManager.ListByTeam(teamID)
		ea.writeJSON(w, projects)
	case "POST":
		var req struct {
			Name        string   `json:"name"`
			Description string   `json:"description"`
			Target      string   `json:"target"`
			Tags        []string `json:"tags"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		p := GlobalProjectManager.Create(teamID, req.Name, req.Description, req.Target, req.Tags)
		GlobalAuditLog.Log(EventProject, user.ID, user.Username, p.ID, fmt.Sprintf("Project %s created", req.Name), "info")
		ea.writeJSON(w, p)
	default:
		ea.writeError(w, 405, "Method not allowed")
	}
}

func (ea *EnterpriseAPI) handleProjectByID(w http.ResponseWriter, r *http.Request) {
	_, err := ea.authenticate(r)
	if err != nil {
		ea.writeError(w, 401, "Unauthorized")
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/projects/")
	id = strings.Split(id, "/")[0]
	switch r.Method {
	case "GET":
		p := GlobalProjectManager.Get(id)
		if p == nil {
			ea.writeError(w, 404, "Not found")
			return
		}
		ea.writeJSON(w, p)
	case "DELETE":
		GlobalProjectManager.Delete(id)
		ea.writeJSON(w, map[string]string{"status": "deleted"})
	default:
		ea.writeError(w, 405, "Method not allowed")
	}
}

func (ea *EnterpriseAPI) handleSchedules(w http.ResponseWriter, r *http.Request) {
	user, err := ea.authenticate(r)
	if err != nil {
		ea.writeError(w, 401, "Unauthorized")
		return
	}
	teamID := r.URL.Query().Get("team_id")
	if teamID == "" {
		teamID = user.TeamID
	}
	switch r.Method {
	case "GET":
		schedules := GlobalScheduler.ListByTeam(teamID)
		ea.writeJSON(w, schedules)
	case "POST":
		var req struct {
			ProjectID string `json:"project_id"`
			Interval  string `json:"interval"`
			ScanType  string `json:"scan_type"`
			Target    string `json:"target"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		sch := GlobalScheduler.Create(req.ProjectID, teamID, req.Interval, req.ScanType, req.Target, user.Username)
		GlobalAuditLog.Log(EventSchedule, user.ID, user.Username, sch.ID, fmt.Sprintf("Schedule %s created", req.Interval), "info")
		ea.writeJSON(w, sch)
	default:
		ea.writeError(w, 405, "Method not allowed")
	}
}

func (ea *EnterpriseAPI) handleScheduleByID(w http.ResponseWriter, r *http.Request) {
	_, err := ea.authenticate(r)
	if err != nil {
		ea.writeError(w, 401, "Unauthorized")
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/schedules/")
	id = strings.Split(id, "/")[0]
	switch r.Method {
	case "GET":
		sch := GlobalScheduler.Get(id)
		if sch == nil {
			ea.writeError(w, 404, "Not found")
			return
		}
		ea.writeJSON(w, sch)
	case "POST":
		sub := strings.TrimPrefix(r.URL.Path, "/api/v1/schedules/"+id+"/")
		if sub == "toggle" {
			GlobalScheduler.Toggle(id)
			ea.writeJSON(w, map[string]string{"status": "toggled"})
			return
		}
		ea.writeError(w, 400, "Unknown action")
	case "DELETE":
		GlobalScheduler.Delete(id)
		ea.writeJSON(w, map[string]string{"status": "deleted"})
	default:
		ea.writeError(w, 405, "Method not allowed")
	}
}

func (ea *EnterpriseAPI) handleWebhooks(w http.ResponseWriter, r *http.Request) {
	user, err := ea.authenticate(r)
	if err != nil {
		ea.writeError(w, 401, "Unauthorized")
		return
	}
	teamID := r.URL.Query().Get("team_id")
	if teamID == "" {
		teamID = user.TeamID
	}
	switch r.Method {
	case "GET":
		hooks := GlobalWebhookManager.ListByTeam(teamID)
		ea.writeJSON(w, hooks)
	case "POST":
		var req struct {
			Name   string   `json:"name"`
			URL    string   `json:"url"`
			Secret string   `json:"secret"`
			Events []string `json:"events"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		wh := GlobalWebhookManager.Create(teamID, req.Name, req.URL, req.Secret, req.Events)
		GlobalAuditLog.Log(EventWebhook, user.ID, user.Username, wh.ID, fmt.Sprintf("Webhook %s created", req.Name), "info")
		ea.writeJSON(w, wh)
	default:
		ea.writeError(w, 405, "Method not allowed")
	}
}

func (ea *EnterpriseAPI) handleWebhookByID(w http.ResponseWriter, r *http.Request) {
	_, err := ea.authenticate(r)
	if err != nil {
		ea.writeError(w, 401, "Unauthorized")
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/webhooks/")
	id = strings.Split(id, "/")[0]
	switch r.Method {
	case "DELETE":
		GlobalWebhookManager.Delete(id)
		ea.writeJSON(w, map[string]string{"status": "deleted"})
	default:
		ea.writeError(w, 405, "Method not allowed")
	}
}

func (ea *EnterpriseAPI) handleJiraConfig(w http.ResponseWriter, r *http.Request) {
	_, err := ea.authenticate(r)
	if err != nil {
		ea.writeError(w, 401, "Unauthorized")
		return
	}
	switch r.Method {
	case "GET":
		ea.writeJSON(w, map[string]interface{}{
			"configured": GlobalJira != nil && GlobalJira.config != nil && GlobalJira.config.URL != "",
		})
	case "POST":
		var cfg JiraConfig
		json.NewDecoder(r.Body).Decode(&cfg)
		if GlobalJira != nil {
			GlobalJira.Configure(&cfg)
		}
		ea.writeJSON(w, map[string]string{"status": "configured"})
	default:
		ea.writeError(w, 405, "Method not allowed")
	}
}

func (ea *EnterpriseAPI) handleServiceNowConfig(w http.ResponseWriter, r *http.Request) {
	_, err := ea.authenticate(r)
	if err != nil {
		ea.writeError(w, 401, "Unauthorized")
		return
	}
	switch r.Method {
	case "GET":
		ea.writeJSON(w, map[string]interface{}{
			"configured": GlobalServiceNow != nil && GlobalServiceNow.config != nil && GlobalServiceNow.config.URL != "",
		})
	case "POST":
		var cfg ServiceNowConfig
		json.NewDecoder(r.Body).Decode(&cfg)
		if GlobalServiceNow != nil {
			GlobalServiceNow.Configure(&cfg)
		}
		ea.writeJSON(w, map[string]string{"status": "configured"})
	default:
		ea.writeError(w, 405, "Method not allowed")
	}
}
