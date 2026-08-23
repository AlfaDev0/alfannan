package core

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

var GlobalEnterpriseDB *sql.DB
var GlobalEnterpriseDBPath string

func InitEnterpriseDB(outputDir string) error {
	if outputDir == "" {
		outputDir = "Alfannan_Reports"
	}
	os.MkdirAll(outputDir, 0755)
	dbPath := filepath.Join(outputDir, "alfannan.db")
	GlobalEnterpriseDBPath = dbPath
	db, err := sql.Open("sqlite3", dbPath+"?_journal_mode=WAL&_busy_timeout=5000")
	if err != nil {
		return fmt.Errorf("open enterprise db: %w", err)
	}
	GlobalEnterpriseDB = db
	return nil
}

func CloseEnterpriseDB() {
	if GlobalEnterpriseDB != nil {
		GlobalEnterpriseDB.Close()
	}
}

// ── Projects ──────────────────────────────────────────────

func (pm *ProjectManager) LoadFromDB() error {
	if GlobalEnterpriseDB == nil {
		return nil
	}
	rows, err := GlobalEnterpriseDB.Query(
		`SELECT id, team_id, name, description, target, tags, scan_count, last_scan, created_at, updated_at FROM enterprise_projects`,
	)
	if err != nil {
		return err
	}
	defer rows.Close()

	pm.mu.Lock()
	defer pm.mu.Unlock()

	pm.projects = make(map[string]*Project)
	pm.byTeam = make(map[string][]string)

	for rows.Next() {
		var p Project
		var tagsJSON string
		var lastScan, createdAt, updatedAt string
		if err := rows.Scan(&p.ID, &p.TeamID, &p.Name, &p.Description, &p.Target, &tagsJSON, &p.ScanCount, &lastScan, &createdAt, &updatedAt); err != nil {
			continue
		}
		json.Unmarshal([]byte(tagsJSON), &p.Tags)
		p.CreatedAt, _ = time.Parse("2006-01-02T15:04:05Z", createdAt)
		p.UpdatedAt, _ = time.Parse("2006-01-02T15:04:05Z", updatedAt)
		if lastScan != "" {
			p.LastScan, _ = time.Parse("2006-01-02T15:04:05Z", lastScan)
		}
		pm.projects[p.ID] = &p
		pm.byTeam[p.TeamID] = append(pm.byTeam[p.TeamID], p.ID)
	}
	return nil
}

func (pm *ProjectManager) saveToDB() error {
	if GlobalEnterpriseDB == nil {
		return nil
	}
	pm.mu.RLock()
	defer pm.mu.RUnlock()

	for _, p := range pm.projects {
		tagsJSON, _ := json.Marshal(p.Tags)
		createdAt := p.CreatedAt.UTC().Format("2006-01-02T15:04:05Z")
		updatedAt := p.UpdatedAt.UTC().Format("2006-01-02T15:04:05Z")
		lastScan := ""
		if !p.LastScan.IsZero() {
			lastScan = p.LastScan.UTC().Format("2006-01-02T15:04:05Z")
		}
		_, err := GlobalEnterpriseDB.Exec(
			`INSERT OR REPLACE INTO enterprise_projects (id, team_id, name, description, target, tags, scan_count, last_scan, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)`,
			p.ID, p.TeamID, p.Name, p.Description, p.Target, string(tagsJSON), p.ScanCount, lastScan, createdAt, updatedAt,
		)
		if err != nil {
			return err
		}
	}
	return nil
}

func (pm *ProjectManager) deleteFromDB(id string) error {
	if GlobalEnterpriseDB == nil {
		return nil
	}
	_, err := GlobalEnterpriseDB.Exec("DELETE FROM enterprise_projects WHERE id = ?", id)
	return err
}

// ── Schedules ─────────────────────────────────────────────

func (sm *Scheduler) LoadFromDB() error {
	if GlobalEnterpriseDB == nil {
		return nil
	}
	rows, err := GlobalEnterpriseDB.Query(
		`SELECT id, scan_interval, scan_type, target, enabled, last_run, next_run, created_at FROM enterprise_schedules`,
	)
	if err != nil {
		return err
	}
	defer rows.Close()

	sm.mu.Lock()
	defer sm.mu.Unlock()

	sm.schedules = make(map[string]*Schedule)

	for rows.Next() {
		var s Schedule
		var lastRun, nextRun, createdAt string
		var enabled int
		if err := rows.Scan(&s.ID, &s.Interval, &s.ScanType, &s.Target, &enabled, &lastRun, &nextRun, &createdAt); err != nil {
			continue
		}
		s.Enabled = enabled != 0
		s.CreatedAt, _ = time.Parse("2006-01-02T15:04:05Z", createdAt)
		if lastRun != "" {
			t, _ := time.Parse("2006-01-02T15:04:05Z", lastRun)
			s.LastRun = t
		}
		if nextRun != "" {
			t, _ := time.Parse("2006-01-02T15:04:05Z", nextRun)
			s.NextRun = t
		}
		sm.schedules[s.ID] = &s
	}
	return nil
}

func (sm *Scheduler) saveToDB() error {
	if GlobalEnterpriseDB == nil {
		return nil
	}
	sm.mu.RLock()
	defer sm.mu.RUnlock()

	for _, s := range sm.schedules {
		lastRun := ""
		if !s.LastRun.IsZero() {
			lastRun = s.LastRun.UTC().Format("2006-01-02T15:04:05Z")
		}
		nextRun := ""
		if !s.NextRun.IsZero() {
			nextRun = s.NextRun.UTC().Format("2006-01-02T15:04:05Z")
		}
		enabled := 0
		if s.Enabled {
			enabled = 1
		}
		createdAt := s.CreatedAt.UTC().Format("2006-01-02T15:04:05Z")
		_, err := GlobalEnterpriseDB.Exec(
			`INSERT OR REPLACE INTO enterprise_schedules (id, scan_interval, scan_type, target, enabled, last_run, next_run, created_at) VALUES (?,?,?,?,?,?,?,?)`,
			s.ID, s.Interval, s.ScanType, s.Target, enabled, lastRun, nextRun, createdAt,
		)
		if err != nil {
			return err
		}
	}
	return nil
}

func (sm *Scheduler) deleteFromDB(id string) error {
	if GlobalEnterpriseDB == nil {
		return nil
	}
	_, err := GlobalEnterpriseDB.Exec("DELETE FROM enterprise_schedules WHERE id = ?", id)
	return err
}

// ── Webhooks ──────────────────────────────────────────────

func (wm *WebhookManager) LoadFromDB() error {
	if GlobalEnterpriseDB == nil {
		return nil
	}
	rows, err := GlobalEnterpriseDB.Query(
		`SELECT id, name, url, secret, events, last_sent, last_error, created_at FROM enterprise_webhooks`,
	)
	if err != nil {
		return err
	}
	defer rows.Close()

	wm.mu.Lock()
	defer wm.mu.Unlock()

	wm.webhooks = make(map[string]*Webhook)

	for rows.Next() {
		var w Webhook
		var eventsJSON, lastSent, createdAt string
		if err := rows.Scan(&w.ID, &w.Name, &w.URL, &w.Secret, &eventsJSON, &lastSent, &w.LastErr, &createdAt); err != nil {
			continue
		}
		json.Unmarshal([]byte(eventsJSON), &w.Events)
		w.Created, _ = time.Parse("2006-01-02T15:04:05Z", createdAt)
		if lastSent != "" {
			t, _ := time.Parse("2006-01-02T15:04:05Z", lastSent)
			w.LastSent = t
		}
		wm.webhooks[w.ID] = &w
	}
	return nil
}

func (wm *WebhookManager) saveToDB() error {
	if GlobalEnterpriseDB == nil {
		return nil
	}
	wm.mu.RLock()
	defer wm.mu.RUnlock()

	for _, w := range wm.webhooks {
		eventsJSON, _ := json.Marshal(w.Events)
		lastSent := ""
		if !w.LastSent.IsZero() {
			lastSent = w.LastSent.UTC().Format("2006-01-02T15:04:05Z")
		}
		createdAt := w.Created.UTC().Format("2006-01-02T15:04:05Z")
		_, err := GlobalEnterpriseDB.Exec(
			`INSERT OR REPLACE INTO enterprise_webhooks (id, name, url, secret, events, last_sent, last_error, created_at) VALUES (?,?,?,?,?,?,?,?)`,
			w.ID, w.Name, w.URL, w.Secret, string(eventsJSON), lastSent, w.LastErr, createdAt,
		)
		if err != nil {
			return err
		}
	}
	return nil
}

func (wm *WebhookManager) deleteFromDB(id string) error {
	if GlobalEnterpriseDB == nil {
		return nil
	}
	_, err := GlobalEnterpriseDB.Exec("DELETE FROM enterprise_webhooks WHERE id = ?", id)
	return err
}

// ── Integrations ──────────────────────────────────────────

type IntegrationConfig struct {
	ID              string `json:"id"`
	IntegrationType string `json:"integration_type"`
	Config          string `json:"config"`
	IsConfigured    bool   `json:"is_configured"`
	CreatedAt       string `json:"created_at"`
	UpdatedAt       string `json:"updated_at"`
}

func SaveIntegrationToDB(itype, config string) error {
	if GlobalEnterpriseDB == nil {
		return nil
	}
	now := time.Now().UTC().Format("2006-01-02T15:04:05Z")
	_, err := GlobalEnterpriseDB.Exec(
		`INSERT OR REPLACE INTO enterprise_integrations (id, integration_type, config, is_configured, updated_at, created_at) VALUES (
			(SELECT id FROM enterprise_integrations WHERE integration_type = ?),
			?, ?, 1, ?,
			COALESCE((SELECT created_at FROM enterprise_integrations WHERE integration_type = ?), ?)
		)`,
		itype, itype, config, now, itype, now,
	)
	return err
}

func LoadIntegrationFromDB(itype string) (*IntegrationConfig, error) {
	if GlobalEnterpriseDB == nil {
		return nil, nil
	}
	var c IntegrationConfig
	var isConf int
	err := GlobalEnterpriseDB.QueryRow(
		`SELECT id, integration_type, config, is_configured, created_at, updated_at FROM enterprise_integrations WHERE integration_type = ?`, itype,
	).Scan(&c.ID, &c.IntegrationType, &c.Config, &isConf, &c.CreatedAt, &c.UpdatedAt)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	c.IsConfigured = isConf != 0
	return &c, nil
}

func LoadJiraIntegrationFromDB() (*JiraIntegration, error) {
	cfg, err := LoadIntegrationFromDB("jira")
	if err != nil || cfg == nil {
		return nil, err
	}
	var ji JiraIntegration
	if err := json.Unmarshal([]byte(cfg.Config), &ji); err != nil {
		return nil, err
	}
	ji.Configured = true
	return &ji, nil
}

func LoadServiceNowIntegrationFromDB() (*ServiceNowIntegration, error) {
	cfg, err := LoadIntegrationFromDB("servicenow")
	if err != nil || cfg == nil {
		return nil, err
	}
	var sn ServiceNowIntegration
	if err := json.Unmarshal([]byte(cfg.Config), &sn); err != nil {
		return nil, err
	}
	sn.Configured = true
	return &sn, nil
}
