package database

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

type DB struct {
	conn *sql.DB
	path string
}

type ScanHistory struct {
	ID        int       `json:"id"`
	Target    string    `json:"target"`
	ScanDate  time.Time `json:"scan_date"`
	Duration  int       `json:"duration_sec"`
	RiskScore int       `json:"risk_score"`
	RiskLevel string    `json:"risk_level"`
}

type Comparison struct {
	Target      string          `json:"target"`
	OldScore    int             `json:"old_score"`
	NewScore    int             `json:"new_score"`
	OldLevel    string          `json:"old_level"`
	NewLevel    string          `json:"new_level"`
	Changes     map[string]Diff `json:"changes,omitempty"`
}

type Diff struct {
	Old  int `json:"old"`
	New  int `json:"new"`
	Diff int `json:"diff"`
}

func New(outputDir string) (*DB, error) {
	if err := os.MkdirAll(outputDir, 0755); err != nil {
		return nil, fmt.Errorf("mkdir: %v", err)
	}

	dbPath := filepath.Join(outputDir, "tammam_history.db")
	conn, err := sql.Open("sqlite3", dbPath+"?_journal_mode=WAL&_busy_timeout=5000")
	if err != nil {
		return nil, fmt.Errorf("open db: %v", err)
	}

	db := &DB{conn: conn, path: dbPath}
	if err := db.init(); err != nil {
		return nil, fmt.Errorf("init db: %v", err)
	}

	return db, nil
}

func (db *DB) init() error {
	schema := `
	CREATE TABLE IF NOT EXISTS scans (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		target TEXT NOT NULL,
		scan_date TEXT NOT NULL,
		duration_sec INTEGER,
		risk_score INTEGER,
		risk_level TEXT,
		summary TEXT
	);
	CREATE INDEX IF NOT EXISTS idx_scans_target ON scans(target);
	CREATE INDEX IF NOT EXISTS idx_scans_date ON scans(scan_date);

	CREATE TABLE IF NOT EXISTS vulnerabilities (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		scan_id INTEGER NOT NULL,
		vuln_type TEXT NOT NULL,
		severity TEXT NOT NULL,
		detail TEXT,
		port INTEGER,
		target TEXT,
		remediation TEXT,
		created_at TEXT NOT NULL DEFAULT (datetime('now')),
		FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
	);
	CREATE INDEX IF NOT EXISTS idx_vulns_scan ON vulnerabilities(scan_id);
	CREATE INDEX IF NOT EXISTS idx_vulns_severity ON vulnerabilities(severity);

	CREATE TABLE IF NOT EXISTS evidence (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		scan_id INTEGER NOT NULL,
		vuln_id INTEGER,
		data BLOB NOT NULL,
		content_type TEXT DEFAULT 'application/octet-stream',
		description TEXT,
		created_at TEXT NOT NULL DEFAULT (datetime('now')),
		FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE,
		FOREIGN KEY (vuln_id) REFERENCES vulnerabilities(id) ON DELETE SET NULL
	);
	CREATE INDEX IF NOT EXISTS idx_evidence_scan ON evidence(scan_id);
	`
	_, err := db.conn.Exec(schema)
	return err
}

func (db *DB) AddEvidence(scanID int, data []byte) (int64, error) {
	stmt, err := db.conn.Prepare(
		"INSERT INTO evidence (scan_id, data, content_type, description) VALUES (?, ?, ?, ?)",
	)
	if err != nil {
		return 0, fmt.Errorf("prepare statement: %w", err)
	}
	defer stmt.Close()

	result, err := stmt.Exec(scanID, data, "application/octet-stream", "scan evidence")
	if err != nil {
		return 0, fmt.Errorf("insert evidence: %w", err)
	}

	return result.LastInsertId()
}

func (db *DB) SaveScan(target string, riskScore int, riskLevel string, duration int, summary map[string]int) error {
	summaryJSON, _ := json.Marshal(summary)
	_, err := db.conn.Exec(
		"INSERT INTO scans (target, scan_date, duration_sec, risk_score, risk_level, summary) VALUES (?, ?, ?, ?, ?, ?)",
		target, time.Now().UTC().Format(time.RFC3339), duration, riskScore, riskLevel, string(summaryJSON),
	)
	return err
}

func (db *DB) GetHistory(target string, limit int) ([]ScanHistory, error) {
	rows, err := db.conn.Query(
		"SELECT id, target, scan_date, duration_sec, risk_score, risk_level FROM scans WHERE target = ? ORDER BY scan_date DESC LIMIT ?",
		target, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var history []ScanHistory
	for rows.Next() {
		var h ScanHistory
		var dateStr string
		if err := rows.Scan(&h.ID, &h.Target, &dateStr, &h.Duration, &h.RiskScore, &h.RiskLevel); err != nil {
			continue
		}
		h.ScanDate, _ = time.Parse(time.RFC3339, dateStr)
		history = append(history, h)
	}
	return history, nil
}

func (db *DB) Compare(target string) (*Comparison, error) {
	history, err := db.GetHistory(target, 2)
	if err != nil {
		return nil, err
	}
	if len(history) < 2 {
		return nil, fmt.Errorf("need at least 2 scans for %s", target)
	}

	// We need the summaries to compute changes
	rows, err := db.conn.Query(
		"SELECT summary FROM scans WHERE target = ? ORDER BY scan_date DESC LIMIT 2", target,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var summaries []map[string]int
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			continue
		}
		var m map[string]int
		json.Unmarshal([]byte(s), &m)
		summaries = append(summaries, m)
	}

	changes := map[string]Diff{}
	if len(summaries) == 2 {
		allKeys := map[string]bool{}
		for k := range summaries[0] {
			allKeys[k] = true
		}
		for k := range summaries[1] {
			allKeys[k] = true
		}
		for k := range allKeys {
			oldVal := summaries[0][k]
			newVal := summaries[1][k]
			changes[k] = Diff{Old: oldVal, New: newVal, Diff: newVal - oldVal}
		}
	}

	// Get the levels from history (history[0] is newest, history[1] is older)
	// Wait - we want old -> new, so history[1] is old, history[0] is new
	return &Comparison{
		Target:   target,
		OldScore: history[1].RiskScore,
		NewScore: history[0].RiskScore,
		OldLevel: history[1].RiskLevel,
		NewLevel: history[0].RiskLevel,
		Changes:  changes,
	}, nil
}

func (db *DB) Close() error {
	return db.conn.Close()
}
