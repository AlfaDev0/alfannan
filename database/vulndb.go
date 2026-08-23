package database

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	_ "github.com/mattn/go-sqlite3"
)

type CVERecord struct {
	ID          string   `json:"id"`
	CVSS        float64  `json:"cvss"`
	Severity    string   `json:"severity"`
	Description string   `json:"description"`
	Affected    []string `json:"affected"`
	PoC         string   `json:"poc"`
	PoCType     string   `json:"poc_type"`
	CWE         string   `json:"cwe"`
	Published   string   `json:"published"`
	Remediation string   `json:"remediation"`
}

type VulnDB struct {
	conn *sql.DB
	path string
}

func NewVulnDB(outputDir string) (*VulnDB, error) {
	dbPath := filepath.Join(outputDir, "vulndb.db")
	conn, err := sql.Open("sqlite3", dbPath+"?_journal_mode=WAL&_busy_timeout=5000")
	if err != nil {
		return nil, fmt.Errorf("open vulndb: %v", err)
	}
	db := &VulnDB{conn: conn, path: dbPath}
	if err := db.init(); err != nil {
		return nil, fmt.Errorf("init vulndb: %v", err)
	}
	return db, nil
}

func (db *VulnDB) init() error {
	schema := `
	CREATE TABLE IF NOT EXISTS vulnerabilities (
		id TEXT PRIMARY KEY,
		cvss REAL,
		severity TEXT,
		description TEXT,
		affected TEXT,
		poc TEXT,
		poc_type TEXT,
		cwe TEXT,
		published TEXT,
		remediation TEXT
	);
	CREATE INDEX IF NOT EXISTS idx_vuln_id ON vulnerabilities(id);
	CREATE INDEX IF NOT EXISTS idx_vuln_severity ON vulnerabilities(severity);
	CREATE INDEX IF NOT EXISTS idx_vuln_cvss ON vulnerabilities(cvss);
	`
	_, err := db.conn.Exec(schema)
	return err
}

func (db *VulnDB) InsertCVE(record CVERecord) error {
	affectedJSON, _ := json.Marshal(record.Affected)
	_, err := db.conn.Exec(
		`INSERT OR REPLACE INTO vulnerabilities (id, cvss, severity, description, affected, poc, poc_type, cwe, published, remediation)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		record.ID, record.CVSS, record.Severity, record.Description,
		string(affectedJSON), record.PoC, record.PoCType, record.CWE,
		record.Published, record.Remediation,
	)
	return err
}

func (db *VulnDB) SearchCVE(query string) ([]CVERecord, error) {
	like := "%" + query + "%"
	rows, err := db.conn.Query(
		`SELECT id, cvss, severity, description, affected, poc, poc_type, cwe, published, remediation
		FROM vulnerabilities WHERE id LIKE ? OR description LIKE ? OR affected LIKE ?
		ORDER BY cvss DESC LIMIT 50`,
		like, like, like,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanCVEs(rows)
}

func (db *VulnDB) GetByCVE(id string) (*CVERecord, error) {
	row := db.conn.QueryRow(
		`SELECT id, cvss, severity, description, affected, poc, poc_type, cwe, published, remediation
		FROM vulnerabilities WHERE id = ?`, id,
	)
	rec, err := scanCVE(row)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	return rec, nil
}

func (db *VulnDB) GetTopCVEs(limit int) ([]CVERecord, error) {
	rows, err := db.conn.Query(
		`SELECT id, cvss, severity, description, affected, poc, poc_type, cwe, published, remediation
		FROM vulnerabilities ORDER BY cvss DESC LIMIT ?`, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanCVEs(rows)
}

func (db *VulnDB) GetBySoftware(software string) ([]CVERecord, error) {
	like := "%" + software + "%"
	rows, err := db.conn.Query(
		`SELECT id, cvss, severity, description, affected, poc, poc_type, cwe, published, remediation
		FROM vulnerabilities WHERE affected LIKE ?
		ORDER BY cvss DESC LIMIT 50`, like,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanCVEs(rows)
}

func (db *VulnDB) Count() (int, error) {
	var count int
	err := db.conn.QueryRow("SELECT COUNT(*) FROM vulnerabilities").Scan(&count)
	return count, err
}

func (db *VulnDB) Close() error {
	return db.conn.Close()
}

type scannable interface {
	Scan(dest ...interface{}) error
}

func scanCVE(row scannable) (*CVERecord, error) {
	var r CVERecord
	var affectedJSON string
	err := row.Scan(&r.ID, &r.CVSS, &r.Severity, &r.Description,
		&affectedJSON, &r.PoC, &r.PoCType, &r.CWE, &r.Published, &r.Remediation)
	if err != nil {
		return nil, err
	}
	json.Unmarshal([]byte(affectedJSON), &r.Affected)
	return &r, nil
}

func scanCVEs(rows *sql.Rows) ([]CVERecord, error) {
	var results []CVERecord
	for rows.Next() {
		var r CVERecord
		var affectedJSON string
		err := rows.Scan(&r.ID, &r.CVSS, &r.Severity, &r.Description,
			&affectedJSON, &r.PoC, &r.PoCType, &r.CWE, &r.Published, &r.Remediation)
		if err != nil {
			continue
		}
		json.Unmarshal([]byte(affectedJSON), &r.Affected)
		results = append(results, r)
	}
	return results, nil
}

func (r *CVERecord) Display() string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("\033[1;36m%s\033[0m\n", r.ID))
	b.WriteString(fmt.Sprintf("  CVSS: \033[1;33m%.1f\033[0m | Severity: %s\n", r.CVSS, severityColor(r.Severity, r.Severity)))
	b.WriteString(fmt.Sprintf("  CWE: %s | Published: %s\n", r.CWE, r.Published))
	b.WriteString(fmt.Sprintf("  \033[1mDescription:\033[0m %s\n", r.Description))
	if len(r.Affected) > 0 {
		b.WriteString(fmt.Sprintf("  \033[1mAffected:\033[0m %s\n", strings.Join(r.Affected, ", ")))
	}
	if r.PoC != "" {
		b.WriteString(fmt.Sprintf("  \033[1mPoC:\033[0m [%s] %s\n", r.PoCType, r.PoC))
	}
	if r.Remediation != "" {
		b.WriteString(fmt.Sprintf("  \033[1;32mRemediation:\033[0m %s\n", r.Remediation))
	}
	return b.String()
}

func severityColor(severity, text string) string {
	switch strings.ToLower(severity) {
	case "critical":
		return fmt.Sprintf("\033[1;31m%s\033[0m", text)
	case "high":
		return fmt.Sprintf("\033[1;33m%s\033[0m", text)
	case "medium":
		return fmt.Sprintf("\033[1;93m%s\033[0m", text)
	case "low":
		return fmt.Sprintf("\033[1;34m%s\033[0m", text)
	default:
		return text
	}
}
