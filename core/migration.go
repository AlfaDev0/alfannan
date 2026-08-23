package core

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
)

func RunDatabaseMigrations() error {
	outputDir := CFG.OutputDir
	if outputDir == "" {
		outputDir = "Alfannan_Reports"
	}
	os.MkdirAll(outputDir, 0755)

	dbPath := filepath.Join(outputDir, "alfannan.db")
	db, err := sql.Open("sqlite3", dbPath+"?_journal_mode=WAL")
	if err != nil {
		return fmt.Errorf("open db: %w", err)
	}
	defer db.Close()

	migrations := []struct {
		name string
		sql  string
	}{
		{
			name: "001_create_enterprise_tables",
			sql: `CREATE TABLE IF NOT EXISTS tenants (
				id TEXT PRIMARY KEY, name TEXT UNIQUE, domain TEXT,
				plan TEXT DEFAULT 'enterprise', settings TEXT DEFAULT '{}',
				created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
			);
			CREATE TABLE IF NOT EXISTS users (
				id TEXT PRIMARY KEY, tenant_id TEXT REFERENCES tenants(id),
				email TEXT UNIQUE, password_hash TEXT, display_name TEXT,
				role TEXT DEFAULT 'viewer', mfa_enabled INTEGER DEFAULT 0,
				is_active INTEGER DEFAULT 1, last_login TIMESTAMP,
				created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
			);
			CREATE TABLE IF NOT EXISTS api_keys (
				id TEXT PRIMARY KEY, user_id TEXT REFERENCES users(id),
				name TEXT, key_hash TEXT, key_prefix TEXT,
				scopes TEXT DEFAULT '[]', expires_at TIMESTAMP,
				is_active INTEGER DEFAULT 1, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
			);
			CREATE TABLE IF NOT EXISTS audit_events (
				id TEXT PRIMARY KEY, event_type TEXT, user_id TEXT,
				username TEXT, target TEXT, detail TEXT,
				severity TEXT DEFAULT 'info', metadata TEXT DEFAULT '{}',
				created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
			);
			CREATE INDEX IF NOT EXISTS idx_audit_type ON audit_events(event_type);
			CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_events(created_at);`,
		},
		{
			name: "002_create_scan_tables",
			sql: `CREATE TABLE IF NOT EXISTS scans (
				id TEXT PRIMARY KEY, target TEXT, scan_type TEXT,
				status TEXT DEFAULT 'pending', progress REAL DEFAULT 0,
				config TEXT DEFAULT '{}', results TEXT DEFAULT '{}',
				created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
				completed_at TIMESTAMP
			);
			CREATE TABLE IF NOT EXISTS compliance_reports (
				id TEXT PRIMARY KEY, framework TEXT, status TEXT DEFAULT 'pending',
				score REAL, controls TEXT DEFAULT '{}', summary TEXT,
				generated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
			);
			CREATE TABLE IF NOT EXISTS notifications (
				id TEXT PRIMARY KEY, user_id TEXT, title TEXT, body TEXT,
				type TEXT DEFAULT 'info', is_read INTEGER DEFAULT 0,
				data TEXT DEFAULT '{}', created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
			);`,
		},
		{
			name: "003_create_distributed_tables",
			sql: `CREATE TABLE IF NOT EXISTS distributed_tasks (
				id TEXT PRIMARY KEY, task_type TEXT, payload TEXT DEFAULT '{}',
				assigned_to TEXT, status TEXT DEFAULT 'pending',
				priority INTEGER DEFAULT 0, result TEXT DEFAULT '{}',
				error TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
			);
			CREATE TABLE IF NOT EXISTS push_devices (
				id TEXT PRIMARY KEY, user_id TEXT, platform TEXT,
				device_token TEXT, device_name TEXT, is_active INTEGER DEFAULT 1,
				last_seen TIMESTAMP, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
			);
			CREATE TABLE IF NOT EXISTS ml_training_records (
				id TEXT PRIMARY KEY, features TEXT, label INTEGER,
				predicted_label INTEGER, score REAL, model_version TEXT,
				created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
			);`,
		},
		{
			name: "004_create_enterprise_managers_tables",
			sql: `CREATE TABLE IF NOT EXISTS enterprise_projects (
				id TEXT PRIMARY KEY,
				team_id TEXT NOT NULL DEFAULT '',
				name TEXT NOT NULL,
				description TEXT DEFAULT '',
				target TEXT DEFAULT '',
				tags TEXT DEFAULT '[]',
				scan_count INTEGER DEFAULT 0,
				last_scan TIMESTAMP,
				created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
				updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
			);
			CREATE TABLE IF NOT EXISTS enterprise_schedules (
				id TEXT PRIMARY KEY,
				scan_interval TEXT NOT NULL,
				scan_type TEXT NOT NULL DEFAULT 'quick',
				target TEXT NOT NULL,
				enabled INTEGER DEFAULT 1,
				last_run TIMESTAMP,
				next_run TIMESTAMP,
				created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
			);
			CREATE TABLE IF NOT EXISTS enterprise_webhooks (
				id TEXT PRIMARY KEY,
				name TEXT NOT NULL,
				url TEXT NOT NULL,
				secret TEXT DEFAULT '',
				events TEXT DEFAULT '[]',
				last_sent TIMESTAMP,
				last_error TEXT,
				created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
			);
			CREATE TABLE IF NOT EXISTS enterprise_integrations (
				id TEXT PRIMARY KEY,
				integration_type TEXT NOT NULL,
				config TEXT NOT NULL DEFAULT '{}',
				is_configured INTEGER DEFAULT 0,
				created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
				updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
			);`,
		},
	}

	for _, m := range migrations {
		fmt.Printf("    %sApplying %s...%s ", BrightBlack, m.name, Reset)
		if _, err := db.Exec(m.sql); err != nil {
			fmt.Printf("%sFAILED%s\n", Red, Reset)
			return fmt.Errorf("%s: %w", m.name, err)
		}
		fmt.Printf("%sOK%s\n", Green, Reset)
	}

	return nil
}
