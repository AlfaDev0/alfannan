package database

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func newTestDB(t *testing.T) *DB {
	t.Helper()
	dir := t.TempDir()
	db, err := New(dir)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	return db
}

func TestNewDB(t *testing.T) {
	dir := t.TempDir()
	db, err := New(dir)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer db.Close()

	if db.conn == nil {
		t.Fatal("expected non-nil connection")
	}
	if db.path == "" {
		t.Fatal("expected non-empty path")
	}
	if _, err := os.Stat(db.path); err != nil {
		t.Fatalf("db file should exist: %v", err)
	}
}

func TestNewDB_CreatesDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "nested", "dir")
	db, err := New(dir)
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}
	defer db.Close()
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("directory should have been created: %v", err)
	}
}

func TestSaveAndGetHistory(t *testing.T) {
	db := newTestDB(t)
	defer db.Close()

	target := "example.com"
	summary := map[string]int{"open_ports": 3, "vulns": 1}
	if err := db.SaveScan(target, 75, "medium", 120, summary); err != nil {
		t.Fatalf("SaveScan failed: %v", err)
	}

	history, err := db.GetHistory(target, 10)
	if err != nil {
		t.Fatalf("GetHistory failed: %v", err)
	}
	if len(history) != 1 {
		t.Fatalf("expected 1 history entry, got %d", len(history))
	}

	h := history[0]
	if h.Target != target {
		t.Errorf("expected target=%s, got %s", target, h.Target)
	}
	if h.RiskScore != 75 {
		t.Errorf("expected RiskScore=75, got %d", h.RiskScore)
	}
	if h.RiskLevel != "medium" {
		t.Errorf("expected RiskLevel=medium, got %s", h.RiskLevel)
	}
	if h.Duration != 120 {
		t.Errorf("expected Duration=120, got %d", h.Duration)
	}
	if h.ID <= 0 {
		t.Errorf("expected positive ID, got %d", h.ID)
	}
	if h.ScanDate.IsZero() {
		t.Error("expected non-zero ScanDate")
	}
}

func TestGetHistory_Empty(t *testing.T) {
	db := newTestDB(t)
	defer db.Close()

	history, err := db.GetHistory("nonexistent.com", 10)
	if err != nil {
		t.Fatalf("GetHistory failed: %v", err)
	}
	if len(history) != 0 {
		t.Fatalf("expected empty history, got %d entries", len(history))
	}
}

func TestGetHistory_Limit(t *testing.T) {
	db := newTestDB(t)
	defer db.Close()

	target := "limit-test.com"
	for i := 0; i < 5; i++ {
		time.Sleep(time.Millisecond)
		if err := db.SaveScan(target, 10, "low", 0, nil); err != nil {
			t.Fatalf("SaveScan failed: %v", err)
		}
	}

	history, err := db.GetHistory(target, 3)
	if err != nil {
		t.Fatalf("GetHistory failed: %v", err)
	}
	if len(history) != 3 {
		t.Fatalf("expected 3 history entries, got %d", len(history))
	}

	for i := 1; i < len(history); i++ {
		if history[i].ScanDate.After(history[i-1].ScanDate) {
			t.Error("expected history sorted by scan_date DESC")
		}
	}
}

func TestCompare(t *testing.T) {
	db := newTestDB(t)
	defer db.Close()

	target := "compare-test.com"
	summary1 := map[string]int{"ports": 5, "vulns": 2}
	summary2 := map[string]int{"ports": 8, "vulns": 1, "services": 3}

	if err := db.SaveScan(target, 50, "low", 100, summary1); err != nil {
		t.Fatalf("SaveScan 1 failed: %v", err)
	}
	time.Sleep(2 * time.Second)
	if err := db.SaveScan(target, 80, "medium", 150, summary2); err != nil {
		t.Fatalf("SaveScan 2 failed: %v", err)
	}

	cmp, err := db.Compare(target)
	if err != nil {
		t.Fatalf("Compare failed: %v", err)
	}

	if cmp.Target != target {
		t.Errorf("expected Target=%s, got %s", target, cmp.Target)
	}

	if cmp.OldScore != 50 {
		t.Errorf("expected OldScore=50, got %d", cmp.OldScore)
	}
	if cmp.NewScore != 80 {
		t.Errorf("expected NewScore=80, got %d", cmp.NewScore)
	}
	if cmp.OldLevel != "low" {
		t.Errorf("expected OldLevel=low, got %s", cmp.OldLevel)
	}
	if cmp.NewLevel != "medium" {
		t.Errorf("expected NewLevel=medium, got %s", cmp.NewLevel)
	}

	if cmp.Changes == nil {
		t.Fatal("expected non-nil Changes map")
	}

	if p, ok := cmp.Changes["ports"]; !ok {
		t.Error("expected 'ports' in changes")
	} else {
		if p.Old != 8 || p.New != 5 || p.Diff != -3 {
			t.Errorf("ports diff: expected (8,5,-3), got (%d,%d,%d)", p.Old, p.New, p.Diff)
		}
	}
	if v, ok := cmp.Changes["vulns"]; !ok {
		t.Error("expected 'vulns' in changes")
	} else {
		if v.Old != 1 || v.New != 2 || v.Diff != 1 {
			t.Errorf("vulns diff: expected (1,2,1), got (%d,%d,%d)", v.Old, v.New, v.Diff)
		}
	}
	if s, ok := cmp.Changes["services"]; !ok {
		t.Error("expected 'services' in changes")
	} else {
		if s.Old != 3 || s.New != 0 || s.Diff != -3 {
			t.Errorf("services diff: expected (3,0,-3), got (%d,%d,%d)", s.Old, s.New, s.Diff)
		}
	}
}

func TestCompare_NotEnoughScans(t *testing.T) {
	db := newTestDB(t)
	defer db.Close()

	target := "lonely.com"
	if err := db.SaveScan(target, 10, "low", 0, nil); err != nil {
		t.Fatalf("SaveScan failed: %v", err)
	}

	_, err := db.Compare(target)
	if err == nil {
		t.Fatal("expected error for single scan, got nil")
	}
}

func TestCompare_NoScans(t *testing.T) {
	db := newTestDB(t)
	defer db.Close()

	_, err := db.Compare("absent.com")
	if err == nil {
		t.Fatal("expected error for no scans, got nil")
	}
}

func TestSaveScan_NilSummary(t *testing.T) {
	db := newTestDB(t)
	defer db.Close()

	if err := db.SaveScan("nil-test.com", 0, "info", 0, nil); err != nil {
		t.Fatalf("SaveScan with nil summary failed: %v", err)
	}

	history, err := db.GetHistory("nil-test.com", 1)
	if err != nil {
		t.Fatalf("GetHistory failed: %v", err)
	}
	if len(history) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(history))
	}
}

func TestClose(t *testing.T) {
	db := newTestDB(t)
	if err := db.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}
}
