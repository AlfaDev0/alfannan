package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestConfigDefaults(t *testing.T) {
	if CFG.Threads != 200 {
		t.Errorf("expected Threads=200, got %d", CFG.Threads)
	}
	if CFG.Timeout != 10 {
		t.Errorf("expected Timeout=10, got %d", CFG.Timeout)
	}
	if CFG.Delay != 0 {
		t.Errorf("expected Delay=0, got %d", CFG.Delay)
	}
	if CFG.OutputDir != "Alfannan_Reports" {
		t.Errorf("expected OutputDir=Alfannan_Reports, got %s", CFG.OutputDir)
	}
	if CFG.DeepScan != false {
		t.Errorf("expected DeepScan=false, got %v", CFG.DeepScan)
	}
	if CFG.StealthMode != false {
		t.Errorf("expected StealthMode=false, got %v", CFG.StealthMode)
	}
	if CFG.Verbose != false {
		t.Errorf("expected Verbose=false, got %v", CFG.Verbose)
	}
	if CFG.PortRange != "common" {
		t.Errorf("expected PortRange=common, got %s", CFG.PortRange)
	}
	if CFG.MaxSubdomains != 2000 {
		t.Errorf("expected MaxSubdomains=2000, got %d", CFG.MaxSubdomains)
	}
}

func TestLoadFile(t *testing.T) {
	cfg := &Config{}
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "config.json")

	data := map[string]interface{}{
		"threads":    100,
		"timeout":    30,
		"output_dir": "/tmp/reports",
	}
	b, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0644); err != nil {
		t.Fatal(err)
	}

	if err := cfg.LoadFile(path); err != nil {
		t.Fatalf("LoadFile failed: %v", err)
	}
	if cfg.Threads != 100 {
		t.Errorf("expected Threads=100, got %d", cfg.Threads)
	}
	if cfg.Timeout != 30 {
		t.Errorf("expected Timeout=30, got %d", cfg.Timeout)
	}
	if cfg.OutputDir != "/tmp/reports" {
		t.Errorf("expected OutputDir=/tmp/reports, got %s", cfg.OutputDir)
	}
}

func TestLoadFile_NotFound(t *testing.T) {
	cfg := &Config{}
	err := cfg.LoadFile("/nonexistent/path.json")
	if err == nil {
		t.Fatal("expected error for missing file, got nil")
	}
}

func TestEnsureOutputDir(t *testing.T) {
	cfg := &Config{OutputDir: filepath.Join(t.TempDir(), "test_output")}
	if err := cfg.EnsureOutputDir(); err != nil {
		t.Fatalf("EnsureOutputDir failed: %v", err)
	}
	if info, err := os.Stat(cfg.OutputDir); err != nil {
		t.Fatalf("output dir should exist: %v", err)
	} else if !info.IsDir() {
		t.Fatal("output path is not a directory")
	}
}

func TestEnsureOutputDir_AlreadyExists(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "existing")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{OutputDir: dir}
	if err := cfg.EnsureOutputDir(); err != nil {
		t.Fatalf("EnsureOutputDir on existing dir should succeed: %v", err)
	}
}

func TestReportPath(t *testing.T) {
	cfg := &Config{OutputDir: "/tmp/reports"}
	got := cfg.ReportPath("scan1", "html")
	want := "/tmp/reports/scan1.html"
	if got != want {
		t.Errorf("expected %s, got %s", want, got)
	}
}

func TestReportPath_JsonExtension(t *testing.T) {
	cfg := &Config{OutputDir: "/tmp/reports"}
	got := cfg.ReportPath("results", "json")
	want := "/tmp/reports/results.json"
	if got != want {
		t.Errorf("expected %s, got %s", want, got)
	}
}
