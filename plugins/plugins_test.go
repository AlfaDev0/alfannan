package plugins

import (
	"context"
	"testing"

	"alfannan/framework"
)

func TestCloudScannerModule(t *testing.T) {
	m := &CloudScanner{}
	info := m.Info()
	if info.Name == "" {
		t.Fatal("CloudScanner name should not be empty")
	}
	if info.ID != "cloud-scanner" {
		t.Fatalf("expected cloud-scanner, got %s", info.ID)
	}
}

func TestCloudScannerInit(t *testing.T) {
	m := &CloudScanner{}
	err := m.Init(context.Background())
	if err != nil {
		t.Fatalf("init: %v", err)
	}
	if m.status != framework.StatusActive {
		t.Fatalf("expected active, got %s", m.status)
	}
}

func TestCloudScannerStatus(t *testing.T) {
	m := &CloudScanner{}
	m.Init(context.Background())
	status := m.Status()
	if status == "" {
		t.Fatal("status should not be empty")
	}
	if status != framework.StatusActive {
		t.Fatalf("expected active, got %s", status)
	}
}

func TestCloudScannerOptions(t *testing.T) {
	m := &CloudScanner{}
	opts := m.Options()
	if opts == nil {
		t.Fatal("options should not be nil")
	}
}

func TestCloudScannerValidate(t *testing.T) {
	m := &CloudScanner{}
	err := m.Validate(nil)
	if err != nil {
		t.Logf("validate result: %v", err)
	}
}

func TestADExploitModule(t *testing.T) {
	m := &ADExploit{}
	info := m.Info()
	if info.Name == "" {
		t.Fatal("ADExploit name should not be empty")
	}
}

func TestAPIScannerModule(t *testing.T) {
	m := &APIScanner{}
	info := m.Info()
	if info.Name == "" {
		t.Fatal("APIScanner name should not be empty")
	}
}

func TestMobileScannerModule(t *testing.T) {
	m := &MobileScanner{}
	info := m.Info()
	if info.Name == "" {
		t.Fatal("MobileScanner name should not be empty")
	}
}

func TestIoTScannerModule(t *testing.T) {
	m := &IoTScanner{}
	info := m.Info()
	if info.Name == "" {
		t.Fatal("IoTScanner name should not be empty")
	}
}

func TestCVEScannerModule(t *testing.T) {
	m := &CVEScanner{}
	info := m.Info()
	if info.Name == "" {
		t.Fatal("CVEScanner name should not be empty")
	}
}

func TestReportExporterModule(t *testing.T) {
	m := &ReportExporter{}
	info := m.Info()
	if info.Name == "" {
		t.Fatal("ReportExporter name should not be empty")
	}
}

func TestWordPressScannerModule(t *testing.T) {
	m := &WordPressScanner{}
	info := m.Info()
	if info.Name == "" {
		t.Fatal("WordPressScanner name should not be empty")
	}
}

func TestDockerScannerModule(t *testing.T) {
	m := &DockerScanner{}
	info := m.Info()
	if info.Name == "" {
		t.Fatal("DockerScanner name should not be empty")
	}
}

func TestCryptoCheckerModule(t *testing.T) {
	m := &CryptoChecker{}
	info := m.Info()
	if info.Name == "" {
		t.Fatal("CryptoChecker name should not be empty")
	}
}

func TestQaherCustomScanModule(t *testing.T) {
	m := &QaherCustomScan{}
	info := m.Info()
	if info.Name == "" {
		t.Fatal("QaherCustomScan name should not be empty")
	}
	if info.Author != "Ahmed Ayman Fikry" {
		t.Fatalf("expected Ahmed Ayman Fikry, got %s", info.Author)
	}
}

func TestAllPluginsImplementModule(t *testing.T) {
	plugins := []framework.Module{
		&CloudScanner{},
		&ADExploit{},
		&APIScanner{},
		&MobileScanner{},
		&IoTScanner{},
		&CVEScanner{},
		&ReportExporter{},
		&WordPressScanner{},
		&DockerScanner{},
		&CryptoChecker{},
		&QaherCustomScan{},
	}

	for _, p := range plugins {
		t.Run(p.Info().Name, func(t *testing.T) {
			info := p.Info()
			if info.ID == "" {
				t.Fatal("ID should not be empty")
			}
			if info.Name == "" {
				t.Fatal("Name should not be empty")
			}
			if info.Version == "" {
				t.Fatal("Version should not be empty")
			}
			if info.Type == "" {
				t.Fatal("Type should not be empty")
			}
			p.Init(context.Background())
			status := p.Status()
			if status == "" {
				t.Fatal("Status() should not be empty")
			}
		})
	}
}

func TestAllPluginsInit(t *testing.T) {
	plugins := []framework.Module{
		&CloudScanner{},
		&ADExploit{},
		&APIScanner{},
		&MobileScanner{},
		&IoTScanner{},
		&CVEScanner{},
		&ReportExporter{},
		&WordPressScanner{},
		&DockerScanner{},
		&CryptoChecker{},
		&QaherCustomScan{},
	}

	for _, p := range plugins {
		t.Run(p.Info().Name, func(t *testing.T) {
			err := p.Init(context.Background())
			if err != nil {
				t.Fatalf("Init error: %v", err)
			}
		})
	}
}

func TestAllPluginsStop(t *testing.T) {
	plugins := []framework.Module{
		&CloudScanner{},
		&ADExploit{},
		&APIScanner{},
		&MobileScanner{},
		&IoTScanner{},
		&CVEScanner{},
		&ReportExporter{},
		&WordPressScanner{},
		&DockerScanner{},
		&CryptoChecker{},
		&QaherCustomScan{},
	}

	for _, p := range plugins {
		t.Run(p.Info().Name, func(t *testing.T) {
			err := p.Stop(context.Background())
			if err != nil {
				t.Fatalf("Stop error: %v", err)
			}
		})
	}
}
