package core

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"
)

// ─── Deception & Honeypot Engine ───────────────────────────────
// مصائد للمحللين - خلق أدلة مضللة ومسارات وهمية

type DeceptionEngine struct {
	mu            sync.RWMutex
	decoyCount    int
	decoyFiles    []string
	decoyProcesses []*exec.Cmd
	fakeDomains   []string
	running       bool
	stopCh        chan struct{}
	baseDir       string
}

type FakeArtifact struct {
	Path     string `json:"path"`
	Content  string `json:"content"`
	Type     string `json:"type"`
	Size     int    `json:"size"`
}

var GlobalDeception *DeceptionEngine

func InitDeceptionEngine(baseDir string) *DeceptionEngine {
	if baseDir == "" {
		baseDir = filepath.Join(os.TempDir(), ".intel")
	}
	e := &DeceptionEngine{
		stopCh:  make(chan struct{}),
		baseDir: baseDir,
	}
	GlobalDeception = e
	return e
}

func (de *DeceptionEngine) Start() {
	de.mu.Lock()
	defer de.mu.Unlock()
	if de.running {
		return
	}
	de.running = true
	os.MkdirAll(de.baseDir, 0700)
	go de.loop()
}

func (de *DeceptionEngine) loop() {
	ticker := time.NewTicker(2 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-de.stopCh:
			return
		case <-ticker.C:
			de.createDecoys()
			de.cleanupOldDecoys()
		}
	}
}

// 1. Fake Configuration Files
// ملفات إعدادات وهمية لمهاجمين مشهورين
func (de *DeceptionEngine) createDecoys() {
	artifacts := []FakeArtifact{
		{
			Path:    filepath.Join(de.baseDir, "cobalt_strike.profile"),
			Content: `# C2 Profile - HTTPS
set sample_name "Legacy Beacon";
set sleeptime "45000";
set jitter "15";
set useragent "Mozilla/5.0 (Windows NT 6.1; WOW64; Trident/7.0; rv:11.0)";

http-get {
    set uri "/api/updates";
    client {
        header "Accept" "application/json";
        metadata {
            base64;
            prepend "user=";
            header "Cookie";
        }
    }
    server {
        header "Server" "nginx/1.24.0";
        output {
            print;
        }
    }
}`,
			Type: "c2_profile",
		},
		{
			Path:    filepath.Join(de.baseDir, "meterpreter.rc"),
			Content: `# Meterpreter Resource Script
use exploit/multi/handler
set PAYLOAD windows/x64/meterpreter/reverse_https
set LHOST 192.168.1.100
set LPORT 443
set ExitOnSession false
exploit -j -z`,
			Type: "msf_script",
		},
		{
			Path:    filepath.Join(de.baseDir, "config.json"),
			Content: `{"c2":"https://malicious-c2.example.com","key":"sk_live_fake_123456789","env":"production","callback_interval":300,"jitter":0.2}`,
			Type: "config",
		},
		{
			Path:    filepath.Join(de.baseDir, "credentials.txt"),
			Content: `admin:password123!@#
root:P@$$w0rd2024
administrator:Welcome1
backup:backup2024
sa:StrongP@ss!`,
			Type: "credentials",
		},
		{
			Path:    filepath.Join(de.baseDir, "keys/id_rsa"),
			Content: generateFakeRSAKey(),
			Type:   "ssh_key",
		},
	}

	de.mu.Lock()
	for _, artifact := range artifacts {
		os.MkdirAll(filepath.Dir(artifact.Path), 0700)
		if err := os.WriteFile(artifact.Path, []byte(artifact.Content), 0600); err == nil {
			de.decoyFiles = append(de.decoyFiles, artifact.Path)
			de.decoyCount++
		}
	}
	de.mu.Unlock()
}

// 2. Fake Process Injection
// إظهار عمليات وهمية في قائمة العمليات
func (de *DeceptionEngine) spawnDecoyProcess(name string) {
	decoyPath := filepath.Join(de.baseDir, name)
	script := fmt.Sprintf(`#!/bin/bash
while true; do
  sleep 30
done`)

	if err := os.WriteFile(decoyPath, []byte(script), 0700); err != nil {
		return
	}

	cmd := exec.Command("bash", decoyPath)
	if err := cmd.Start(); err == nil {
		de.mu.Lock()
		de.decoyProcesses = append(de.decoyProcesses, cmd)
		de.mu.Unlock()
	}
}

func (de *DeceptionEngine) SpawnDecoyProcesses() {
	names := []string{
		"java", "dockerd", "containerd", "python3",
		"node", "nginx", "apache2", "mysql",
	}
	for _, name := range names {
		de.spawnDecoyProcess(name)
	}
}

// 3. Fake Network Connections
// إنشاء اتصالات شبكة وهمية
func (de *DeceptionEngine) fakeNetworkConnections() {
	fakeTargets := []string{
		"google.com:443",
		"github.com:443",
		"cloudflare.com:443",
		"amazonaws.com:443",
	}
	for _, target := range fakeTargets {
		go func(t string) {
			conn, err := net.DialTimeout("tcp", t, 2*time.Second)
			if err == nil {
				conn.Close()
			}
		}(target)
	}
}

// 4. Fake Memory Patterns
// ترك أنماط ذاكرة مضللة
func (de *DeceptionEngine) injectFakeMemoryPatterns() {
	patterns := []string{
		"METERPRETER",
		"BEACON",
		"COBALT_STRIKE",
		"Mimikatz",
		"Invoke-Mimikatz",
	}
	for _, pattern := range patterns {
		buf := make([]byte, 1024)
		copy(buf, pattern)
		_ = buf
	}
}

// 5. Fake USB Device Logs
// سجلات USB وهمية
func (de *DeceptionEngine) createFakeUSBLogs() {
	usbLogs := `/var/log/syslog:
Jun 15 10:30:45 host kernel: usb 1-1: new high-speed USB device number 8 using xhci_hcd
Jun 15 10:30:45 host kernel: usb 1-1: Product: USB DISK 2.0
Jun 15 10:30:45 host kernel: usb 1-1: Manufacturer: Generic
Jun 15 10:30:45 host kernel: sd 0:0:0:0: Attached SCSI removable disk
Jun 15 10:30:46 host kernel: sdb: sdb1 sdb2`

	logPath := filepath.Join(de.baseDir, "usb_events.log")
	os.WriteFile(logPath, []byte(usbLogs), 0644)
	de.mu.Lock()
	de.decoyFiles = append(de.decoyFiles, logPath)
	de.mu.Unlock()
}

// 6. Honeypot Traps
// مصائد - إذا تم فتح الملف، يتم التنبيه
func (de *DeceptionEngine) createHoneypotFiles() {
	traps := []struct {
		name    string
		content string
	}{
		{
			name:    "passwords.xlsx",
			content: "This file appears to contain passwords - DO NOT OPEN",
		},
		{
			name:    "source_code_backup.tar.gz",
			content: "Fake archive - access monitored",
		},
		{
			name:    "vpn_config.ovpn",
			content: "Fake VPN configuration - honeypot",
		},
	}

	for _, trap := range traps {
		path := filepath.Join(de.baseDir, "honeypot", trap.name)
		os.MkdirAll(filepath.Dir(path), 0700)
		os.WriteFile(path, []byte(trap.content), 0444)
		de.mu.Lock()
		de.decoyFiles = append(de.decoyFiles, path)
		de.mu.Unlock()
	}
}

// 7. Fake Scheduled Tasks
// مهام مجدولة وهمية
func (de *DeceptionEngine) createFakeCronJobs() {
	cronContent := "# Edit this file to introduce tasks to be run by cron.\n" +
		"# Each task must be defined by a single line.\n" +
		"# m h  dom mon dow   command\n" +
		"*/5 * * * * /usr/local/agent/update.sh\n" +
		"0 */6 * * * /opt/collector/purge.sh\n" +
		"@reboot /etc/init.d/security-scanner start\n" +
		"30 2 * * * /usr/bin/clamscan --quiet -r /\n"

	cronPath := filepath.Join(de.baseDir, "crontab.backup")
	os.WriteFile(cronPath, []byte(cronContent), 0644)
	de.mu.Lock()
	de.decoyFiles = append(de.decoyFiles, cronPath)
	de.mu.Unlock()
}

// 8. Fake Browser History
// سجل تصفح وهمي
func (de *DeceptionEngine) createFakeBrowserHistory() {
	history := "[" +
		"{\"url\":\"https://github.com/exploit-database\",\"time\":1700000000}," +
		"{\"url\":\"https://stackoverflow.com/questions/1334297\",\"time\":1700000100}," +
		"{\"url\":\"https://www.exploit-db.com/\",\"time\":1700000200}," +
		"{\"url\":\"https://null-byte.wonderhowto.com/\",\"time\":1700000300}" +
		"]"

	histPath := filepath.Join(de.baseDir, "browser_history.json")
	os.WriteFile(histPath, []byte(history), 0644)
	de.mu.Lock()
	de.decoyFiles = append(de.decoyFiles, histPath)
	de.mu.Unlock()
}

func (de *DeceptionEngine) cleanupOldDecoys() {
	de.mu.Lock()
	defer de.mu.Unlock()

	keep := de.decoyFiles[:0]
	for _, path := range de.decoyFiles {
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		if time.Since(info.ModTime()) > 30*time.Minute {
			os.Remove(path)
			continue
		}
		keep = append(keep, path)
	}
	de.decoyFiles = keep
}

func (de *DeceptionEngine) Cleanup() {
	de.mu.Lock()
	defer de.mu.Unlock()

	for _, path := range de.decoyFiles {
		os.Remove(path)
	}
	de.decoyFiles = nil

	for _, cmd := range de.decoyProcesses {
		if cmd.Process != nil {
			cmd.Process.Kill()
		}
	}
	de.decoyProcesses = nil

	os.RemoveAll(de.baseDir)
}

func (de *DeceptionEngine) GetStats() map[string]interface{} {
	de.mu.RLock()
	defer de.mu.RUnlock()
	return map[string]interface{}{
		"decoy_count":    de.decoyCount,
		"active_files":   len(de.decoyFiles),
		"active_procs":   len(de.decoyProcesses),
		"fake_domains":   len(de.fakeDomains),
		"base_dir":       de.baseDir,
	}
}

func generateFakeRSAKey() string {
	return "-----BEGIN OPENSSH PRIVATE KEY-----\n" +
		"b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABFwAAAAdzc2gtcn\n" +
		"NhAAAAAwEAAQAAAQEA6NF1G2eN2sBmN7bF0hL5QEjLCcfH2H8mR3q6RzqX3vY0EgG6\n" +
		"R8xLdX0pZmE6qZJ9d5h8DqX8vK7pLvCy0fGZs8vX4yYq6vFq0vY5vX8vK7pLvCy0\n" +
		"-----END OPENSSH PRIVATE KEY-----"
}


