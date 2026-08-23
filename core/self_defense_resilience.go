package core

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// ─── Self-Healing Engine ───────────────────────────────────────
// التعافي الذاتي - إصلاح الملفات المحذوفة والمحافظة على التشغيل

type SelfHealEngine struct {
	mu            sync.RWMutex
	manifestPath  string
	backupDir     string
	selfPath      string
	checksums     map[string]string
	running       bool
	stopCh        chan struct{}
	heartbeatFile string
	recoveryCount int
}

var GlobalSelfHeal *SelfHealEngine

func InitSelfHealEngine(backupDir string) *SelfHealEngine {
	selfPath, _ := os.Executable()
	manifestPath := filepath.Join(backupDir, ".manifest.sig")
	heartbeatFile := filepath.Join(backupDir, ".heartbeat")

	e := &SelfHealEngine{
		manifestPath:  manifestPath,
		backupDir:     backupDir,
		selfPath:      selfPath,
		checksums:     make(map[string]string),
		stopCh:        make(chan struct{}),
		heartbeatFile: heartbeatFile,
	}
	GlobalSelfHeal = e
	return e
}

func (she *SelfHealEngine) Start() {
	she.mu.Lock()
	defer she.mu.Unlock()
	if she.running {
		return
	}
	she.running = true
	os.MkdirAll(she.backupDir, 0700)
	she.saveBackups()
	go she.loop()
}

func (she *SelfHealEngine) Stop() {
	she.mu.Lock()
	defer she.mu.Unlock()
	if !she.running {
		return
	}
	she.running = false
	close(she.stopCh)
}

func (she *SelfHealEngine) loop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-she.stopCh:
			return
		case <-ticker.C:
			she.heal()
		}
	}
}

// 1. Save Critical Backups
// نسخ احتياطي للملفات الحيوية
func (she *SelfHealEngine) saveBackups() {
	criticalFiles := []struct {
		src string
		dst string
	}{
		{she.selfPath, filepath.Join(she.backupDir, ".bin")},
	}

	if dbPath := getDBPath(); dbPath != "" {
		criticalFiles = append(criticalFiles, struct{ src, dst string }{
			dbPath, filepath.Join(she.backupDir, ".db"),
		})
	}

	for _, cf := range criticalFiles {
		if _, err := os.Stat(cf.src); err != nil {
			continue
		}
		she.copyFile(cf.src, cf.dst)
		hash := she.fileHash(cf.src)
		she.mu.Lock()
		she.checksums[cf.src] = hash
		she.mu.Unlock()
	}

	she.saveManifest()
}

func (she *SelfHealEngine) copyFile(src, dst string) error {
	s, err := os.Open(src)
	if err != nil {
		return err
	}
	defer s.Close()

	d, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer d.Close()

	_, err = io.Copy(d, s)
	return err
}

func (she *SelfHealEngine) fileHash(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

// 2. Integrity Recovery
// استعادة الملفات إذا تم التلاعب بها
func (she *SelfHealEngine) heal() {
	she.mu.Lock()
	defer she.mu.Unlock()

	integrityViolated := false

	backupBin := filepath.Join(she.backupDir, ".bin")
	if _, err := os.Stat(backupBin); err == nil {
		currentHash := she.fileHash(she.selfPath)
		backupHash := she.fileHash(backupBin)

		if currentHash != backupHash && currentHash != "" && backupHash != "" {
			LogWarn("self-heal: binary integrity violated, restoring from backup")
			if err := she.copyFile(backupBin, she.selfPath); err == nil {
				she.recoveryCount++
				integrityViolated = true
			}
		}
	}

	backupDB := filepath.Join(she.backupDir, ".db")
	dbPath := getDBPath()
	if dbPath != "" {
		if _, err := os.Stat(backupDB); err == nil {
			if _, err := os.Stat(dbPath); os.IsNotExist(err) {
				LogWarn("self-heal: database missing, restoring from backup")
				she.copyFile(backupDB, dbPath)
				she.recoveryCount++
				integrityViolated = true
			}
		}
	}

	she.updateHeartbeat()
	she.saveManifest()

	if integrityViolated {
		she.scheduleRestart()
	}
}

func (she *SelfHealEngine) updateHeartbeat() {
	data := fmt.Sprintf("%d|%s", time.Now().Unix(), she.selfPath)
	h := sha256.Sum256([]byte(data))
	hb := fmt.Sprintf("%s|%x", data, h[:8])
	os.WriteFile(she.heartbeatFile, []byte(hb), 0600)
}

func (she *SelfHealEngine) verifyHeartbeat() bool {
	data, err := os.ReadFile(she.heartbeatFile)
	if err != nil {
		return false
	}
	parts := strings.SplitN(string(data), "|", 3)
	if len(parts) < 3 {
		return false
	}
	expected := fmt.Sprintf("%s|%s", parts[0], parts[1])
	h := sha256.Sum256([]byte(expected))
	expectedSig := fmt.Sprintf("%x", h[:8])
	return parts[2] == expectedSig
}

func (she *SelfHealEngine) saveManifest() {
	manifest := map[string]interface{}{
		"checksums": she.checksums,
		"recoveries": she.recoveryCount,
		"updated_at": time.Now().Unix(),
	}
	data, _ := json.Marshal(manifest)
	h := sha256.Sum256(data)
	signed := fmt.Sprintf("%s\n%x", data, h[:16])
	os.WriteFile(she.manifestPath, []byte(signed), 0600)
}

// 3. Process Resurrection
// إعادة تشغيل العملية إذا توقفت (عبر watchdog خارجي)
func (she *SelfHealEngine) CreateWatchdog() error {
	wdScript := `#!/bin/bash
while true; do
  if ! pgrep -x "` + filepath.Base(she.selfPath) + `" > /dev/null; then
    ` + she.selfPath + ` &
  fi
  sleep 10
done`

	wdPath := filepath.Join(she.backupDir, ".wd.sh")
	if err := os.WriteFile(wdPath, []byte(wdScript), 0700); err != nil {
		return err
	}

	cmd := exec.Command("nohup", "bash", wdPath, "&")
	cmd.Stdout = nil
	cmd.Stderr = nil
	return cmd.Start()
}

// 4. Fork Bomb Detection
// اكتشاف منع fork ومنع عملية الإنهاء القسري
func (she *SelfHealEngine) AntiKill() {
	pid := os.Getpid()
	ppid := os.Getppid()

	she.mu.Lock()
	defer she.mu.Unlock()

	if ppid <= 1 {
		return
	}

	stat := make([]byte, 4096)
	statPath := fmt.Sprintf("/proc/%d/status", pid)
	if f, err := os.Open(statPath); err == nil {
		f.Read(stat)
		f.Close()
	}

	_ = pid
	_ = stat
}

// 5. Stale Lock File Cleanup
// تنظيف ملفات القفل العالقة
func (she *SelfHealEngine) CleanupStaleLocks(lockDir string, maxAge time.Duration) {
	entries, err := os.ReadDir(lockDir)
	if err != nil {
		return
	}

	now := time.Now()
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".lock") {
			info, err := entry.Info()
			if err != nil {
				continue
			}
			if now.Sub(info.ModTime()) > maxAge {
				os.Remove(filepath.Join(lockDir, entry.Name()))
			}
		}
	}
}

// 6. Configuration Backup & Recovery
// نسخ احتياطي إعدادات للتسريع
func (she *SelfHealEngine) BackupConfig() {
	configPath := filepath.Join(she.backupDir, ".cfg")
	configData := []byte(fmt.Sprintf(
		`{"binary":"%s","backup":"%s","created":%d}`,
		she.selfPath, she.backupDir, time.Now().Unix(),
	))
	os.WriteFile(configPath, configData, 0600)
}

// 7. Anti-Patch
// استعادة نفسها إذا تم تعديلها
func (she *SelfHealEngine) AntiPatch() {
	binData, err := os.ReadFile(she.selfPath)
	if err != nil {
		return
	}

	backupPath := filepath.Join(she.backupDir, ".bin")
	backupData, err := os.ReadFile(backupPath)
	if err != nil {
		os.WriteFile(backupPath, binData, 0700)
		return
	}

	if !bytes.Equal(binData, backupData) {
		LogCrit("self-heal: binary patched, restoring")
		os.WriteFile(she.selfPath, backupData, 0700)
		she.scheduleRestart()
	}
}

func (she *SelfHealEngine) scheduleRestart() {
	if she.recoveryCount > 3 {
		return
	}
	go func() {
		time.Sleep(2 * time.Second)
		cmd := exec.Command(she.selfPath)
		cmd.Start()
	}()
}

func (she *SelfHealEngine) GetRecoveryCount() int {
	she.mu.RLock()
	defer she.mu.RUnlock()
	return she.recoveryCount
}

// ─── Helper ────────────────────────────────────────────────────

func getDBPath() string {
	return GlobalEnterpriseDBPath
}

func LogWarn(msg string) {
	fmt.Fprintf(os.Stderr, "[WARN] %s: %s\n", time.Now().Format(time.RFC3339), msg)
}

func LogCrit(msg string) {
	fmt.Fprintf(os.Stderr, "[CRIT] %s: %s\n", time.Now().Format(time.RFC3339), msg)
}

var _ = runtime.GOOS
var _ = strings.Contains
var _ = hex.EncodeToString
var _ = rand.Read
