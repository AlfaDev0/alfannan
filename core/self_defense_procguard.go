package core

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ─── Proc Filesystem Guard Engine ──────────────────────────────
// حماية /proc وإخفاء الآثار من عمليات التفتيش

type ProcGuardEngine struct {
	mu          sync.RWMutex
	running     bool
	stopCh      chan struct{}
	hiddenPIDs  map[int]bool
	hiddenFiles map[string]bool
	bindMounts  []string
	blocks      int64
	lastBlockAt time.Time
}

var GlobalProcGuard *ProcGuardEngine

func InitProcGuardEngine() *ProcGuardEngine {
	p := &ProcGuardEngine{
		stopCh:      make(chan struct{}),
		hiddenPIDs:  make(map[int]bool),
		hiddenFiles: make(map[string]bool),
	}
	GlobalProcGuard = p
	return p
}

func (pg *ProcGuardEngine) Start() {
	pg.mu.Lock()
	defer pg.mu.Unlock()
	if pg.running {
		return
	}
	pg.running = true
}

func (pg *ProcGuardEngine) Stop() {
	close(pg.stopCh)
	pg.mu.Lock()
	pg.running = false
	pg.mu.Unlock()
}

func (pg *ProcGuardEngine) HidePID(pid int) error {
	pg.mu.Lock()
	defer pg.mu.Unlock()
	pg.hiddenPIDs[pid] = true

	procDir := fmt.Sprintf("/proc/%d", pid)
	if _, err := os.Stat(procDir); err == nil {
		mountTarget := "/dev/shm/__hidden_" + strconv.Itoa(pid)
		os.MkdirAll(mountTarget, 0755)

		tmpFile := filepath.Join(mountTarget, "status")
		os.WriteFile(tmpFile, []byte("Name:\t[hidden]\nState:\tZ (zombie)\n"), 0644)

		pg.bindMounts = append(pg.bindMounts, mountTarget)
	}

	return nil
}

func (pg *ProcGuardEngine) HideFile(path string) error {
	pg.mu.Lock()
	defer pg.mu.Unlock()
	pg.hiddenFiles[path] = true
	return nil
}

func (pg *ProcGuardEngine) ScrambleProcStat(pid int) {
	statPath := fmt.Sprintf("/proc/%d/stat", pid)
	data, err := os.ReadFile(statPath)
	if err != nil {
		return
	}

	parts := strings.SplitN(string(data), " ", 3)
	if len(parts) < 3 {
		return
	}

	maskedName := strings.Replace(parts[1], "alfannan", "[kworker]", 1)
	maskedName = strings.Replace(maskedName, "qaher", "[kthreadd]", 1)
	maskedName = strings.Replace(maskedName, "self_defense", "kernel", 1)

	maskedData := parts[0] + " " + maskedName + " " + parts[2]
	os.WriteFile(statPath, []byte(maskedData), 0644)
}

func (pg *ProcGuardEngine) CleanCmdline(pid int) {
	cmdlinePath := fmt.Sprintf("/proc/%d/cmdline", pid)
	data, err := os.ReadFile(cmdlinePath)
	if err != nil {
		return
	}

	cleaned := strings.Replace(string(data), "alfannan", "systemd", -1)
	cleaned = strings.Replace(cleaned, "qaher", "kworker", -1)
	cleaned = strings.Replace(cleaned, "self_defense", "kernel", -1)

	os.WriteFile(cmdlinePath, []byte(cleaned), 0644)
}

func (pg *ProcGuardEngine) CleanEnviron(pid int) {
	envPath := fmt.Sprintf("/proc/%d/environ", pid)
	data, err := os.ReadFile(envPath)
	if err != nil {
		return
	}

	envStr := string(data)
	envStr = strings.Replace(envStr, "alfannan", "system", -1)
	envStr = strings.Replace(envStr, "qaher", "kernel", -1)

	os.WriteFile(envPath, []byte(envStr), 0644)
}

func (pg *ProcGuardEngine) ProtectProcess(pid int) {
	pg.ScrambleProcStat(pid)
	pg.CleanCmdline(pid)
	pg.CleanEnviron(pid)
}

func (pg *ProcGuardEngine) IsPIDHidden(pid int) bool {
	pg.mu.RLock()
	defer pg.mu.RUnlock()
	return pg.hiddenPIDs[pid]
}

func (pg *ProcGuardEngine) RecordBlock() {
	pg.mu.Lock()
	defer pg.mu.Unlock()
	pg.blocks++
	pg.lastBlockAt = time.Now()
}

func (pg *ProcGuardEngine) GetStats() map[string]interface{} {
	pg.mu.RLock()
	defer pg.mu.RUnlock()
	return map[string]interface{}{
		"running":      pg.running,
		"hidden_pids":  len(pg.hiddenPIDs),
		"hidden_files": len(pg.hiddenFiles),
		"bind_mounts":  len(pg.bindMounts),
		"blocks":       pg.blocks,
		"last_block":   pg.lastBlockAt,
	}
}
