package core

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

type ProcScanEngine struct {
	mu           sync.RWMutex
	running      bool
	stopCh       chan struct{}
	scanEvents   int64
	alerts       int64
	lastAlert    time.Time
	knownPids    map[int]bool
	toolPids     map[int]string
}

var GlobalProcScan *ProcScanEngine

var forensicTools = []string{
	"lsof", "ps", "top", "htop", "strace", "ltrace",
	"gdb", "objdump", "readelf", "procdump", "avml",
	"volatility", "rekall", "lime", "fmem", "dd",
	"tcpdump", "tcpflow", "ngrep", "aide", "osquery",
	"sleuthkit", "fls", "icat", "pstree", "fuser",
}

func InitProcScanEngine() *ProcScanEngine {
	p := &ProcScanEngine{
		stopCh:    make(chan struct{}),
		knownPids: make(map[int]bool),
		toolPids:  make(map[int]string),
	}
	GlobalProcScan = p
	return p
}

func (pe *ProcScanEngine) Start() {
	pe.mu.Lock()
	defer pe.mu.Unlock()
	if pe.running {
		return
	}
	pe.running = true
	go pe.loop()
}

func (pe *ProcScanEngine) loop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-pe.stopCh:
			return
		case <-ticker.C:
			pe.scanProc()
		}
	}
}

func (pe *ProcScanEngine) scanProc() {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return
	}

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}

		pid := 0
		fmt.Sscanf(entry.Name(), "%d", &pid)
		if pid == 0 {
			continue
		}

		isNew := false
		pe.mu.Lock()
		if !pe.knownPids[pid] {
			pe.knownPids[pid] = true
			isNew = true
		}
		pe.mu.Unlock()

		if isNew {
			pe.checkProc(pid)
		}
	}
}

func (pe *ProcScanEngine) checkProc(pid int) {
	cmdline, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return
	}

	cmd := string(cmdline)
	cmdLower := strings.ToLower(cmd)

	for _, tool := range forensicTools {
		if strings.Contains(cmdLower, tool) {
			pe.mu.Lock()
			pe.toolPids[pid] = tool
			pe.scanEvents++
			pe.alerts++
			pe.lastAlert = time.Now()
			pe.mu.Unlock()
			return
		}
	}
}

func (pe *ProcScanEngine) IsToolRunning() bool {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	return len(pe.toolPids) > 0
}

func (pe *ProcScanEngine) GetRunningTools() map[int]string {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	result := make(map[int]string)
	for k, v := range pe.toolPids {
		result[k] = v
	}
	return result
}

func (pe *ProcScanEngine) KillTool(pid int) {
	proc, err := os.FindProcess(pid)
	if err != nil {
		return
	}
	proc.Signal(os.Kill)

	pe.mu.Lock()
	delete(pe.toolPids, pid)
	pe.mu.Unlock()
}

func (pe *ProcScanEngine) GetStats() map[string]interface{} {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	return map[string]interface{}{
		"running":     pe.running,
		"scan_events": pe.scanEvents,
		"alerts":      pe.alerts,
		"last_alert":  pe.lastAlert,
		"tools_found": len(pe.toolPids),
		"known_pids":  len(pe.knownPids),
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
