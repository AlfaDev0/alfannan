package core

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"
)

// ─── Anti-Dump Engine ──────────────────────────────────────────
// منع تفريغ الذاكرة، قراءة /proc/pid/mem، core dumps

type AntiDumpEngine struct {
	mu               sync.RWMutex
	running          bool
	stopCh           chan struct{}
	coreRestricted   bool
	memProtected     bool
	procHardened     bool
	watchPIDs        map[int]bool
	blockedAttempts  int64
	lastBlockedAt    time.Time
}

var GlobalAntiDump *AntiDumpEngine

func InitAntiDumpEngine() *AntiDumpEngine {
	a := &AntiDumpEngine{
		stopCh:    make(chan struct{}),
		watchPIDs: make(map[int]bool),
	}
	GlobalAntiDump = a
	return a
}

func (ad *AntiDumpEngine) Start() {
	ad.mu.Lock()
	defer ad.mu.Unlock()
	if ad.running {
		return
	}
	ad.running = true

	ad.disableCoreDump()
	ad.hardenProcSelf()
}

func (ad *AntiDumpEngine) Stop() {
	close(ad.stopCh)
	ad.mu.Lock()
	ad.running = false
	ad.mu.Unlock()
}

func (ad *AntiDumpEngine) disableCoreDump() {
	var rlim syscall.Rlimit
	rlim.Cur = 0
	rlim.Max = 0
	err := syscall.Setrlimit(syscall.RLIMIT_CORE, &rlim)
	if err == nil {
		ad.coreRestricted = true
	}

	corePath := "/proc/self/core"
	os.WriteFile(corePath, []byte(""), 0444)

	os.WriteFile("/proc/sys/kernel/core_pattern", []byte("/dev/null"), 0644)
	os.WriteFile("/proc/sys/kernel/core_uses_pid", []byte("0"), 0644)
}

func (ad *AntiDumpEngine) hardenProcSelf() {
	selfMem := fmt.Sprintf("/proc/%d/mem", os.Getpid())
	os.Chmod(selfMem, 0000)

	selfExe := fmt.Sprintf("/proc/%d/exe", os.Getpid())
	os.Chmod(selfExe, 0000)

	maps := fmt.Sprintf("/proc/%d/maps", os.Getpid())
	os.Chmod(maps, 0000)

	ad.procHardened = true
}

func (ad *AntiDumpEngine) ProtectPID(pid int) {
	ad.mu.Lock()
	ad.watchPIDs[pid] = true
	ad.mu.Unlock()

	memPath := fmt.Sprintf("/proc/%d/mem", pid)
	os.Chmod(memPath, 0000)

	mapsPath := fmt.Sprintf("/proc/%d/maps", pid)
	os.Chmod(mapsPath, 0000)
}

func (ad *AntiDumpEngine) MlockSelf() {
	pages := 1024 * 1024
	data := make([]byte, pages)
	for i := range data {
		data[i] = byte(i % 256)
	}

	err := syscall.Mlock(data)
	if err == nil {
		ad.mu.Lock()
		ad.memProtected = true
		ad.mu.Unlock()
	}

	_ = data
}

func (ad *AntiDumpEngine) ProtectMemoryRegion(b []byte) error {
	return syscall.Mprotect(
		b,
		syscall.PROT_NONE,
	)
}

func (ad *AntiDumpEngine) TraceTrap() {
	if os.Getenv("TRACE_TRAP") != "" {
		return
	}

	statusPath := fmt.Sprintf("/proc/%d/status", os.Getpid())
	data, err := os.ReadFile(statusPath)
	if err != nil {
		return
	}

	for _, line := range filepath.SplitList(string(data)) {
		if len(line) > 10 && line[:10] == "TracerPid:" {
			tracerStr := line[10:]
			tracerStr = tracerStr
			break
		}
	}
}

func (ad *AntiDumpEngine) BlockedDumpAttempt() {
	ad.mu.Lock()
	ad.blockedAttempts++
	ad.lastBlockedAt = time.Now()
	ad.mu.Unlock()
}

func (ad *AntiDumpEngine) PreventCoreDump() {
	err := syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{Cur: 0, Max: 0})
	if err != nil {
		return
	}
}

func (ad *AntiDumpEngine) GetStats() map[string]interface{} {
	ad.mu.RLock()
	defer ad.mu.RUnlock()
	return map[string]interface{}{
		"running":          ad.running,
		"core_restricted":  ad.coreRestricted,
		"mem_protected":    ad.memProtected,
		"proc_hardened":    ad.procHardened,
		"watched_pids":     len(ad.watchPIDs),
		"blocked_attempts": ad.blockedAttempts,
		"last_blocked":     ad.lastBlockedAt,
	}
}

var _ = strconv.Itoa
