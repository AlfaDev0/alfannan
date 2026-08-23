package core

import (
	"fmt"
	"math/rand"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ─── ProcFS Watch Engine ───────────────────────────────────────
// مراقبة /proc لكشف أدوات التحليل والملفات التي تقرأ معلوماتنا

type ProcFSWatchEngine struct {
	mu             sync.RWMutex
	running        bool
	stopCh         chan struct{}
	alerts         int64
	lastAlert      time.Time
	suspiciousPIDs map[int]string
	watchPatterns  []string
	scanCount      int64
}

var GlobalProcFSWatch *ProcFSWatchEngine

var suspiciousTools = []string{
	"strace", "ltrace", "gdb", "lldb",
	"perf", "bpftrace", "trace-cmd", "ftrace",
	"lsof", "ps", "top", "htop", "atop", "btop",
	"readelf", "objdump", "nm", "strings",
	"xxd", "hexdump", "dd",
	"tcpdump", "tshark", "wireshark",
	"sysdig", "falco",
	"gcore", "gstack", "pstack",
	"valgrind", "memcheck", "callgrind",
	"scanmem", "gameconqueror",
}

func InitProcFSWatchEngine() *ProcFSWatchEngine {
	p := &ProcFSWatchEngine{
		stopCh:        make(chan struct{}),
		suspiciousPIDs: make(map[int]string),
		watchPatterns: []string{"/proc/self/mem", "/proc/self/maps",
			"/proc/self/cmdline", "/proc/self/environ"},
	}
	GlobalProcFSWatch = p
	return p
}

func (pw *ProcFSWatchEngine) Start() {
	pw.mu.Lock()
	defer pw.mu.Unlock()
	if pw.running {
		return
	}
	pw.running = true

	go pw.loop()
}

func (pw *ProcFSWatchEngine) loop() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-pw.stopCh:
			return
		case <-ticker.C:
			pw.scan()
		}
	}
}

func (pw *ProcFSWatchEngine) Stop() {
	close(pw.stopCh)
	pw.mu.Lock()
	pw.running = false
	pw.mu.Unlock()
}

func (pw *ProcFSWatchEngine) scan() {
	pw.mu.Lock()
	pw.scanCount++
	pw.mu.Unlock()

	procDir, err := os.ReadDir("/proc")
	if err != nil {
		return
	}

	for _, d := range procDir {
		pid, err := strconv.Atoi(d.Name())
		if err != nil || pid == os.Getpid() || pid <= 0 {
			continue
		}

		if pw.checkProcess(pid) {
			pw.mu.Lock()
			pw.suspiciousPIDs[pid] = "active"
			pw.alerts++
			pw.lastAlert = time.Now()
			pw.mu.Unlock()
		}
	}
}

func (pw *ProcFSWatchEngine) checkProcess(pid int) bool {
	commPath := fmt.Sprintf("/proc/%d/comm", pid)
	data, err := os.ReadFile(commPath)
	if err != nil {
		return false
	}

	comm := strings.TrimSpace(string(data))

	for _, tool := range suspiciousTools {
		if strings.Contains(strings.ToLower(comm), tool) {
			return true
		}
	}

	cmdlinePath := fmt.Sprintf("/proc/%d/cmdline", pid)
	cmdline, err := os.ReadFile(cmdlinePath)
	if err != nil {
		return false
	}

	cmdlineStr := strings.Replace(string(cmdline), "\x00", " ", -1)
	for _, tool := range suspiciousTools {
		if strings.Contains(strings.ToLower(cmdlineStr), tool) {
			return true
		}
	}

	return false
}

func (pw *ProcFSWatchEngine) CheckOurProc() {
	ourFD := fmt.Sprintf("/proc/%d/fd", os.Getpid())
	fds, err := os.ReadDir(ourFD)
	if err != nil {
		return
	}

	for _, fd := range fds {
		linkPath := fmt.Sprintf("%s/%s", ourFD, fd.Name())
		link, err := os.Readlink(linkPath)
		if err != nil {
			continue
		}

		for _, pattern := range pw.watchPatterns {
			if strings.Contains(link, pattern) {
				pw.mu.Lock()
				pw.alerts++
				pw.lastAlert = time.Now()
				pw.mu.Unlock()
			}
		}
	}
}

func (pw *ProcFSWatchEngine) IsSuspiciousPID(pid int) bool {
	pw.mu.RLock()
	defer pw.mu.RUnlock()
	_, ok := pw.suspiciousPIDs[pid]
	return ok
}

func (pw *ProcFSWatchEngine) GetAlerts() []string {
	pw.mu.RLock()
	defer pw.mu.RUnlock()

	var alerts []string
	for pid, reason := range pw.suspiciousPIDs {
		alerts = append(alerts, fmt.Sprintf("PID %d: %s", pid, reason))
	}
	return alerts
}

func (pw *ProcFSWatchEngine) GetStats() map[string]interface{} {
	pw.mu.RLock()
	defer pw.mu.RUnlock()
	return map[string]interface{}{
		"running":         pw.running,
		"alerts":          pw.alerts,
		"last_alert":      pw.lastAlert,
		"suspicious_pids": len(pw.suspiciousPIDs),
		"scan_count":      pw.scanCount,
	}
}

var _ = rand.Int
