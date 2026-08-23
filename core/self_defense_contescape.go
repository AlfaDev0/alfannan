package core

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

type ContEscapeEngine struct {
	mu                sync.RWMutex
	running           bool
	stopCh            chan struct{}
	capSysAdmin       bool
	capSysModule      bool
	capSysRawIO       bool
	capSysPTrace      bool
	appArmorProfile   string
	seccompProfile    string
	privileged        bool
	alerts            int64
	lastEscapeAttempt time.Time
}

var GlobalContEscape *ContEscapeEngine

func InitContEscapeEngine() *ContEscapeEngine {
	c := &ContEscapeEngine{stopCh: make(chan struct{})}
	GlobalContEscape = c
	return c
}

func (ce *ContEscapeEngine) Start() {
	ce.mu.Lock()
	defer ce.mu.Unlock()
	if ce.running {
		return
	}
	ce.running = true
	ce.detect()
	go ce.loop()
}

func (ce *ContEscapeEngine) loop() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ce.stopCh:
			return
		case <-ticker.C:
			ce.detect()
		}
	}
}

func (ce *ContEscapeEngine) detect() {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return
	}

	status := string(data)
	for _, line := range strings.Split(status, "\n") {
		if strings.HasPrefix(line, "CapEff:") {
			capStr := strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
			ce.mu.Lock()
			ce.capSysAdmin = ce.hasCap(capStr, 21)
			ce.capSysModule = ce.hasCap(capStr, 16)
			ce.capSysRawIO = ce.hasCap(capStr, 17)
			ce.capSysPTrace = ce.hasCap(capStr, 19)
			ce.mu.Unlock()
		}
	}

	if data, err := os.ReadFile("/proc/1/cgroup"); err == nil {
		if !strings.Contains(string(data), "docker") && !strings.Contains(string(data), "kubepods") {
			ce.mu.Lock()
			if ce.privileged {
				ce.alerts++
				ce.lastEscapeAttempt = time.Now()
			}
			ce.mu.Unlock()
		}
	}

	if info, err := os.Stat("/var/run/docker.sock"); err == nil {
		if info.Mode()&os.ModeSocket != 0 {
			ce.mu.Lock()
			ce.alerts++
			ce.lastEscapeAttempt = time.Now()
			ce.mu.Unlock()
		}
	}

	if _, err := os.Stat("/proc/1/root"); err == nil {
		ce.mu.Lock()
		ce.privileged = true
		ce.mu.Unlock()
	}

	ce.mu.Lock()
	if ce.capSysAdmin && ce.capSysModule {
		ce.alerts++
	}
	ce.mu.Unlock()
}

func (ce *ContEscapeEngine) hasCap(capStr string, bit int) bool {
	if len(capStr) < 16 {
		return false
	}
	val := uint64(0)
	fmt.Sscanf(capStr, "%x", &val)
	return val&(1<<uint(bit)) != 0
}

func (ce *ContEscapeEngine) CanEscape() bool {
	ce.mu.RLock()
	defer ce.mu.RUnlock()
	return ce.capSysAdmin || ce.capSysModule || ce.privileged
}

func (ce *ContEscapeEngine) GetEscapeVectors() []string {
	ce.mu.RLock()
	defer ce.mu.RUnlock()
	var vectors []string
	if ce.capSysAdmin {
		vectors = append(vectors, "CAP_SYS_ADMIN")
	}
	if ce.capSysModule {
		vectors = append(vectors, "CAP_SYS_MODULE")
	}
	if ce.capSysRawIO {
		vectors = append(vectors, "CAP_SYS_RAWIO")
	}
	if ce.capSysPTrace {
		vectors = append(vectors, "CAP_SYS_PTRACE")
	}
	if ce.privileged {
		vectors = append(vectors, "PRIVILEGED")
	}
	return vectors
}

func (ce *ContEscapeEngine) GetStats() map[string]interface{} {
	ce.mu.RLock()
	defer ce.mu.RUnlock()
	return map[string]interface{}{
		"running":            ce.running,
		"cap_sys_admin":      ce.capSysAdmin,
		"cap_sys_module":     ce.capSysModule,
		"cap_sys_rawio":      ce.capSysRawIO,
		"cap_sys_ptrace":     ce.capSysPTrace,
		"privileged":         ce.privileged,
		"can_escape":         ce.CanEscape(),
		"alerts":             ce.alerts,
		"last_escape_attempt": ce.lastEscapeAttempt,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
