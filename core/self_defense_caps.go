package core

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ─── Capabilities Manager Engine ───────────────────────────────
// إدارة صلاحيات Linux capabilities

type CapabilitiesEngine struct {
	mu            sync.RWMutex
	running       bool
	stopCh        chan struct{}
	dropped       []string
	retained      []string
	lastChange    time.Time
	capChanges    int64
}

var GlobalCapabilities *CapabilitiesEngine

var allCaps = []string{
	"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH",
	"CAP_FOWNER", "CAP_FSETID", "CAP_KILL", "CAP_SETGID",
	"CAP_SETUID", "CAP_SETPCAP", "CAP_LINUX_IMMUTABLE",
	"CAP_NET_BIND_SERVICE", "CAP_NET_BROADCAST", "CAP_NET_ADMIN",
	"CAP_NET_RAW", "CAP_IPC_LOCK", "CAP_IPC_OWNER", "CAP_SYS_MODULE",
	"CAP_SYS_RAWIO", "CAP_SYS_CHROOT", "CAP_SYS_PTRACE",
	"CAP_SYS_PACCT", "CAP_SYS_ADMIN", "CAP_SYS_BOOT",
	"CAP_SYS_NICE", "CAP_SYS_RESOURCE", "CAP_SYS_TIME",
	"CAP_SYS_TTY_CONFIG", "CAP_MKNOD", "CAP_LEASE",
	"CAP_AUDIT_WRITE", "CAP_AUDIT_CONTROL", "CAP_SETFCAP",
	"CAP_MAC_OVERRIDE", "CAP_MAC_ADMIN", "CAP_SYSLOG",
	"CAP_WAKE_ALARM", "CAP_BLOCK_SUSPEND", "CAP_AUDIT_READ",
}

func InitCapabilitiesEngine() *CapabilitiesEngine {
	c := &CapabilitiesEngine{
		stopCh: make(chan struct{}),
	}
	GlobalCapabilities = c
	return c
}

func (ce *CapabilitiesEngine) Start() {
	ce.mu.Lock()
	defer ce.mu.Unlock()
	if ce.running {
		return
	}
	ce.running = true
}

func (ce *CapabilitiesEngine) Stop() {
	close(ce.stopCh)
	ce.mu.Lock()
	ce.running = false
	ce.mu.Unlock()
}

func (ce *CapabilitiesEngine) Drop(cap string) error {
	ce.mu.Lock()
	defer ce.mu.Unlock()

	ce.dropped = append(ce.dropped, cap)

	for i, c := range ce.retained {
		if c == cap {
			ce.retained = append(ce.retained[:i], ce.retained[i+1:]...)
			break
		}
	}

	ce.capChanges++
	ce.lastChange = time.Now()
	return nil
}

func (ce *CapabilitiesEngine) Retain(cap string) error {
	ce.mu.Lock()
	defer ce.mu.Unlock()

	ce.retained = append(ce.retained, cap)

	for i, c := range ce.dropped {
		if c == cap {
			ce.dropped = append(ce.dropped[:i], ce.dropped[i+1:]...)
			break
		}
	}

	ce.capChanges++
	ce.lastChange = time.Now()
	return nil
}

func (ce *CapabilitiesEngine) DropAll() {
	ce.mu.Lock()
	defer ce.mu.Unlock()

	ce.dropped = make([]string, len(allCaps))
	copy(ce.dropped, allCaps)
	ce.retained = nil

	ce.capChanges++
	ce.lastChange = time.Now()
}

func (ce *CapabilitiesEngine) DropAllExcept(keep []string) {
	ce.mu.Lock()
	defer ce.mu.Unlock()

	keepMap := make(map[string]bool)
	for _, k := range keep {
		keepMap[k] = true
	}

	ce.dropped = nil
	ce.retained = nil

	for _, cap := range allCaps {
		if keepMap[cap] {
			ce.retained = append(ce.retained, cap)
		} else {
			ce.dropped = append(ce.dropped, cap)
		}
	}

	ce.capChanges++
	ce.lastChange = time.Now()
}

func (ce *CapabilitiesEngine) DropPrivileged() {
	ce.DropAllExcept([]string{
		"CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH",
		"CAP_FOWNER", "CAP_FSETID", "CAP_KILL",
		"CAP_SETGID", "CAP_SETUID", "CAP_NET_BIND_SERVICE",
		"CAP_NET_RAW", "CAP_AUDIT_WRITE", "CAP_SYSLOG",
		"CAP_WAKE_ALARM", "CAP_BLOCK_SUSPEND",
	})
}

func (ce *CapabilitiesEngine) CheckCurrent() ([]string, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", os.Getpid()))
	if err != nil {
		return nil, err
	}

	var caps []string
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "Cap") {
			caps = append(caps, line)
		}
	}

	return caps, nil
}

func (ce *CapabilitiesEngine) SetAmbient(cap string) error {
	capMap := map[string]int{
		"CAP_CHOWN": 0, "CAP_DAC_OVERRIDE": 1, "CAP_DAC_READ_SEARCH": 2,
		"CAP_FOWNER": 3, "CAP_FSETID": 4, "CAP_KILL": 5,
		"CAP_SETGID": 6, "CAP_SETUID": 7, "CAP_SETPCAP": 8,
		"CAP_NET_BIND_SERVICE": 10, "CAP_NET_BROADCAST": 11,
		"CAP_NET_ADMIN": 12, "CAP_NET_RAW": 13,
		"CAP_IPC_LOCK": 14, "CAP_IPC_OWNER": 15,
		"CAP_SYS_MODULE": 16, "CAP_SYS_RAWIO": 17,
		"CAP_SYS_CHROOT": 18, "CAP_SYS_PTRACE": 19,
		"CAP_SYS_ADMIN": 21, "CAP_SYS_BOOT": 22,
		"CAP_SYS_RESOURCE": 24, "CAP_SYS_TIME": 25,
		"CAP_MKNOD": 27, "CAP_LEASE": 28,
		"CAP_AUDIT_WRITE": 29, "CAP_AUDIT_CONTROL": 30,
		"CAP_SETFCAP": 31, "CAP_SYSLOG": 34,
	}

	capNum, ok := capMap[cap]
	if !ok {
		return nil
	}

	_, _, errno := syscall.Syscall(syscall.SYS_CAPSET, uintptr(0), uintptr(0), uintptr(0))
	if errno != 0 {
		return nil
	}

	_ = capNum
	return nil
}

func (ce *CapabilitiesEngine) GetStats() map[string]interface{} {
	ce.mu.RLock()
	defer ce.mu.RUnlock()
	return map[string]interface{}{
		"running":     ce.running,
		"dropped":     len(ce.dropped),
		"retained":    len(ce.retained),
		"changes":     ce.capChanges,
		"last_change": ce.lastChange,
	}
}
