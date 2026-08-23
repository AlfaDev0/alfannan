package core

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

type SysctlWatchEngine struct {
	mu          sync.RWMutex
	running     bool
	stopCh      chan struct{}
	known       map[string]string
	changes     int64
	alerts      int64
	lastChange  time.Time
}

var GlobalSysctlWatch *SysctlWatchEngine

var sysctlKeys = []string{
	"kernel.hostname",
	"kernel.domainname",
	"kernel.osrelease",
	"kernel.ostype",
	"kernel.version",
	"net.ipv4.ip_forward",
	"net.ipv4.conf.all.rp_filter",
	"net.ipv4.tcp_syncookies",
	"kernel.exec-shield",
	"kernel.randomize_va_space",
	"kernel.core_pattern",
	"kernel.panic",
	"kernel.pid_max",
}

func InitSysctlWatchEngine() *SysctlWatchEngine {
	s := &SysctlWatchEngine{
		stopCh: make(chan struct{}),
		known:  make(map[string]string),
	}
	GlobalSysctlWatch = s
	return s
}

func (se *SysctlWatchEngine) Start() {
	se.mu.Lock()
	defer se.mu.Unlock()
	if se.running {
		return
	}
	se.running = true
	se.snapshot()
	go se.loop()
}

func (se *SysctlWatchEngine) loop() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-se.stopCh:
			return
		case <-ticker.C:
			se.check()
		}
	}
}

func (se *SysctlWatchEngine) snapshot() {
	for _, key := range sysctlKeys {
		path := fmt.Sprintf("/proc/sys/%s", strings.ReplaceAll(key, ".", "/"))
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		se.known[key] = strings.TrimSpace(string(data))
	}
}

func (se *SysctlWatchEngine) check() {
	for _, key := range sysctlKeys {
		path := fmt.Sprintf("/proc/sys/%s", strings.ReplaceAll(key, ".", "/"))
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}

		current := strings.TrimSpace(string(data))

		se.mu.Lock()
		if old, exists := se.known[key]; exists && old != current {
			se.changes++
			se.alerts++
			se.lastChange = time.Now()
			se.known[key] = current
		} else if !exists {
			se.known[key] = current
		}
		se.mu.Unlock()
	}
}

func (se *SysctlWatchEngine) SetSysctl(key, value string) {
	path := fmt.Sprintf("/proc/sys/%s", strings.ReplaceAll(key, ".", "/"))
	os.WriteFile(path, []byte(value+"\n"), 0644)

	se.mu.Lock()
	se.known[key] = value
	se.mu.Unlock()
}

func (se *SysctlWatchEngine) WriteFakeSysctl(dir string) {
	os.MkdirAll(dir, 0755)
	os.WriteFile(dir+"/hostname", []byte("localhost\n"), 0644)
	os.WriteFile(dir+"/domainname", []byte("localdomain\n"), 0644)
	os.WriteFile(dir+"/osrelease", []byte("5.15.0-generic\n"), 0644)
	os.WriteFile(dir+"/ostype", []byte("Linux\n"), 0644)

	netDir := dir + "/net/ipv4"
	os.MkdirAll(netDir, 0755)
	os.WriteFile(netDir+"/ip_forward", []byte("0\n"), 0644)
	os.WriteFile(netDir+"/tcp_syncookies", []byte("1\n"), 0644)
	os.WriteFile(netDir+"/conf/all/rp_filter", []byte("2\n"), 0644)
}

func (se *SysctlWatchEngine) GetStats() map[string]interface{} {
	se.mu.RLock()
	defer se.mu.RUnlock()
	return map[string]interface{}{
		"running":     se.running,
		"monitored":   len(se.known),
		"changes":     se.changes,
		"alerts":      se.alerts,
		"last_change": se.lastChange,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
