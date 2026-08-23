package core

import (
	"fmt"
	"math/rand"
	"os"
	"sync"
	"time"
)

type PAMWatchEngine struct {
	mu             sync.RWMutex
	running        bool
	stopCh         chan struct{}
	pamFiles       map[string]string
	changes        int64
	alerts         int64
	lastChange     time.Time
}

var GlobalPAMWatch *PAMWatchEngine

var pamPaths = []string{
	"/etc/pam.d/common-auth",
	"/etc/pam.d/common-account",
	"/etc/pam.d/common-password",
	"/etc/pam.d/common-session",
	"/etc/pam.d/sshd",
	"/etc/pam.d/login",
	"/etc/pam.d/su",
	"/etc/pam.d/sudo",
	"/etc/pam.d/system-auth",
	"/etc/pam.conf",
	"/etc/security/limits.conf",
	"/etc/security/pam_env.conf",
}

func InitPAMWatchEngine() *PAMWatchEngine {
	p := &PAMWatchEngine{
		stopCh:   make(chan struct{}),
		pamFiles: make(map[string]string),
	}
	GlobalPAMWatch = p
	return p
}

func (pe *PAMWatchEngine) Start() {
	pe.mu.Lock()
	defer pe.mu.Unlock()
	if pe.running {
		return
	}
	pe.running = true
	pe.snapshot()
	go pe.loop()
}

func (pe *PAMWatchEngine) loop() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-pe.stopCh:
			return
		case <-ticker.C:
			pe.check()
		}
	}
}

func (pe *PAMWatchEngine) snapshot() {
	for _, path := range pamPaths {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		pe.pamFiles[path] = string(data)
	}
}

func (pe *PAMWatchEngine) check() {
	for _, path := range pamPaths {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}

		current := string(data)

		pe.mu.Lock()
		if old, exists := pe.pamFiles[path]; exists && old != current {
			pe.changes++
			pe.alerts++
			pe.lastChange = time.Now()
			pe.pamFiles[path] = current
		} else if !exists {
			pe.pamFiles[path] = current
		}
		pe.mu.Unlock()
	}
}

func (pe *PAMWatchEngine) AddPAMRule(file, rule string) {
	data, err := os.ReadFile(file)
	if err != nil {
		return
	}
	newData := string(data) + "\n" + rule + "\n"
	os.WriteFile(file, []byte(newData), 0644)

	pe.mu.Lock()
	pe.pamFiles[file] = newData
	pe.changes++
	pe.mu.Unlock()
}

func (pe *PAMWatchEngine) WriteFakePAMConfig(dir string) {
	os.MkdirAll(dir, 0755)
	os.WriteFile(dir+"/common-auth", []byte(`auth    required        pam_unix.so nullok_secure
auth    required        pam_permit.so
auth    sufficient      pam_faillock.so authfail
`), 0644)
	os.WriteFile(dir+"/common-password", []byte(`password    requisite     pam_pwquality.so retry=3
password    sufficient    pam_unix.so sha512 shadow nullok
`), 0644)
	os.WriteFile(dir+"/common-session", []byte(`session    required    pam_unix.so
session    optional    pam_systemd.so
`), 0644)
}

func (pe *PAMWatchEngine) GetStats() map[string]interface{} {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	return map[string]interface{}{
		"running":    pe.running,
		"files":      len(pe.pamFiles),
		"changes":    pe.changes,
		"alerts":     pe.alerts,
		"last_change": pe.lastChange,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
