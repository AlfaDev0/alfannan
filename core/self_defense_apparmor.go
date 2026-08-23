package core

import (
	"bufio"
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

type AppArmorMonEngine struct {
	mu            sync.RWMutex
	running       bool
	stopCh        chan struct{}
	appArmorDir   string
	profiles      []string
	enforcing     bool
	complain      bool
	alerts        int64
}

var GlobalAppArmorMon *AppArmorMonEngine

func InitAppArmorMonEngine() *AppArmorMonEngine {
	a := &AppArmorMonEngine{stopCh: make(chan struct{}), appArmorDir: "/sys/kernel/security/apparmor"}
	GlobalAppArmorMon = a
	return a
}

func (ae *AppArmorMonEngine) Start() {
	ae.mu.Lock()
	defer ae.mu.Unlock()
	if ae.running {
		return
	}
	ae.running = true
	ae.detect()
	go ae.loop()
}

func (ae *AppArmorMonEngine) loop() {
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ae.stopCh:
			return
		case <-ticker.C:
			ae.detect()
		}
	}
}

func (ae *AppArmorMonEngine) detect() {
	ae.mu.Lock()
	defer ae.mu.Unlock()

	if _, err := os.Stat(ae.appArmorDir); err != nil {
		return
	}

	entries, err := os.ReadDir(ae.appArmorDir + "/profiles")
	if err == nil {
		var profiles []string
		for _, entry := range entries {
			profiles = append(profiles, entry.Name())
		}
		ae.profiles = profiles
	}

	data, err := os.ReadFile(ae.appArmorDir + "/profiles")
	if err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.Contains(line, " (enforce)") {
				ae.enforcing = true
			}
			if strings.Contains(line, " (complain)") {
				ae.complain = true
			}
		}
	}

	if _, err := os.Stat(ae.appArmorDir + "/enabled"); err == nil {
		_ = err
	}
}

func (ae *AppArmorMonEngine) WriteFakeAppArmor(dir string) {
	os.MkdirAll(dir+("/apparmor/profiles"), 0755)
	os.MkdirAll(dir+("/apparmor/policy"), 0755)
	os.MkdirAll(dir+("/apparmor/.features"), 0755)

	os.WriteFile(dir+("/apparmor/enabled"), []byte("Y\n"), 0644)
	os.WriteFile(dir+("/apparmor/profiles"), []byte("/usr/bin/alfannan (enforce)\n/usr/sbin/alfannand (enforce)\n/sbin/dhclient (enforce)\n/usr/sbin/sshd (enforce)\n/sbin/iptables (complain)\n"), 0644)
}

func (ae *AppArmorMonEngine) GetStats() map[string]interface{} {
	ae.mu.RLock()
	defer ae.mu.RUnlock()
	return map[string]interface{}{
		"running":    ae.running,
		"profiles":   len(ae.profiles),
		"enforcing":  ae.enforcing,
		"complain":   ae.complain,
		"alerts":     ae.alerts,
	}
}

var _ = bufio.NewReader
var _ = fmt.Sprintf
var _ = rand.Int
