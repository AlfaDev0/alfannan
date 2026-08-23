package core

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

type ARPWatchEngine struct {
	mu              sync.RWMutex
	running         bool
	stopCh          chan struct{}
	knownEntries    map[string]string
	changes         int64
	alerts          int64
	lastChange      time.Time
	spoofAttempts   int64
}

var GlobalARPWatch *ARPWatchEngine

func InitARPWatchEngine() *ARPWatchEngine {
	a := &ARPWatchEngine{
		stopCh:       make(chan struct{}),
		knownEntries: make(map[string]string),
	}
	GlobalARPWatch = a
	return a
}

func (ae *ARPWatchEngine) Start() {
	ae.mu.Lock()
	defer ae.mu.Unlock()
	if ae.running {
		return
	}
	ae.running = true
	ae.snapshot()
	go ae.loop()
}

func (ae *ARPWatchEngine) loop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ae.stopCh:
			return
		case <-ticker.C:
			ae.check()
		}
	}
}

func (ae *ARPWatchEngine) snapshot() {
	data, err := os.ReadFile("/proc/net/arp")
	if err != nil {
		return
	}

	lines := strings.Split(string(data), "\n")
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		if len(fields) >= 4 {
			ip := fields[0]
			mac := fields[3]
			if mac != "00:00:00:00:00:00" {
				ae.knownEntries[ip] = mac
			}
		}
	}
}

func (ae *ARPWatchEngine) check() {
	data, err := os.ReadFile("/proc/net/arp")
	if err != nil {
		return
	}

	ae.mu.Lock()
	defer ae.mu.Unlock()

	lines := strings.Split(string(data), "\n")
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}

		ip := fields[0]
		mac := fields[3]
		hw := fields[1]

		if hw != "0x1" || mac == "00:00:00:00:00:00" {
			continue
		}

		if oldMAC, exists := ae.knownEntries[ip]; exists {
			if oldMAC != mac {
				ae.changes++
				ae.alerts++
				ae.spoofAttempts++
				ae.lastChange = time.Now()
				ae.knownEntries[ip] = mac
			}
		} else {
			ae.knownEntries[ip] = mac
		}
	}
}

func (ae *ARPWatchEngine) RemoveEntry(ip string) {
	data, err := os.ReadFile("/proc/net/arp")
	if err != nil {
		return
	}

	var newLines []string
	lines := strings.Split(string(data), "\n")
	for _, line := range lines {
		fields := strings.Fields(line)
		if len(fields) > 0 && fields[0] == ip {
			continue
		}
		newLines = append(newLines, line)
	}

	os.WriteFile("/proc/net/arp", []byte(strings.Join(newLines, "\n")), 0644)

	ae.mu.Lock()
	delete(ae.knownEntries, ip)
	ae.mu.Unlock()
}

func (ae *ARPWatchEngine) AddEntry(ip, mac string) {
	data, err := os.ReadFile("/proc/net/arp")
	if err != nil {
		return
	}
	entry := fmt.Sprintf("%s 0x1 0x2 00:%s:%s * eth0", ip, mac, mac)
	os.WriteFile("/proc/net/arp", []byte(string(data)+entry+"\n"), 0644)
}

func (ae *ARPWatchEngine) GetStats() map[string]interface{} {
	ae.mu.RLock()
	defer ae.mu.RUnlock()
	return map[string]interface{}{
		"running":        ae.running,
		"known_entries":  len(ae.knownEntries),
		"changes":        ae.changes,
		"alerts":         ae.alerts,
		"spoof_attempts": ae.spoofAttempts,
		"last_change":    ae.lastChange,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
