package core

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

type EFIWatchEngine struct {
	mu            sync.RWMutex
	running       bool
	stopCh        chan struct{}
	mountPoints   []string
	changes       int64
	alerts        int64
	lastChange    time.Time
	knownEntries  map[string]string
}

var GlobalEFIWatch *EFIWatchEngine

func InitEFIWatchEngine() *EFIWatchEngine {
	e := &EFIWatchEngine{
		stopCh:       make(chan struct{}),
		knownEntries: make(map[string]string),
	}
	GlobalEFIWatch = e
	return e
}

func (ee *EFIWatchEngine) Start() {
	ee.mu.Lock()
	defer ee.mu.Unlock()
	if ee.running {
		return
	}
	ee.running = true
	ee.scanMounts()
	ee.snapshotBootEntries()
	go ee.loop()
}

func (ee *EFIWatchEngine) loop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ee.stopCh:
			return
		case <-ticker.C:
			ee.scanMounts()
			ee.checkBootEntries()
		}
	}
}

func (ee *EFIWatchEngine) scanMounts() {
	data, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return
	}

	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		if strings.HasPrefix(fields[1], "/boot/efi") || strings.Contains(fields[1], "efi") {
			ee.mu.Lock()
			found := false
			for _, m := range ee.mountPoints {
				if m == fields[1] {
					found = true
					break
				}
			}
			if !found {
				ee.mountPoints = append(ee.mountPoints, fields[1])
			}
			ee.mu.Unlock()
		}
	}
}

func (ee *EFIWatchEngine) snapshotBootEntries() {
	data, err := os.ReadFile("/sys/firmware/efi/efivars")
	if err != nil {
		return
	}
	_ = data
}

func (ee *EFIWatchEngine) checkBootEntries() {
	entries, err := os.ReadDir("/sys/firmware/efi/efivars")
	if err != nil {
		return
	}

	current := make(map[string]string)
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		fullPath := fmt.Sprintf("/sys/firmware/efi/efivars/%s", entry.Name())
		current[entry.Name()] = fullPath
	}

	ee.mu.Lock()
	defer ee.mu.Unlock()

	if len(ee.knownEntries) == 0 {
		ee.knownEntries = current
		return
	}

	for name := range current {
		if _, exists := ee.knownEntries[name]; !exists {
			ee.changes++
			ee.alerts++
			ee.lastChange = time.Now()
		}
	}

	for name := range ee.knownEntries {
		if _, exists := current[name]; !exists {
			ee.changes++
			ee.alerts++
			ee.lastChange = time.Now()
		}
	}
}

func (ee *EFIWatchEngine) WriteFakeEFIVariable(name, data string) {
	path := fmt.Sprintf("/sys/firmware/efi/efivars/%s", name)
	os.WriteFile(path, []byte(data), 0644)
}

func (ee *EFIWatchEngine) GetStats() map[string]interface{} {
	ee.mu.RLock()
	defer ee.mu.RUnlock()
	return map[string]interface{}{
		"running":      ee.running,
		"mount_points": ee.mountPoints,
		"changes":      ee.changes,
		"alerts":       ee.alerts,
		"last_change":  ee.lastChange,
		"known_efi":    len(ee.knownEntries),
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
