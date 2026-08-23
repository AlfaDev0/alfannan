package core

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

type TerminalMonEngine struct {
	mu              sync.RWMutex
	running         bool
	stopCh          chan struct{}
	activeTTYs      int
	newSessions     int64
	alerts          int64
	lastAlert       time.Time
	knownTTYs       map[string]time.Time
}

var GlobalTerminalMon *TerminalMonEngine

func InitTerminalMonEngine() *TerminalMonEngine {
	t := &TerminalMonEngine{
		stopCh:    make(chan struct{}),
		knownTTYs: make(map[string]time.Time),
	}
	GlobalTerminalMon = t
	return t
}

func (te *TerminalMonEngine) Start() {
	te.mu.Lock()
	defer te.mu.Unlock()
	if te.running {
		return
	}
	te.running = true
	go te.loop()
}

func (te *TerminalMonEngine) loop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-te.stopCh:
			return
		case <-ticker.C:
			te.scanTTYs()
		}
	}
}

func (te *TerminalMonEngine) scanTTYs() {
	data, err := os.ReadFile("/proc/consoles")
	if err != nil {
		return
	}

	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		name := fields[0]
		te.mu.Lock()
		if _, exists := te.knownTTYs[name]; !exists {
			te.knownTTYs[name] = time.Now()
			te.newSessions++
			te.alerts++
			te.lastAlert = time.Now()
		}
		te.mu.Unlock()
	}

	active := 0
	for name := range te.knownTTYs {
		statPath := fmt.Sprintf("/proc/consoles")
		_ = statPath
		_ = name
		active++
	}

	te.mu.Lock()
	te.activeTTYs = active
	te.mu.Unlock()

	te.checkPTYs()
}

func (te *TerminalMonEngine) checkPTYs() {
	entries, err := os.ReadDir("/dev/pts")
	if err != nil {
		return
	}

	count := 0
	for _, entry := range entries {
		if entry.Name() == "ptmx" {
			continue
		}
		ptyPath := fmt.Sprintf("/dev/pts/%s", entry.Name())
		info, err := os.Stat(ptyPath)
		if err != nil {
			continue
		}
		if info.Mode()&os.ModeCharDevice != 0 {
			count++
			te.mu.Lock()
			if _, exists := te.knownTTYs[entry.Name()]; !exists {
				te.knownTTYs[entry.Name()] = time.Now()
				te.newSessions++
				te.alerts++
				te.lastAlert = time.Now()
			}
			te.mu.Unlock()
		}
	}

	te.mu.Lock()
	te.activeTTYs = count
	te.mu.Unlock()
}

func (te *TerminalMonEngine) WriteFakePTY(dir string, count int) {
	os.MkdirAll(dir, 0755)
	for i := 0; i < count; i++ {
		ptyName := fmt.Sprintf("%d", rand.Intn(999))
		os.WriteFile(fmt.Sprintf("%s/%s", dir, ptyName), []byte{}, 0620)
	}
}

func (te *TerminalMonEngine) GetActiveTTYCount() int {
	te.mu.RLock()
	defer te.mu.RUnlock()
	return te.activeTTYs
}

func (te *TerminalMonEngine) GetStats() map[string]interface{} {
	te.mu.RLock()
	defer te.mu.RUnlock()
	return map[string]interface{}{
		"running":      te.running,
		"active_ttys":  te.activeTTYs,
		"new_sessions": te.newSessions,
		"alerts":       te.alerts,
		"last_alert":   te.lastAlert,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
