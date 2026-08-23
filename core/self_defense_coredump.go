package core

import (
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type CoreDumpEngine struct {
	mu            sync.RWMutex
	running       bool
	stopCh        chan struct{}
	coredumpDir   string
	pattern       string
	lastDumpTime  time.Time
	dumpCount     int64
	alerts        int64
}

var GlobalCoreDump *CoreDumpEngine

func InitCoreDumpEngine() *CoreDumpEngine {
	c := &CoreDumpEngine{stopCh: make(chan struct{})}
	GlobalCoreDump = c
	return c
}

func (ce *CoreDumpEngine) Start() {
	ce.mu.Lock()
	defer ce.mu.Unlock()
	if ce.running {
		return
	}
	ce.running = true
	ce.detect()
	go ce.loop()
}

func (ce *CoreDumpEngine) loop() {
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

func (ce *CoreDumpEngine) detect() {
	ce.mu.Lock()
	defer ce.mu.Unlock()

	data, err := os.ReadFile("/proc/sys/kernel/core_pattern")
	if err == nil {
		ce.pattern = strings.TrimSpace(string(data))
	}

	data, err = os.ReadFile("/proc/sys/kernel/core_uses_pid")
	if err == nil {
		_ = data
	}

	entries, err := os.ReadDir("/var/lib/systemd/coredump/")
	if err == nil {
		for _, entry := range entries {
			if strings.HasSuffix(entry.Name(), ".core") {
				ce.dumpCount++
				info, err := entry.Info()
				if err == nil && info.ModTime().After(ce.lastDumpTime) {
					ce.lastDumpTime = info.ModTime()
				}
			}
		}
	}

	if ce.dumpCount > 0 {
		ce.alerts++
	}
}

func (ce *CoreDumpEngine) WriteFakeCoredump(dir string, count int) {
	os.MkdirAll(dir, 0755)
	for i := 0; i < count; i++ {
		pid := 1000 + rand.Intn(60000)
		comm := fmt.Sprintf("alfannan-engine-%d", rand.Intn(99))
		ts := time.Now().Add(-time.Duration(rand.Intn(86400)) * time.Second).Unix()
		path := filepath.Join(dir, fmt.Sprintf("core.%s.%d.%d.core", comm, pid, ts))
		data := make([]byte, 64+rand.Intn(256))
		for j := range data {
			data[j] = byte(rand.Intn(256))
		}
		os.WriteFile(path, data, 0644)
	}
}

func (ce *CoreDumpEngine) GetStats() map[string]interface{} {
	ce.mu.RLock()
	defer ce.mu.RUnlock()
	return map[string]interface{}{
		"running":      ce.running,
		"pattern":      ce.pattern,
		"dump_count":   ce.dumpCount,
		"last_dump":    ce.lastDumpTime,
		"alerts":       ce.alerts,
	}
}

var _ = rand.Int
var _ = fmt.Sprintf
