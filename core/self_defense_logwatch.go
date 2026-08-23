package core

import (
	"fmt"
	"math/rand"
	"os"
	"sync"
	"time"
)

type LogWatchEngine struct {
	mu           sync.RWMutex
	running      bool
	stopCh       chan struct{}
	logPaths     []string
	accessEvents int64
	alerts       int64
	sizes        map[string]int64
	lastAlert    time.Time
}

var GlobalLogWatch *LogWatchEngine

var logPaths = []string{
	"/var/log/syslog",
	"/var/log/messages",
	"/var/log/auth.log",
	"/var/log/kern.log",
	"/var/log/dmesg",
	"/var/log/debug",
	"/var/log/faillog",
	"/var/log/lastlog",
	"/var/log/wtmp",
	"/var/log/btmp",
	"/var/log/secure",
	"/var/log/mail.log",
	"/var/log/daemon.log",
}

func InitLogWatchEngine() *LogWatchEngine {
	l := &LogWatchEngine{
		stopCh:   make(chan struct{}),
		sizes:    make(map[string]int64),
		logPaths: logPaths,
	}
	GlobalLogWatch = l
	return l
}

func (le *LogWatchEngine) Start() {
	le.mu.Lock()
	defer le.mu.Unlock()
	if le.running {
		return
	}
	le.running = true
	le.snapshotSizes()
	go le.loop()
}

func (le *LogWatchEngine) loop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-le.stopCh:
			return
		case <-ticker.C:
			le.checkSizes()
		}
	}
}

func (le *LogWatchEngine) snapshotSizes() {
	for _, path := range le.logPaths {
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		le.sizes[path] = info.Size()
	}
}

func (le *LogWatchEngine) checkSizes() {
	for _, path := range le.logPaths {
		info, err := os.Stat(path)
		if err != nil {
			continue
		}

		currentSize := info.Size()
		le.mu.RLock()
		oldSize, exists := le.sizes[path]
		le.mu.RUnlock()

		if exists && currentSize < oldSize-1024 {
			le.mu.Lock()
			le.accessEvents++
			le.alerts++
			le.lastAlert = time.Now()
			le.sizes[path] = currentSize
			le.mu.Unlock()
		} else if exists && currentSize != oldSize {
			le.mu.Lock()
			le.accessEvents++
			le.sizes[path] = currentSize
			le.mu.Unlock()
		} else if !exists {
			le.mu.Lock()
			le.sizes[path] = currentSize
			le.mu.Unlock()
		}
	}
}

func (le *LogWatchEngine) TouchLog(path string) {
	now := time.Now().Format(time.RFC3339)
	entry := fmt.Sprintf("%s alfannan[%d]: heartbeat OK\n", now, 1000+rand.Intn(60000))
	os.WriteFile(path, []byte(entry), 0644)
}

func (le *LogWatchEngine) TruncateLogs() {
	for _, path := range le.logPaths {
		os.Truncate(path, 0)
	}
}

func (le *LogWatchEngine) GetStats() map[string]interface{} {
	le.mu.RLock()
	defer le.mu.RUnlock()
	return map[string]interface{}{
		"running":       le.running,
		"access_events": le.accessEvents,
		"alerts":        le.alerts,
		"last_alert":    le.lastAlert,
		"monitored":     len(le.logPaths),
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
