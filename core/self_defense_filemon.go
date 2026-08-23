package core

import (
	"fmt"
	"math/rand"
	"os"
	"sync"
	"time"
)

type FileMonEngine struct {
	mu          sync.RWMutex
	running     bool
	stopCh      chan struct{}
	accessCount int64
	alerts      int64
	lastAlert   time.Time
	fileSizes   map[string]int64
	fileTimes   map[string]time.Time
}

var GlobalFileMon *FileMonEngine

var sensitiveFiles = []string{
	"/etc/shadow",
	"/etc/passwd",
	"/etc/sudoers",
	"/etc/ssh/sshd_config",
	"/etc/ssh/ssh_config",
	"/root/.ssh/authorized_keys",
	"/root/.bashrc",
	"/etc/crontab",
	"/var/spool/cron/crontabs/root",
	"/etc/hosts.allow",
	"/etc/hosts.deny",
	"/etc/resolv.conf",
	"/etc/hostname",
	"/etc/hosts",
}

func InitFileMonEngine() *FileMonEngine {
	f := &FileMonEngine{
		stopCh:    make(chan struct{}),
		fileSizes: make(map[string]int64),
		fileTimes: make(map[string]time.Time),
	}
	GlobalFileMon = f
	return f
}

func (fe *FileMonEngine) Start() {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	if fe.running {
		return
	}
	fe.running = true
	fe.snapshot()
	go fe.loop()
}

func (fe *FileMonEngine) loop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-fe.stopCh:
			return
		case <-ticker.C:
			fe.checkFiles()
		}
	}
}

func (fe *FileMonEngine) snapshot() {
	for _, path := range sensitiveFiles {
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		fe.fileSizes[path] = info.Size()
		fe.fileTimes[path] = info.ModTime()
	}
}

func (fe *FileMonEngine) checkFiles() {
	for _, path := range sensitiveFiles {
		info, err := os.Stat(path)
		if err != nil {
			continue
		}

		fe.mu.Lock()
		if oldTime, exists := fe.fileTimes[path]; exists && info.ModTime().After(oldTime) {
			fe.accessCount++
			fe.alerts++
			fe.lastAlert = time.Now()
			fe.fileTimes[path] = info.ModTime()
			fe.fileSizes[path] = info.Size()
		} else if !exists {
			fe.fileTimes[path] = info.ModTime()
			fe.fileSizes[path] = info.Size()
		}
		fe.mu.Unlock()
	}
}

func (fe *FileMonEngine) TouchFile(path string) {
	now := time.Now()
	os.Chtimes(path, now, now)
}

func (fe *FileMonEngine) GetStats() map[string]interface{} {
	fe.mu.RLock()
	defer fe.mu.RUnlock()
	return map[string]interface{}{
		"running":      fe.running,
		"access_count": fe.accessCount,
		"alerts":       fe.alerts,
		"last_alert":   fe.lastAlert,
		"files":        len(fe.fileSizes),
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
