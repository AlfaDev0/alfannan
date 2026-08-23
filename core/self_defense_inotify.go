package core

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

type InotifyMonEngine struct {
	mu          sync.RWMutex
	running     bool
	stopCh      chan struct{}
	watchDirs   []string
	accessCount int64
	modifyCount int64
	alerts      int64
}

var GlobalInotifyMon *InotifyMonEngine

func InitInotifyMonEngine() *InotifyMonEngine {
	i := &InotifyMonEngine{
		stopCh:    make(chan struct{}),
		watchDirs: []string{"/etc", "/bin", "/sbin", "/usr/bin", "/usr/sbin", "/lib", "/lib64"},
	}
	GlobalInotifyMon = i
	return i
}

func (ie *InotifyMonEngine) Start() {
	ie.mu.Lock()
	defer ie.mu.Unlock()
	if ie.running {
		return
	}
	ie.running = true
	go ie.loop()
}

func (ie *InotifyMonEngine) loop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ie.stopCh:
			return
		case <-ticker.C:
			ie.detect()
		}
	}
}

func (ie *InotifyMonEngine) detect() {
	ie.mu.Lock()
	defer ie.mu.Unlock()

	current := ie.readAccessTime("/etc/shadow")
	if current > 0 {
		ie.accessCount++
		ie.alerts++
	}

	for _, dir := range ie.watchDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			info, err := entry.Info()
			if err != nil {
				continue
			}
			modTime := info.ModTime()
			if time.Since(modTime) < time.Hour {
				ie.modifyCount++
			}
		}
	}
}

func (ie *InotifyMonEngine) readAccessTime(path string) int64 {
	info, err := os.Stat(path)
	if err != nil {
		return 0
	}
	stat, ok := info.Sys().(interface{ Atim() interface{ Sec() int64 } })
	if !ok {
		return 0
	}
	return stat.Atim().Sec()
}

func (ie *InotifyMonEngine) GetStats() map[string]interface{} {
	ie.mu.RLock()
	defer ie.mu.RUnlock()
	return map[string]interface{}{
		"running":      ie.running,
		"watch_dirs":   len(ie.watchDirs),
		"access_count": ie.accessCount,
		"modify_count": ie.modifyCount,
		"alerts":       ie.alerts,
	}
}

var _ = strings.Split
var _ = fmt.Sprintf
var _ = rand.Int
