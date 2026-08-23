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

type FUSEEngine struct {
	mu              sync.RWMutex
	running         bool
	stopCh          chan struct{}
	fuseMounted     bool
	fuseMounts      []string
	fuseLibraries   []string
	alerts          int64
}

var GlobalFUSE *FUSEEngine

func InitFUSEEngine() *FUSEEngine {
	f := &FUSEEngine{stopCh: make(chan struct{})}
	GlobalFUSE = f
	return f
}

func (fe *FUSEEngine) Start() {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	if fe.running {
		return
	}
	fe.running = true
	fe.detect()
	go fe.loop()
}

func (fe *FUSEEngine) loop() {
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-fe.stopCh:
			return
		case <-ticker.C:
			fe.detect()
		}
	}
}

func (fe *FUSEEngine) detect() {
	fe.mu.Lock()
	defer fe.mu.Unlock()

	data, err := os.ReadFile("/proc/mounts")
	if err == nil {
		var mounts []string
		scanner := bufio.NewScanner(strings.NewReader(string(data)))
		for scanner.Scan() {
			line := scanner.Text()
			if strings.Contains(line, "fuse") || strings.Contains(line, "fusectl") {
				mounts = append(mounts, line)
			}
		}
		fe.fuseMounts = mounts
		fe.fuseMounted = len(mounts) > 0
	}

	libs := []string{
		"/usr/lib/x86_64-linux-gnu/libfuse3.so.3",
		"/usr/lib/x86_64-linux-gnu/libfuse.so.2",
		"/lib/x86_64-linux-gnu/libfuse3.so.3",
		"/lib/x86_64-linux-gnu/libfuse.so.2",
	}
	for _, lib := range libs {
		if _, err := os.Stat(lib); err == nil {
			fe.fuseLibraries = append(fe.fuseLibraries, lib)
		}
	}

	if fe.fuseMounted && len(fe.fuseLibraries) > 0 {
		fe.alerts++
	}
}

func (fe *FUSEEngine) GetStats() map[string]interface{} {
	fe.mu.RLock()
	defer fe.mu.RUnlock()
	return map[string]interface{}{
		"running":       fe.running,
		"fuse_mounted":  fe.fuseMounted,
		"fuse_mounts":   fe.fuseMounts,
		"fuse_libs":     len(fe.fuseLibraries),
		"alerts":        fe.alerts,
	}
}

var _ = rand.Int
var _ = fmt.Sprintf
