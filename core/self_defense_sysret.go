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

type SysRetEngine struct {
	mu          sync.RWMutex
	running     bool
	stopCh      chan struct{}
	syscallHits int64
	tracedProcs int64
	alerts      int64
	lastAlert   time.Time
}

var GlobalSysRet *SysRetEngine

func InitSysRetEngine() *SysRetEngine {
	s := &SysRetEngine{stopCh: make(chan struct{})}
	GlobalSysRet = s
	return s
}

func (se *SysRetEngine) Start() {
	se.mu.Lock()
	defer se.mu.Unlock()
	if se.running {
		return
	}
	se.running = true
	go se.loop()
}

func (se *SysRetEngine) loop() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-se.stopCh:
			return
		case <-ticker.C:
			se.detect()
		}
	}
}

func (se *SysRetEngine) detect() {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return
	}

	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "TracerPid:") {
			pid := strings.TrimSpace(strings.TrimPrefix(line, "TracerPid:"))
			if pid != "" && pid != "0" {
				se.mu.Lock()
				se.tracedProcs++
				se.alerts++
				se.lastAlert = time.Now()
				se.mu.Unlock()
			}
			break
		}
	}
}

func (se *SysRetEngine) GetStats() map[string]interface{} {
	se.mu.RLock()
	defer se.mu.RUnlock()
	return map[string]interface{}{
		"running":      se.running,
		"syscall_hits": se.syscallHits,
		"traced_procs": se.tracedProcs,
		"alerts":       se.alerts,
		"last_alert":   se.lastAlert,
	}
}

var _ = bufio.NewReader
var _ = fmt.Sprintf
var _ = rand.Int
