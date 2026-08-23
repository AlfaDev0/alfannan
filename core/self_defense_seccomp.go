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

type SeccompMonEngine struct {
	mu            sync.RWMutex
	running       bool
	stopCh        chan struct{}
	seccompMode   string
	seccompFilter bool
	alerts        int64
	modeChanges   int64
}

var GlobalSeccompMon *SeccompMonEngine

func InitSeccompMonEngine() *SeccompMonEngine {
	s := &SeccompMonEngine{stopCh: make(chan struct{})}
	GlobalSeccompMon = s
	return s
}

func (se *SeccompMonEngine) Start() {
	se.mu.Lock()
	defer se.mu.Unlock()
	if se.running {
		return
	}
	se.running = true
	se.detect()
	go se.loop()
}

func (se *SeccompMonEngine) loop() {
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

func (se *SeccompMonEngine) detect() {
	se.mu.Lock()
	defer se.mu.Unlock()

	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return
	}

	mode := ""
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "Seccomp:") {
			mode = strings.TrimSpace(strings.TrimPrefix(line, "Seccomp:"))
			break
		}
	}

	if mode != "" && mode != se.seccompMode {
		if se.seccompMode != "" {
			se.modeChanges++
			se.alerts++
		}
		se.seccompMode = mode
	}

	if mode == "2" {
		se.seccompFilter = true
	} else {
		se.seccompFilter = false
	}
}

func (se *SeccompMonEngine) IsSeccompEnabled() bool {
	se.mu.RLock()
	defer se.mu.RUnlock()
	return se.seccompMode == "2"
}

func (se *SeccompMonEngine) GetStats() map[string]interface{} {
	se.mu.RLock()
	defer se.mu.RUnlock()
	return map[string]interface{}{
		"running":       se.running,
		"seccomp_mode":  se.seccompMode,
		"filter_active": se.seccompFilter,
		"mode_changes":  se.modeChanges,
		"alerts":        se.alerts,
	}
}

var _ = bufio.NewReader
var _ = fmt.Sprintf
var _ = rand.Int
