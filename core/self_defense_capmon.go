package core

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

type CapMonEngine struct {
	mu            sync.RWMutex
	running       bool
	stopCh        chan struct{}
	capChanges    int64
	prevCapEff    string
	prevCapInh    string
	prevCapBnd    string
	alerts        int64
	lastAlert     time.Time
}

var GlobalCapMon *CapMonEngine

func InitCapMonEngine() *CapMonEngine {
	c := &CapMonEngine{stopCh: make(chan struct{})}
	GlobalCapMon = c
	return c
}

func (ce *CapMonEngine) Start() {
	ce.mu.Lock()
	defer ce.mu.Unlock()
	if ce.running {
		return
	}
	ce.running = true
	ce.detect()
	go ce.loop()
}

func (ce *CapMonEngine) loop() {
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

func (ce *CapMonEngine) detect() {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return
	}

	var capEff, capInh, capBnd string
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "CapEff:") {
			capEff = strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
		} else if strings.HasPrefix(line, "CapInh:") {
			capInh = strings.TrimSpace(strings.TrimPrefix(line, "CapInh:"))
		} else if strings.HasPrefix(line, "CapBnd:") {
			capBnd = strings.TrimSpace(strings.TrimPrefix(line, "CapBnd:"))
		}
	}

	ce.mu.Lock()
	defer ce.mu.Unlock()

	if ce.prevCapEff != "" && capEff != ce.prevCapEff {
		ce.capChanges++
		ce.alerts++
		ce.lastAlert = time.Now()
	}
	if ce.prevCapInh != "" && capInh != ce.prevCapInh {
		ce.capChanges++
	}
	if ce.prevCapBnd != "" && capBnd != ce.prevCapBnd {
		ce.capChanges++
	}

	ce.prevCapEff = capEff
	ce.prevCapInh = capInh
	ce.prevCapBnd = capBnd
}

func (ce *CapMonEngine) GetStats() map[string]interface{} {
	ce.mu.RLock()
	defer ce.mu.RUnlock()
	return map[string]interface{}{
		"running":     ce.running,
		"cap_changes": ce.capChanges,
		"cap_eff":     ce.prevCapEff,
		"alerts":      ce.alerts,
		"last_alert":  ce.lastAlert,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
