package core

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

type IOCTLMonEngine struct {
	mu         sync.RWMutex
	running    bool
	stopCh     chan struct{}
	ioctlCalls int64
	alerts     int64
	lastAlert  time.Time
}

var GlobalIOCTLMon *IOCTLMonEngine

func InitIOCTLMonEngine() *IOCTLMonEngine {
	i := &IOCTLMonEngine{stopCh: make(chan struct{})}
	GlobalIOCTLMon = i
	return i
}

func (ie *IOCTLMonEngine) Start() {
	ie.mu.Lock()
	defer ie.mu.Unlock()
	if ie.running {
		return
	}
	ie.running = true
	go ie.loop()
}

func (ie *IOCTLMonEngine) loop() {
	ticker := time.NewTicker(10 * time.Second)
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

func (ie *IOCTLMonEngine) detect() {
	data, err := os.ReadFile("/proc/self/io")
	if err != nil {
		return
	}

	for _, line := range strings.Split(string(data), "\n") {
		if strings.Contains(line, "sysc") {
			ie.mu.Lock()
			ie.ioctlCalls++
			ie.mu.Unlock()
		}
	}
}

func (ie *IOCTLMonEngine) GetStats() map[string]interface{} {
	ie.mu.RLock()
	defer ie.mu.RUnlock()
	return map[string]interface{}{
		"running":     ie.running,
		"ioctl_calls": ie.ioctlCalls,
		"alerts":      ie.alerts,
		"last_alert":  ie.lastAlert,
	}
}

var _ = rand.Int
var _ = fmt.Sprintf
