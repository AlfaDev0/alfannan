package core

import (
	"fmt"
	"math/rand"
	"os"
	"sync"
	"time"
)

type FWMonEngine struct {
	mu            sync.RWMutex
	running       bool
	stopCh        chan struct{}
	knownRules    []string
	ruleChanges   int64
	alerts        int64
	lastChange    time.Time
}

var GlobalFWMon *FWMonEngine

var fwPaths = []string{
	"/proc/net/ip_tables_names",
	"/proc/net/ip6_tables_names",
	"/proc/net/ip_tables_targets",
	"/proc/net/arp",
}

func InitFWMonEngine() *FWMonEngine {
	f := &FWMonEngine{
		stopCh:     make(chan struct{}),
		knownRules: make([]string, 0),
	}
	GlobalFWMon = f
	return f
}

func (fe *FWMonEngine) Start() {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	if fe.running {
		return
	}
	fe.running = true
	fe.snapshot()
	go fe.loop()
}

func (fe *FWMonEngine) loop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-fe.stopCh:
			return
		case <-ticker.C:
			fe.check()
		}
	}
}

func (fe *FWMonEngine) snapshot() {
	for _, path := range fwPaths {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		fe.knownRules = append(fe.knownRules, string(data))
	}
}

func (fe *FWMonEngine) check() {
	for i, path := range fwPaths {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}

		current := string(data)

		fe.mu.Lock()
		if i < len(fe.knownRules) && fe.knownRules[i] != current {
			fe.ruleChanges++
			fe.alerts++
			fe.lastChange = time.Now()
			fe.knownRules[i] = current
		}
		fe.mu.Unlock()
	}
}

func (fe *FWMonEngine) WriteNFRules(path string, rules []string) {
	data := "*filter\n"
	for _, rule := range rules {
		data += rule + "\n"
	}
	data += "COMMIT\n"
	os.WriteFile(path, []byte(data), 0644)
}

func (fe *FWMonEngine) FlushIPTables() {
	os.WriteFile("/proc/net/ip_tables_names", []byte(""), 0644)
}

func (fe *FWMonEngine) GetStats() map[string]interface{} {
	fe.mu.RLock()
	defer fe.mu.RUnlock()
	return map[string]interface{}{
		"running":      fe.running,
		"rule_changes": fe.ruleChanges,
		"alerts":       fe.alerts,
		"last_change":  fe.lastChange,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
