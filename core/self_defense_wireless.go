package core

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

type WirelessMonEngine struct {
	mu          sync.RWMutex
	running     bool
	stopCh      chan struct{}
	interfaces  []string
	alerts      int64
	monMode     bool
}

var GlobalWirelessMon *WirelessMonEngine

func InitWirelessMonEngine() *WirelessMonEngine {
	w := &WirelessMonEngine{stopCh: make(chan struct{})}
	GlobalWirelessMon = w
	return w
}

func (we *WirelessMonEngine) Start() {
	we.mu.Lock()
	defer we.mu.Unlock()
	if we.running {
		return
	}
	we.running = true
	we.detect()
	go we.loop()
}

func (we *WirelessMonEngine) loop() {
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-we.stopCh:
			return
		case <-ticker.C:
			we.detect()
		}
	}
}

func (we *WirelessMonEngine) detect() {
	we.mu.Lock()
	defer we.mu.Unlock()

	entries, err := os.ReadDir("/sys/class/net/")
	if err != nil {
		return
	}

	var ifaces []string
	for _, entry := range entries {
		name := entry.Name()
		wirelessPath := fmt.Sprintf("/sys/class/net/%s/wireless", name)
		if _, err := os.Stat(wirelessPath); err == nil {
			ifaces = append(ifaces, name)

			typeData, err := os.ReadFile(fmt.Sprintf("/sys/class/net/%s/type", name))
			if err == nil && strings.TrimSpace(string(typeData)) == "803" {
				we.monMode = true
				we.alerts++
			}
		}
	}
	we.interfaces = ifaces
}

func (we *WirelessMonEngine) GetStats() map[string]interface{} {
	we.mu.RLock()
	defer we.mu.RUnlock()
	return map[string]interface{}{
		"running":    we.running,
		"interfaces": len(we.interfaces),
		"monitor_mode": we.monMode,
		"alerts":     we.alerts,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
