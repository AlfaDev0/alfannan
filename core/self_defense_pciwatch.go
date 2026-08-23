package core

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

type PCIWatchEngine struct {
	mu            sync.RWMutex
	running       bool
	stopCh        chan struct{}
	knownDevices  int
	changes       int64
	alerts        int64
	lastChange    time.Time
}

var GlobalPCIWatch *PCIWatchEngine

func InitPCIWatchEngine() *PCIWatchEngine {
	p := &PCIWatchEngine{stopCh: make(chan struct{})}
	GlobalPCIWatch = p
	return p
}

func (pe *PCIWatchEngine) Start() {
	pe.mu.Lock()
	defer pe.mu.Unlock()
	if pe.running {
		return
	}
	pe.running = true
	pe.countDevices()
	go pe.loop()
}

func (pe *PCIWatchEngine) loop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-pe.stopCh:
			return
		case <-ticker.C:
			pe.countDevices()
		}
	}
}

func (pe *PCIWatchEngine) countDevices() {
	devices, err := os.ReadDir("/sys/bus/pci/devices")
	if err != nil {
		return
	}

	count := len(devices)

	pe.mu.Lock()
	defer pe.mu.Unlock()

	if pe.knownDevices != 0 && count != pe.knownDevices {
		pe.changes++
		pe.alerts++
		pe.lastChange = time.Now()
	}

	pe.knownDevices = count
}

func (pe *PCIWatchEngine) WriteFakePCIDevices(dir string) {
	os.MkdirAll(dir, 0755)

	devices := []struct {
		id   string
		vendor string
		device string
		class string
	}{
		{"0000:00:00.0", "8086", "1237", "060000"},
		{"0000:00:01.0", "8086", "7000", "060100"},
		{"0000:00:02.0", "8086", "7010", "030000"},
		{"0000:00:03.0", "8086", "7113", "080000"},
		{"0000:00:04.0", "8086", "7191", "020000"},
		{"0000:00:05.0", "8086", "2415", "040300"},
		{"0000:00:06.0", "8086", "2425", "01018a"},
		{"0000:00:07.0", "8086", "2435", "0c0300"},
		{"0000:00:08.0", "10ec", "8139", "020000"},
		{"0000:00:09.0", "1002", "515e", "030000"},
	}

	for _, d := range devices {
		devDir := fmt.Sprintf("%s/%s", dir, d.id)
		os.MkdirAll(devDir, 0755)
		os.WriteFile(devDir+"/vendor", []byte("0x"+d.vendor+"\n"), 0644)
		os.WriteFile(devDir+"/device", []byte("0x"+d.device+"\n"), 0644)
		os.WriteFile(devDir+"/class", []byte("0x"+d.class+"\n"), 0644)
		os.WriteFile(devDir+"/irq", []byte(fmt.Sprintf("%d\n", 10+rand.Intn(10))), 0644)
	}
}

func (pe *PCIWatchEngine) GetStats() map[string]interface{} {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	return map[string]interface{}{
		"running":       pe.running,
		"known_devices": pe.knownDevices,
		"changes":       pe.changes,
		"alerts":        pe.alerts,
		"last_change":   pe.lastChange,
	}
}

var _ = strings.TrimSpace
