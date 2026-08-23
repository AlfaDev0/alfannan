package core

import (
	"fmt"
	"math/rand"
	"os"
	"sync"
	"time"
)

type ThermalMonEngine struct {
	mu          sync.RWMutex
	running     bool
	stopCh      chan struct{}
	thermalZones []string
	tempReadings map[string]float64
	alerts      int64
}

var GlobalThermalMon *ThermalMonEngine

func InitThermalMonEngine() *ThermalMonEngine {
	t := &ThermalMonEngine{
		stopCh:       make(chan struct{}),
		tempReadings: make(map[string]float64),
	}
	GlobalThermalMon = t
	return t
}

func (te *ThermalMonEngine) Start() {
	te.mu.Lock()
	defer te.mu.Unlock()
	if te.running {
		return
	}
	te.running = true
	te.detect()
	go te.loop()
}

func (te *ThermalMonEngine) loop() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-te.stopCh:
			return
		case <-ticker.C:
			te.detect()
		}
	}
}

func (te *ThermalMonEngine) detect() {
	te.mu.Lock()
	defer te.mu.Unlock()

	entries, err := os.ReadDir("/sys/class/thermal/")
	if err != nil {
		return
	}

	var zones []string
	for _, entry := range entries {
		if !entry.IsDir() || !stringsHasPrefix(entry.Name(), "thermal_zone") {
			continue
		}
		zones = append(zones, entry.Name())
		tempData, err := os.ReadFile(fmt.Sprintf("/sys/class/thermal/%s/temp", entry.Name()))
		if err != nil {
			continue
		}
		temp := 0.0
		fmt.Sscanf(string(tempData), "%f", &temp)
		te.tempReadings[entry.Name()] = temp / 1000.0
	}
	te.thermalZones = zones
}

func (te *ThermalMonEngine) GetStats() map[string]interface{} {
	te.mu.RLock()
	defer te.mu.RUnlock()
	return map[string]interface{}{
		"running": te.running,
		"zones":   len(te.thermalZones),
		"temps":   te.tempReadings,
		"alerts":  te.alerts,
	}
}

func stringsHasPrefix(s, p string) bool {
	return len(s) >= len(p) && s[:len(p)] == p
}

var _ = fmt.Sprintf
var _ = rand.Int
