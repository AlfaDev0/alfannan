package core

import (
	"fmt"
	"math/rand"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type BatteryWatchEngine struct {
	mu             sync.RWMutex
	running        bool
	stopCh         chan struct{}
	onBattery      bool
	capacity       int
	acOnline       bool
	changes        int64
	powerEvents    int64
	lastChange     time.Time
	monitoringAC   bool
}

var GlobalBatteryWatch *BatteryWatchEngine

func InitBatteryWatchEngine() *BatteryWatchEngine {
	b := &BatteryWatchEngine{stopCh: make(chan struct{})}
	GlobalBatteryWatch = b
	return b
}

func (bw *BatteryWatchEngine) Start() {
	bw.mu.Lock()
	defer bw.mu.Unlock()
	if bw.running {
		return
	}
	bw.running = true
	bw.readBattery()
	go bw.loop()
}

func (bw *BatteryWatchEngine) loop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-bw.stopCh:
			return
		case <-ticker.C:
			bw.readBattery()
		}
	}
}

func (bw *BatteryWatchEngine) readBattery() {
	powerDir := "/sys/class/power_supply"
	entries, err := os.ReadDir(powerDir)
	if err != nil {
		return
	}

	bw.mu.Lock()
	defer bw.mu.Unlock()

	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, "BAT") {
			capacityBytes, err := os.ReadFile(fmt.Sprintf("%s/%s/capacity", powerDir, name))
			if err == nil {
				capacity, _ := strconv.Atoi(strings.TrimSpace(string(capacityBytes)))
				if bw.capacity != 0 && abs(capacity-bw.capacity) > 10 {
					bw.changeDetected()
				}
				bw.capacity = capacity
			}

			statusBytes, _ := os.ReadFile(fmt.Sprintf("%s/%s/status", powerDir, name))
			status := strings.TrimSpace(string(statusBytes))
			bw.onBattery = status == "Discharging"
		}

		if strings.HasPrefix(name, "AC") {
			onlineBytes, err := os.ReadFile(fmt.Sprintf("%s/%s/online", powerDir, name))
			if err == nil {
				online := strings.TrimSpace(string(onlineBytes)) == "1"
				if bw.monitoringAC && bw.acOnline != online {
					bw.powerEvent()
				}
				bw.acOnline = online
				bw.monitoringAC = true
			}
		}
	}
}

func (bw *BatteryWatchEngine) changeDetected() {
	bw.changes++
	bw.lastChange = time.Now()
}

func (bw *BatteryWatchEngine) powerEvent() {
	bw.powerEvents++
	bw.lastChange = time.Now()
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

func (bw *BatteryWatchEngine) WriteFakeBattery() {
	batDir := "/sys/class/power_supply/BAT0"
	os.MkdirAll(batDir, 0755)
	os.WriteFile(batDir+"/capacity", []byte(fmt.Sprintf("%d\n", 50+rand.Intn(50))), 0644)
	os.WriteFile(batDir+"/status", []byte("Discharging\n"), 0644)
	os.WriteFile(batDir+"/voltage_now", []byte(fmt.Sprintf("%d\n", 11000000+rand.Intn(2000000))), 0644)
	os.WriteFile(batDir+"/current_now", []byte(fmt.Sprintf("%d\n", 500000+rand.Intn(2000000))), 0644)
	os.WriteFile(batDir+"/charge_full", []byte("4000000\n"), 0644)
	os.WriteFile(batDir+"/charge_now", []byte(fmt.Sprintf("%d\n", 2000000+rand.Intn(2000000))), 0644)
	os.WriteFile(batDir+"/technology", []byte("Li-ion\n"), 0644)
	os.WriteFile(batDir+"/model_name", []byte("CP963541-01\n"), 0644)
	os.WriteFile(batDir+"/manufacturer", []byte("LGC\n"), 0644)

	acDir := "/sys/class/power_supply/AC0"
	os.MkdirAll(acDir, 0755)
	online := "0"
	if rand.Intn(2) == 0 {
		online = "1"
	}
	os.WriteFile(acDir+"/online", []byte(online+"\n"), 0644)
}

func (bw *BatteryWatchEngine) IsOnBattery() bool {
	bw.mu.RLock()
	defer bw.mu.RUnlock()
	return bw.onBattery
}

func (bw *BatteryWatchEngine) CapacityChanged() bool {
	bw.mu.RLock()
	defer bw.mu.RUnlock()
	return bw.changes > 0
}

func (bw *BatteryWatchEngine) GetStats() map[string]interface{} {
	bw.mu.RLock()
	defer bw.mu.RUnlock()
	return map[string]interface{}{
		"running":      bw.running,
		"on_battery":   bw.onBattery,
		"capacity":     bw.capacity,
		"ac_online":    bw.acOnline,
		"changes":      bw.changes,
		"power_events": bw.powerEvents,
		"last_change":  bw.lastChange,
	}
}

var _ = fmt.Sprintf
