package core

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

type BluetoothMonEngine struct {
	mu          sync.RWMutex
	running     bool
	stopCh      chan struct{}
	btDevices   []string
	btActive    bool
	btAddr      string
	alerts      int64
	lastAlert   time.Time
}

var GlobalBluetoothMon *BluetoothMonEngine

func InitBluetoothMonEngine() *BluetoothMonEngine {
	b := &BluetoothMonEngine{stopCh: make(chan struct{})}
	GlobalBluetoothMon = b
	return b
}

func (be *BluetoothMonEngine) Start() {
	be.mu.Lock()
	defer be.mu.Unlock()
	if be.running {
		return
	}
	be.running = true
	be.detect()
	go be.loop()
}

func (be *BluetoothMonEngine) loop() {
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-be.stopCh:
			return
		case <-ticker.C:
			be.detect()
		}
	}
}

func (be *BluetoothMonEngine) detect() {
	be.mu.Lock()
	defer be.mu.Unlock()

	btClass := "/sys/class/bluetooth"
	entries, err := os.ReadDir(btClass)
	if err != nil {
		return
	}

	var devices []string
	for _, entry := range entries {
		devices = append(devices, entry.Name())
		addrData, err := os.ReadFile(fmt.Sprintf("%s/%s/address", btClass, entry.Name()))
		if err == nil {
			be.btAddr = strings.TrimSpace(string(addrData))
		}
	}
	be.btDevices = devices
	be.btActive = len(devices) > 0
}

func (be *BluetoothMonEngine) GetStats() map[string]interface{} {
	be.mu.RLock()
	defer be.mu.RUnlock()
	return map[string]interface{}{
		"running":   be.running,
		"bt_active": be.btActive,
		"bt_devices": len(be.btDevices),
		"bt_addr":   be.btAddr,
		"alerts":    be.alerts,
		"last_alert": be.lastAlert,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
