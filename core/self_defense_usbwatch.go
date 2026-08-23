package core

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

type USBWatchEngine struct {
	mu               sync.RWMutex
	running          bool
	stopCh           chan struct{}
	deviceHistory    map[string]time.Time
	alerts           int64
	suspiciousCount  int64
	lastAlert        time.Time
	knownDevices     int
}

var GlobalUSBWatch *USBWatchEngine

var forensicUSBDevices = []string{
	"Kingston DataTraveler",
	"SanDisk Cruzer",
	"Lexar JumpDrive",
	"FTDI FT232",
	"FTDI FT245",
	"BusProg",
	"J-Link",
	"Segger",
	"Salae Logic",
	"Saleae",
	"USB-Serial",
	"USBtiny",
	"AVR ISP",
	"OpenOCD",
	"JTAG",
}

func InitUSBWatchEngine() *USBWatchEngine {
	u := &USBWatchEngine{
		stopCh:        make(chan struct{}),
		deviceHistory: make(map[string]time.Time),
	}
	GlobalUSBWatch = u
	return u
}

func (uw *USBWatchEngine) Start() {
	uw.mu.Lock()
	defer uw.mu.Unlock()
	if uw.running {
		return
	}
	uw.running = true
	go uw.loop()
}

func (uw *USBWatchEngine) loop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-uw.stopCh:
			return
		case <-ticker.C:
			uw.scanUSB()
		}
	}
}

func (uw *USBWatchEngine) scanUSB() {
	usbDir := "/sys/bus/usb/devices"
	entries, err := os.ReadDir(usbDir)
	if err != nil {
		return
	}

	for _, entry := range entries {
		devPath := fmt.Sprintf("%s/%s", usbDir, entry.Name())
		product, _ := os.ReadFile(devPath + "/product")
		manufacturer, _ := os.ReadFile(devPath + "/manufacturer")
		serial, _ := os.ReadFile(devPath + "/serial")

		prodStr := strings.TrimSpace(string(product))
		manStr := strings.TrimSpace(string(manufacturer))
		serialStr := strings.TrimSpace(string(serial))

		if prodStr == "" && manStr == "" {
			continue
		}

		combined := prodStr + " " + manStr

		if _, exists := uw.deviceHistory[combined]; !exists {
			uw.mu.Lock()
			uw.deviceHistory[combined] = time.Now()
			uw.knownDevices++
			uw.mu.Unlock()
		}

		uw.checkSuspicious(combined, serialStr)
	}
}

func (uw *USBWatchEngine) checkSuspicious(name, serial string) {
	nameLower := strings.ToLower(name)
	for _, forensic := range forensicUSBDevices {
		if strings.Contains(nameLower, strings.ToLower(forensic)) {
			uw.mu.Lock()
			uw.alerts++
			uw.suspiciousCount++
			uw.lastAlert = time.Now()
			uw.mu.Unlock()
			return
		}
	}

	if serial == "" {
		uw.mu.Lock()
		uw.alerts++
		uw.lastAlert = time.Now()
		uw.mu.Unlock()
	}
}

func (uw *USBWatchEngine) WriteFakeUSBDevice(name string) {
	usbDir := "/sys/bus/usb/devices"
	fakeDir := fmt.Sprintf("%s/fake-%d", usbDir, rand.Intn(9999))
	os.MkdirAll(fakeDir, 0755)
	os.WriteFile(fakeDir+"/product", []byte(name+"\n"), 0644)
	os.WriteFile(fakeDir+"/manufacturer", []byte("Linux Foundation\n"), 0644)
	os.WriteFile(fakeDir+"/serial", []byte(fmt.Sprintf("%08x%08x", rand.Uint32(), rand.Uint32())), 0644)
}

func (uw *USBWatchEngine) GetDeviceCount() int {
	uw.mu.RLock()
	defer uw.mu.RUnlock()
	return uw.knownDevices
}

func (uw *USBWatchEngine) GetStats() map[string]interface{} {
	uw.mu.RLock()
	defer uw.mu.RUnlock()
	return map[string]interface{}{
		"running":           uw.running,
		"known_devices":     uw.knownDevices,
		"alerts":            uw.alerts,
		"suspicious_count":  uw.suspiciousCount,
		"last_alert":        uw.lastAlert,
	}
}
