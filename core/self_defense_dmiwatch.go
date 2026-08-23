package core

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

type DMIWatchEngine struct {
	mu            sync.RWMutex
	running       bool
	stopCh        chan struct{}
	biosVersion   string
	sysVendor     string
	productName   string
	productUUID   string
	biosDate      string
	changes       int64
	alerts        int64
	lastChange    time.Time
}

var GlobalDMIWatch *DMIWatchEngine

var dmiPaths = []string{
	"/sys/class/dmi/id/bios_version",
	"/sys/class/dmi/id/bios_date",
	"/sys/class/dmi/id/sys_vendor",
	"/sys/class/dmi/id/product_name",
	"/sys/class/dmi/id/product_uuid",
	"/sys/class/dmi/id/product_serial",
	"/sys/class/dmi/id/board_vendor",
	"/sys/class/dmi/id/board_name",
	"/sys/class/dmi/id/chassis_asset_tag",
}

func InitDMIWatchEngine() *DMIWatchEngine {
	d := &DMIWatchEngine{stopCh: make(chan struct{})}
	GlobalDMIWatch = d
	return d
}

func (de *DMIWatchEngine) Start() {
	de.mu.Lock()
	defer de.mu.Unlock()
	if de.running {
		return
	}
	de.running = true
	de.snapshot()
	go de.loop()
}

func (de *DMIWatchEngine) loop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-de.stopCh:
			return
		case <-ticker.C:
			de.checkDMI()
		}
	}
}

func (de *DMIWatchEngine) snapshot() {
	de.biosVersion = readDMIFile("/sys/class/dmi/id/bios_version")
	de.sysVendor = readDMIFile("/sys/class/dmi/id/sys_vendor")
	de.productName = readDMIFile("/sys/class/dmi/id/product_name")
	de.productUUID = readDMIFile("/sys/class/dmi/id/product_uuid")
	de.biosDate = readDMIFile("/sys/class/dmi/id/bios_date")
}

func (de *DMIWatchEngine) checkDMI() {
	for _, path := range dmiPaths {
		current := readDMIFile(path)

		key := strings.TrimPrefix(path, "/sys/class/dmi/id/")

		de.mu.Lock()
		switch key {
		case "bios_version":
			if de.biosVersion != "" && de.biosVersion != current {
				de.changes++; de.alerts++; de.lastChange = time.Now()
			}
			de.biosVersion = current
		case "sys_vendor":
			if de.sysVendor != "" && de.sysVendor != current {
				de.changes++; de.alerts++; de.lastChange = time.Now()
			}
			de.sysVendor = current
		case "product_name":
			if de.productName != "" && de.productName != current {
				de.changes++; de.alerts++; de.lastChange = time.Now()
			}
			de.productName = current
		case "product_uuid":
			if de.productUUID != "" && de.productUUID != current {
				de.changes++; de.alerts++; de.lastChange = time.Now()
			}
			de.productUUID = current
		}
		de.mu.Unlock()
	}
}

func readDMIFile(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func (de *DMIWatchEngine) WriteFakeDMI(dir string) {
	os.MkdirAll(dir, 0755)
	os.WriteFile(dir+"/bios_version", []byte("6.00\n"), 0644)
	os.WriteFile(dir+"/bios_date", []byte("07/31/2018\n"), 0644)
	os.WriteFile(dir+"/sys_vendor", []byte("VMware, Inc.\n"), 0644)
	os.WriteFile(dir+"/product_name", []byte("VMware Virtual Platform\n"), 0644)
	os.WriteFile(dir+"/product_uuid", []byte(fmt.Sprintf("%08x-%04x-%04x-%04x-%012x\n",
		rand.Uint32(), rand.Intn(0xFFFF), rand.Intn(0xFFFF),
		rand.Intn(0xFFFF), rand.Intn(0xFFFFFFFFFFFF&0xFFFFFFF))), 0644)
	os.WriteFile(dir+"/product_serial", []byte(fmt.Sprintf("VMware-%08x-%08x-%08x-%08x\n",
		rand.Uint32(), rand.Uint32(), rand.Uint32(), rand.Uint32())), 0644)
	os.WriteFile(dir+"/board_vendor", []byte("Intel Corporation\n"), 0644)
	os.WriteFile(dir+"/board_name", []byte("440BX Desktop Reference Platform\n"), 0644)
	os.WriteFile(dir+("/chassis_asset_tag"), []byte("No Asset Tag\n"), 0644)
}

func (de *DMIWatchEngine) IsVM() bool {
	de.mu.RLock()
	defer de.mu.RUnlock()
	vendor := strings.ToLower(de.sysVendor)
	product := strings.ToLower(de.productName)
	return strings.Contains(vendor, "vmware") || strings.Contains(vendor, "virtualbox") ||
		strings.Contains(vendor, "qemu") || strings.Contains(vendor, "kvm") ||
		strings.Contains(product, "virtual") || strings.Contains(product, "vmware")
}

func (de *DMIWatchEngine) GetStats() map[string]interface{} {
	de.mu.RLock()
	defer de.mu.RUnlock()
	return map[string]interface{}{
		"running":      de.running,
		"bios_version": de.biosVersion,
		"vendor":       de.sysVendor,
		"product":      de.productName,
		"uuid":         de.productUUID,
		"bios_date":    de.biosDate,
		"changes":      de.changes,
		"alerts":       de.alerts,
		"last_change":  de.lastChange,
		"is_vm":        de.IsVM(),
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
