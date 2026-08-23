package core

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

type FirmwareEngine struct {
	mu             sync.RWMutex
	running        bool
	stopCh         chan struct{}
	uefi           bool
	secureBoot     bool
	biosVersion    string
	productName    string
	boardVendor    string
	hasTPM         bool
	checks         int64
	lastCheck      time.Time
}

var GlobalFirmware *FirmwareEngine

func InitFirmwareEngine() *FirmwareEngine {
	f := &FirmwareEngine{stopCh: make(chan struct{})}
	GlobalFirmware = f
	return f
}

func (fe *FirmwareEngine) Start() {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	if fe.running {
		return
	}
	fe.running = true
	fe.detect()
}

func (fe *FirmwareEngine) Stop() {
	close(fe.stopCh)
	fe.mu.Lock()
	fe.running = false
	fe.mu.Unlock()
}

func (fe *FirmwareEngine) detect() {
	fe.CheckUEFI()
	fe.CheckSecureBoot()
	fe.ReadDMI()
	fe.CheckTPM()
	fe.checks = 4
	fe.lastCheck = time.Now()
}

func (fe *FirmwareEngine) CheckUEFI() {
	if _, err := os.Stat("/sys/firmware/efi"); err == nil {
		fe.uefi = true
	}

	data, err := os.ReadFile("/sys/firmware/efi/fw_platform_size")
	if err == nil {
		fe.uefi = true
		_ = data
	}
}

func (fe *FirmwareEngine) CheckSecureBoot() {
	data, err := os.ReadFile("/sys/kernel/security/ima/policy")
	if err == nil {
		_ = data
	}

	data, err = os.ReadFile("/proc/cmdline")
	if err == nil {
		cmdline := string(data)
		if strings.Contains(cmdline, "secureboot") {
			fe.secureBoot = true
		}
	}
}

func (fe *FirmwareEngine) ReadDMI() {
	dmiPaths := map[string]*string{
		"/sys/class/dmi/id/bios_version": &fe.biosVersion,
		"/sys/class/dmi/id/product_name": &fe.productName,
		"/sys/class/dmi/id/board_vendor": &fe.boardVendor,
	}

	for path, target := range dmiPaths {
		data, err := os.ReadFile(path)
		if err == nil {
			*target = strings.TrimSpace(string(data))
		}
	}
}

func (fe *FirmwareEngine) CheckTPM() {
	tpmPaths := []string{
		"/sys/class/tpm/tpm0",
		"/sys/class/tpm/tpm1",
		"/sys/class/tpm/tpmrm0",
		"/dev/tpm0",
		"/dev/tpmrm0",
	}

	for _, p := range tpmPaths {
		if _, err := os.Stat(p); err == nil {
			fe.hasTPM = true
			break
		}
	}
}

func (fe *FirmwareEngine) WriteFakeDMI() {
	os.WriteFile("/sys/class/dmi/id/product_name", []byte("VirtualBox\n"), 0644)
	os.WriteFile("/sys/class/dmi/id/board_vendor", []byte("Oracle Corporation\n"), 0644)
	os.WriteFile("/sys/class/dmi/id/bios_version", []byte("VirtualBox 6.1.38\n"), 0644)
}

func (fe *FirmwareEngine) WriteFakeEFI() {
	os.MkdirAll("/sys/firmware/efi/efivars", 0755)
	os.WriteFile("/sys/firmware/efi/fw_platform_size", []byte("64"), 0644)
}

func (fe *FirmwareEngine) IsUEFI() bool {
	fe.mu.RLock()
	defer fe.mu.RUnlock()
	return fe.uefi
}

func (fe *FirmwareEngine) HasSecureBoot() bool {
	fe.mu.RLock()
	defer fe.mu.RUnlock()
	return fe.secureBoot
}

func (fe *FirmwareEngine) GetStats() map[string]interface{} {
	fe.mu.RLock()
	defer fe.mu.RUnlock()
	return map[string]interface{}{
		"running":      fe.running,
		"uefi":         fe.uefi,
		"secure_boot":  fe.secureBoot,
		"bios_version": fe.biosVersion,
		"product_name": fe.productName,
		"board_vendor": fe.boardVendor,
		"has_tpm":      fe.hasTPM,
		"checks":       fe.checks,
		"last_check":   fe.lastCheck,
	}
}

var _ = fmt.Sprintf
