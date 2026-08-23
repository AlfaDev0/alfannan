package core

import (
	"bufio"
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

type UEFIEngine struct {
	mu            sync.RWMutex
	running       bool
	stopCh        chan struct{}
	efiPresent    bool
	efiVars       string
	secureBoot    bool
	setupMode     bool
	alerts        int64
}

var GlobalUEFI *UEFIEngine

func InitUEFIEngine() *UEFIEngine {
	u := &UEFIEngine{stopCh: make(chan struct{})}
	GlobalUEFI = u
	return u
}

func (ue *UEFIEngine) Start() {
	ue.mu.Lock()
	defer ue.mu.Unlock()
	if ue.running {
		return
	}
	ue.running = true
	ue.detect()
	go ue.loop()
}

func (ue *UEFIEngine) loop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ue.stopCh:
			return
		case <-ticker.C:
			ue.detect()
		}
	}
}

func (ue *UEFIEngine) detect() {
	ue.mu.Lock()
	defer ue.mu.Unlock()

	efiDir := "/sys/firmware/efi"
	if _, err := os.Stat(efiDir); err == nil {
		ue.efiPresent = true
		ue.efiVars = efiDir + "/efivars"
	}

	if ue.efiPresent {
		sbData, err := os.ReadFile(efiDir + "/SecureBoot")
		if err == nil && len(sbData) > 0 {
			ue.secureBoot = sbData[len(sbData)-1] == 1
		}

		smData, err := os.ReadFile(efiDir + "/SetupMode")
		if err == nil && len(smData) > 0 {
			ue.setupMode = smData[len(smData)-1] == 1
		}
	}

	if _, err := os.Stat("/sys/firmware/efi/runtime"); err == nil {
		ue.efiPresent = true
	}

	if !ue.efiPresent {
		if _, err := os.Stat("/sys/firmware/efi/systab"); err == nil {
			ue.efiPresent = true
		}
	}
}

func (ue *UEFIEngine) WriteFakeEFI(dir string) {
	os.MkdirAll(dir+("/efi/efivars"), 0755)
	os.MkdirAll(dir+("/firmware/efi"), 0755)

	os.WriteFile(dir+("/firmware/efi/SecureBoot"), []byte{0x06, 0x00, 0x00, 0x00, 0x01}, 0644)
	os.WriteFile(dir+("/firmware/efi/SetupMode"), []byte{0x06, 0x00, 0x00, 0x00, 0x00}, 0644)
	os.WriteFile(dir+("/firmware/efi/systab"), []byte("EFI v2.80 by American Megatrends\n"), 0644)
	os.WriteFile(dir+("/firmware/efi/fw_platform_size"), []byte("64\n"), 0644)

	bootEntries := ""
	for i := 0; i < 5; i++ {
		name := fmt.Sprintf("Boot%04x", 0x1000+i)
		label := ""
		switch i {
		case 0: label = "ubuntu"
		case 1: label = "Windows Boot Manager"
		case 2: label = "UEFI: Built-in EFI Shell"
		case 3: label = "UEFI: IPXE"
		case 4: label = "UEFI: HTTP"
		}
		bootEntries += fmt.Sprintf("%s\t%s\n", name, label)
	}
	os.WriteFile(dir+("/efi/efivars/boot_entries"), []byte(bootEntries), 0644)
}

func (ue *UEFIEngine) GetStats() map[string]interface{} {
	ue.mu.RLock()
	defer ue.mu.RUnlock()
	return map[string]interface{}{
		"running":     ue.running,
		"efi_present": ue.efiPresent,
		"efi_vars":    ue.efiVars,
		"secure_boot": ue.secureBoot,
		"setup_mode":  ue.setupMode,
		"alerts":      ue.alerts,
	}
}

var _ = bufio.NewReader
var _ = fmt.Sprintf
var _ = strings.Split
var _ = rand.Int
