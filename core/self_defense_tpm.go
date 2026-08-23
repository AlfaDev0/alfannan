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

type TPMEngine struct {
	mu            sync.RWMutex
	running       bool
	stopCh        chan struct{}
	tpmPresent    bool
	tpmVersion    string
	tpmPath       string
	tpmManufacturer string
	alerts        int64
}

var GlobalTPM *TPMEngine

func InitTPMEngine() *TPMEngine {
	t := &TPMEngine{stopCh: make(chan struct{})}
	GlobalTPM = t
	return t
}

func (te *TPMEngine) Start() {
	te.mu.Lock()
	defer te.mu.Unlock()
	if te.running {
		return
	}
	te.running = true
	te.detect()
	go te.loop()
}

func (te *TPMEngine) loop() {
	ticker := time.NewTicker(30 * time.Second)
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

func (te *TPMEngine) detect() {
	te.mu.Lock()
	defer te.mu.Unlock()

	tpmDevices := []string{
		"/dev/tpm0", "/dev/tpmrm0",
		"/dev/tpm1", "/dev/tpmrm1",
		"/dev/tpm2", "/dev/tpmrm2",
	}

	for _, dev := range tpmDevices {
		if _, err := os.Stat(dev); err == nil {
			te.tpmPresent = true
			te.tpmPath = dev
			if strings.Contains(dev, "tpm2") || strings.Contains(dev, "tpmrm") {
				te.tpmVersion = "2.0"
			} else {
				te.tpmVersion = "1.2"
			}
			break
		}
	}

	if !te.tpmPresent {
		entries, err := os.ReadDir("/sys/class/tpm/")
		if err == nil {
			for _, entry := range entries {
				if strings.HasPrefix(entry.Name(), "tpm") {
					te.tpmPresent = true
					te.tpmPath = "/sys/class/tpm/" + entry.Name()
					break
				}
			}
		}
	}

	data, err := os.ReadFile("/sys/class/tpm/tpm0/device/description")
	if err == nil {
		te.tpmManufacturer = strings.TrimSpace(string(data))
	}

	if !te.tpmPresent {
		if _, err := os.Stat("/sys/kernel/security/tpm0"); err == nil {
			te.tpmPresent = true
			te.tpmVersion = "2.0"
		}
	}
}

func (te *TPMEngine) WriteFakeTPM(path string) {
	os.MkdirAll(path, 0755)
	os.WriteFile(path+"/tpm0", []byte("TPM 2.0 Device\n"), 0644)
	os.WriteFile(path+("/tpmrm0"), []byte("TPM 2.0 Resource Manager\n"), 0644)
	os.WriteFile(path+("/pcrs"), []byte(fmt.Sprintf("PCR-00: %032x\nPCR-01: %032x\nPCR-02: %032x\nPCR-03: %032x\nPCR-04: %032x\nPCR-05: %032x\nPCR-06: %032x\nPCR-07: %032x\n",
		rand.Intn(0xFFFFFFFF), rand.Intn(0xFFFFFFFF), rand.Intn(0xFFFFFFFF), rand.Intn(0xFFFFFFFF),
		rand.Intn(0xFFFFFFFF), rand.Intn(0xFFFFFFFF), rand.Intn(0xFFFFFFFF), rand.Intn(0xFFFFFFFF))), 0644)
	os.WriteFile(path+("/manufacturer"), []byte("id: 0x49424d00\nIntel\n"), 0644)
	os.WriteFile(path+("/firmware_version"), []byte("7.85\n"), 0644)
}

func (te *TPMEngine) GetStats() map[string]interface{} {
	te.mu.RLock()
	defer te.mu.RUnlock()
	return map[string]interface{}{
		"running":        te.running,
		"tpm_present":    te.tpmPresent,
		"tpm_version":    te.tpmVersion,
		"tpm_path":       te.tpmPath,
		"manufacturer":   te.tpmManufacturer,
		"alerts":         te.alerts,
	}
}

var _ = bufio.NewReader
var _ = fmt.Sprintf
var _ = rand.Int
