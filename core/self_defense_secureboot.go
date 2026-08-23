package core

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

type SecureBootEngine struct {
	mu            sync.RWMutex
	running       bool
	stopCh        chan struct{}
	secureBoot    string
	tpmPresent    bool
	tpmVersion    string
	imaEnabled    bool
	tpmPCRs       int
	lastCheck     time.Time
	alerts        int64
}

var GlobalSecureBoot *SecureBootEngine

func InitSecureBootEngine() *SecureBootEngine {
	s := &SecureBootEngine{stopCh: make(chan struct{})}
	GlobalSecureBoot = s
	return s
}

func (se *SecureBootEngine) Start() {
	se.mu.Lock()
	defer se.mu.Unlock()
	if se.running {
		return
	}
	se.running = true
	se.detect()
	go se.loop()
}

func (se *SecureBootEngine) loop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-se.stopCh:
			return
		case <-ticker.C:
			se.detect()
		}
	}
}

func (se *SecureBootEngine) detect() {
	se.detectSecureBoot()
	se.detectTPM()
	se.detectIMA()

	se.mu.Lock()
	se.lastCheck = time.Now()
	se.mu.Unlock()
}

func (se *SecureBootEngine) detectSecureBoot() {
	data, err := os.ReadFile("/sys/firmware/secureboot/enabled")
	if err == nil {
		se.mu.Lock()
		se.secureBoot = strings.TrimSpace(string(data))
		se.mu.Unlock()
		return
	}

	data, err = os.ReadFile("/proc/cmdline")
	if err == nil {
		if strings.Contains(string(data), "secureboot") {
			se.mu.Lock()
			se.secureBoot = "1"
			se.mu.Unlock()
			return
		}
	}

	data, err = os.ReadFile("/sys/kernel/security/securelevel")
	if err == nil {
		level := strings.TrimSpace(string(data))
		if level != "-1" {
			se.mu.Lock()
			se.secureBoot = level
			se.mu.Unlock()
			return
		}
	}

	efiDir, err := os.ReadDir("/sys/firmware/efi")
	if err != nil || len(efiDir) == 0 {
		se.mu.Lock()
		se.secureBoot = "0"
		se.mu.Unlock()
	}
}

func (se *SecureBootEngine) detectTPM() {
	if _, err := os.Stat("/dev/tpm0"); err == nil {
		se.mu.Lock()
		se.tpmPresent = true
		se.tpmVersion = "TPM 2.0"
		se.mu.Unlock()

		pcrs, err := os.ReadDir("/sys/class/tpm/tpm0/pcr")
		if err == nil {
			se.mu.Lock()
			se.tpmPCRs = len(pcrs)
			se.mu.Unlock()
		}
		return
	}

	if _, err := os.Stat("/dev/tpmrm0"); err == nil {
		se.mu.Lock()
		se.tpmPresent = true
		se.tpmVersion = "TPM 2.0 (resource managed)"
		se.mu.Unlock()
		return
	}

	se.mu.Lock()
	se.tpmPresent = false
	se.tpmVersion = ""
	se.tpmPCRs = 0
	se.mu.Unlock()
}

func (se *SecureBootEngine) detectIMA() {
	if _, err := os.Stat("/sys/kernel/security/ima"); err == nil {
		data, err := os.ReadFile("/sys/kernel/security/ima/policy")
		if err == nil && len(data) > 0 {
			se.mu.Lock()
			se.imaEnabled = true
			se.mu.Unlock()
			return
		}
	}

	se.mu.Lock()
	se.imaEnabled = false
	se.mu.Unlock()
}

func (se *SecureBootEngine) WriteFakeEFIVars(dir string) {
	os.MkdirAll(dir, 0644)
	os.WriteFile(dir+"/SecureBoot-xxxx", []byte("\x01\x00\x00\x00"), 0644)
	os.WriteFile(dir+"/SetupMode-xxxx", []byte("\x01\x00\x00\x00"), 0644)
	os.WriteFile(dir+"/PK-xxxx", []byte("PlatformKey"), 0644)
	os.WriteFile(dir+("/KEK-xxxx"), []byte("KeyExchangeKey"), 0644)
	os.WriteFile(dir+("/db-xxxx"), []byte("SignatureDB"), 0644)
}

func (se *SecureBootEngine) WriteFakeTPMFiles(dir string) {
	os.MkdirAll(dir, 0755)
	for i := 0; i < 24; i++ {
		pcrData := make([]byte, 32)
		for j := range pcrData {
			pcrData[j] = byte(rand.Intn(256))
		}
		pcrFile := fmt.Sprintf("%s/pcr-%02d", dir, i)
		os.WriteFile(pcrFile, pcrData, 0644)
	}

	os.WriteFile(dir+"/tpm_version", []byte("2.0\n"), 0644)
	os.WriteFile(dir+"/tpm_manufacturer", []byte("0x49424600\n"), 0644)
	os.WriteFile(dir+("/tpm_fw_version"), []byte("7.85\n"), 0644)
}

func (se *SecureBootEngine) IsSecureBootEnabled() bool {
	se.mu.RLock()
	defer se.mu.RUnlock()
	return se.secureBoot == "1"
}

func (se *SecureBootEngine) GetStats() map[string]interface{} {
	se.mu.RLock()
	defer se.mu.RUnlock()
	return map[string]interface{}{
		"running":        se.running,
		"secure_boot":    se.secureBoot,
		"tpm_present":    se.tpmPresent,
		"tpm_version":    se.tpmVersion,
		"tpm_pcrs":       se.tpmPCRs,
		"ima_enabled":    se.imaEnabled,
		"last_check":     se.lastCheck,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
