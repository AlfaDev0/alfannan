package core

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

type BootkitLeakEngine struct {
	mu          sync.RWMutex
	running     bool
	stopCh      chan struct{}
	mbrChecked  bool
	mbrHash     string
	gptChecked  bool
	alerts      int64
	lastAlert   time.Time
}

var GlobalBootkitLeak *BootkitLeakEngine

func InitBootkitLeakEngine() *BootkitLeakEngine {
	b := &BootkitLeakEngine{stopCh: make(chan struct{})}
	GlobalBootkitLeak = b
	return b
}

func (be *BootkitLeakEngine) Start() {
	be.mu.Lock()
	defer be.mu.Unlock()
	if be.running {
		return
	}
	be.running = true
	be.detect()
	go be.loop()
}

func (be *BootkitLeakEngine) loop() {
	ticker := time.NewTicker(60 * time.Second)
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

func (be *BootkitLeakEngine) detect() {
	be.mu.Lock()
	defer be.mu.Unlock()

	devices := []string{"/dev/sda", "/dev/nvme0n1", "/dev/vda", "/dev/mmcblk0"}
	for _, dev := range devices {
		data, err := os.ReadFile(dev)
		if err != nil {
			continue
		}
		if len(data) < 512 {
			continue
		}
		mbr := data[:512]

		if !be.mbrChecked {
			be.mbrHash = fmt.Sprintf("%x", mbr[:64])
			be.mbrChecked = true
		}

		if mbr[510] != 0x55 || mbr[511] != 0xAA {
			be.alerts++
			be.lastAlert = time.Now()
		}

		if be.gptChecked && len(data) >= 1024 {
			gptHeader := data[512:1024]
			if strings.HasPrefix(string(gptHeader), "EFI PART") {
				_ = gptHeader
			}
		}
		break
	}
}

func (be *BootkitLeakEngine) WriteFakeMBR(path string) {
	data := make([]byte, 512)
	data[510] = 0x55
	data[511] = 0xAA

	for i := 0; i < 4; i++ {
		offset := 446 + i*16
		data[offset] = 0x80
		data[offset+1] = 0x01
		data[offset+2] = 0x01
		data[offset+3] = 0x00
		data[offset+4] = 0x83
		data[offset+12] = byte(63 + i)
	}

	os.WriteFile(path, data, 0644)
}

func (be *BootkitLeakEngine) GetStats() map[string]interface{} {
	be.mu.RLock()
	defer be.mu.RUnlock()
	return map[string]interface{}{
		"running":    be.running,
		"mbr_ok":     be.mbrChecked,
		"mbr_hash":   be.mbrHash,
		"gpt_ok":     be.gptChecked,
		"alerts":     be.alerts,
		"last_alert": be.lastAlert,
	}
}

var _ = fmt.Sprintf
var _ = strings.Split
var _ = rand.Int
