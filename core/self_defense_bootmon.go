package core

import (
	"encoding/binary"
	"fmt"
	"math/rand"
	"os"
	"sync"
	"time"
)

type BootMonEngine struct {
	mu            sync.RWMutex
	running       bool
	stopCh        chan struct{}
	mbrSignature  uint64
	gptSignature  uint64
	changes       int64
	alerts        int64
	lastChange    time.Time
}

var GlobalBootMon *BootMonEngine

func InitBootMonEngine() *BootMonEngine {
	b := &BootMonEngine{stopCh: make(chan struct{})}
	GlobalBootMon = b
	return b
}

func (be *BootMonEngine) Start() {
	be.mu.Lock()
	defer be.mu.Unlock()
	if be.running {
		return
	}
	be.running = true
	be.snapshot()
	go be.loop()
}

func (be *BootMonEngine) loop() {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-be.stopCh:
			return
		case <-ticker.C:
			be.check()
		}
	}
}

func (be *BootMonEngine) snapshot() {
	be.mbrSignature = readMBRSig()
	be.gptSignature = readGPTSig()
}

func (be *BootMonEngine) check() {
	curMBR := readMBRSig()
	curGPT := readGPTSig()

	be.mu.Lock()
	defer be.mu.Unlock()

	if curMBR != 0 && be.mbrSignature != 0 && curMBR != be.mbrSignature {
		be.changes++
		be.alerts++
		be.lastChange = time.Now()
		be.mbrSignature = curMBR
	}

	if curGPT != 0 && be.gptSignature != 0 && curGPT != be.gptSignature {
		be.changes++
		be.alerts++
		be.lastChange = time.Now()
		be.gptSignature = curGPT
	}
}

func readMBRSig() uint64 {
	f, err := os.Open("/dev/sda")
	if err != nil {
		return 0
	}
	defer f.Close()

	var buf [512]byte
	_, err = f.Read(buf[:])
	if err != nil {
		return 0
	}

	if buf[510] != 0x55 || buf[511] != 0xAA {
		return 0
	}

	return uint64(binary.LittleEndian.Uint32(buf[0x1B8:0x1BC]))
}

func readGPTSig() uint64 {
	f, err := os.Open("/dev/sda")
	if err != nil {
		return 0
	}
	defer f.Close()

	var buf [512]byte
	_, err = f.ReadAt(buf[:], 512)
	if err != nil {
		return 0
	}

	if string(buf[:8]) != "EFI PART" {
		return 0
	}

	return uint64(binary.LittleEndian.Uint32(buf[56:60]))
}

func (be *BootMonEngine) WriteFakeMBR(path string) {
	var mbr [512]byte
	mbr[510] = 0x55
	mbr[511] = 0xAA

	diskSig := rand.Uint32()
	binary.LittleEndian.PutUint32(mbr[0x1B8:0x1BC], diskSig)

	for i := 0; i < 4; i++ {
		off := 0x1BE + i*16
		mbr[off] = 0x80
		mbr[off+4] = byte(rand.Intn(255))
		mbr[off+5] = byte(rand.Intn(255))
		mbr[off+6] = byte(rand.Intn(255))
		mbr[off+7] = 0x83
		binary.LittleEndian.PutUint32(mbr[off+8:off+12], uint32(2048+i*100000))
		binary.LittleEndian.PutUint32(mbr[off+12:off+16], uint32(500000+rand.Intn(1000000)))
	}

	os.WriteFile(path, mbr[:], 0644)
}

func (be *BootMonEngine) GetStats() map[string]interface{} {
	be.mu.RLock()
	defer be.mu.RUnlock()
	return map[string]interface{}{
		"running":    be.running,
		"changes":    be.changes,
		"alerts":     be.alerts,
		"last_change": be.lastChange,
		"mbr_sig":    be.mbrSignature,
		"gpt_sig":    be.gptSignature,
	}
}

var _ = fmt.Sprintf
