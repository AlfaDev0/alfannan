package core

import (
	"bytes"
	"debug/elf"
	"fmt"
	"math/rand"
	"os"
	"sync"
	"time"
)

type VDSOEngine struct {
	mu          sync.RWMutex
	running     bool
	stopCh      chan struct{}
	vdsoAddr    string
	vdsoSize    int64
	vdsoHash    string
	vdsoPresent bool
	modified    bool
	alerts      int64
}

var GlobalVDSO *VDSOEngine

func InitVDSOEngine() *VDSOEngine {
	v := &VDSOEngine{stopCh: make(chan struct{})}
	GlobalVDSO = v
	return v
}

func (ve *VDSOEngine) Start() {
	ve.mu.Lock()
	defer ve.mu.Unlock()
	if ve.running {
		return
	}
	ve.running = true
	ve.detect()
	go ve.loop()
}

func (ve *VDSOEngine) loop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ve.stopCh:
			return
		case <-ticker.C:
			ve.detect()
		}
	}
}

func (ve *VDSOEngine) detect() {
	ve.mu.Lock()
	defer ve.mu.Unlock()

	data, err := os.ReadFile("/proc/self/maps")
	if err != nil {
		return
	}

	maps := string(data)
	ve.vdsoPresent = false
	ve.vdsoAddr = ""
	ve.vdsoSize = 0

	var start, end uint64
	var perms, path string
	for _, line := range splitLines(maps) {
		if _, err := fmt.Sscanf(line, "%x-%x %s %x %x:%x %d %s",
			&start, &end, &perms, new(uint64), new(uint64), new(uint64), new(uint64), &path); err != nil {
			continue
		}
		if path == "[vdso]" || path == "[vvar]" {
			ve.vdsoPresent = true
			ve.vdsoAddr = fmt.Sprintf("%x-%x", start, end)
			ve.vdsoSize = int64(end - start)
			break
		}
	}
}

func splitLines(s string) []string {
	var lines []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			lines = append(lines, s[start:i])
			start = i + 1
		}
	}
	if start < len(s) {
		lines = append(lines, s[start:])
	}
	return lines
}

func (ve *VDSOEngine) CheckVDSOIntegrity() bool {
	ve.mu.RLock()
	defer ve.mu.RUnlock()

	if !ve.vdsoPresent {
		return false
	}

	data, err := os.ReadFile("/proc/self/exe")
	if err != nil {
		return false
	}

	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return false
	}
	defer f.Close()

	for _, prog := range f.Progs {
		if prog.Type == elf.PT_GNU_STACK || prog.Type == 0x6474e551 {
			return true
		}
	}
	return false
}

func (ve *VDSOEngine) GetStats() map[string]interface{} {
	ve.mu.RLock()
	defer ve.mu.RUnlock()
	return map[string]interface{}{
		"running":     ve.running,
		"vdso_addr":   ve.vdsoAddr,
		"vdso_size":   ve.vdsoSize,
		"vdso_found":  ve.vdsoPresent,
		"modified":    ve.modified,
		"alerts":      ve.alerts,
	}
}

var _ = rand.Int
var _ = fmt.Sprintf
