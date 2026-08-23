package core

import (
	"fmt"
	"math/rand"
	"os"
	"strconv"
	"sync"
	"time"
)

type PageMapEngine struct {
	mu              sync.RWMutex
	running         bool
	stopCh          chan struct{}
	accessEvents    int64
	alerts          int64
	lastAlert       time.Time
	knownProcMaps   map[int]int64
}

var GlobalPageMap *PageMapEngine

func InitPageMapEngine() *PageMapEngine {
	p := &PageMapEngine{
		stopCh:        make(chan struct{}),
		knownProcMaps: make(map[int]int64),
	}
	GlobalPageMap = p
	return p
}

func (pe *PageMapEngine) Start() {
	pe.mu.Lock()
	defer pe.mu.Unlock()
	if pe.running {
		return
	}
	pe.running = true
	go pe.loop()
}

func (pe *PageMapEngine) loop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-pe.stopCh:
			return
		case <-ticker.C:
			pe.checkPageMaps()
		}
	}
}

func (pe *PageMapEngine) checkPageMaps() {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return
	}

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}

		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid == 0 {
			continue
		}

		pagemap := fmt.Sprintf("/proc/%d/pagemap", pid)
		info, err := os.Stat(pagemap)
		if err != nil {
			continue
		}

		pe.mu.Lock()
		if oldSize, exists := pe.knownProcMaps[pid]; exists && info.Size() > oldSize {
			pe.accessEvents++
			pe.alerts++
			pe.lastAlert = time.Now()
		}
		pe.knownProcMaps[pid] = info.Size()
		pe.mu.Unlock()
	}
}

func (pe *PageMapEngine) CheckMaps(pid int) {
	maps := fmt.Sprintf("/proc/%d/maps", pid)
	data, err := os.ReadFile(maps)
	if err != nil {
		return
	}

	smaps := fmt.Sprintf("/proc/%d/smaps", pid)
	sdata, err := os.ReadFile(smaps)
	if err != nil {
		return
	}
	_ = data
	_ = sdata
}

func (pe *PageMapEngine) WriteFakeMaps(pid int, path string) {
	data := fmt.Sprintf(`%016x-%016x r-xp 00000000 08:01 %d  /usr/bin/alfannan
%016x-%016x r--p 00100000 08:01 %d  /usr/bin/alfannan
%016x-%016x rw-p 00200000 08:01 %d  /usr/bin/alfannan
%016x-%016x rw-p 00000000 00:00 0   [heap]
%016x-%016x rw-s 00000000 00:00 0   [heap]
%016x-%016x r-xp 00000000 08:01 %d  /usr/lib/x86_64-linux-gnu/libc.so.6
%016x-%016x r--p 00200000 08:01 %d  /usr/lib/x86_64-linux-gnu/libc.so.6
%016x-%016x rw-p 00300000 08:01 %d  /usr/lib/x86_64-linux-gnu/libc.so.6
%016x-%016x rw-p 00000000 00:00 0   [stack]
%016x-%016x r-xp 00000000 00:00 0   [vdso]
`,
		0x400000, 0x401000, rand.Intn(99999),
		0x401000, 0x402000, rand.Intn(99999),
		0x402000, 0x403000, rand.Intn(99999),
		0x800000, 0x900000,
		0x900000, 0xA00000,
		0x7f0000000000, 0x7f0000200000, rand.Intn(99999),
		0x7f0000200000, 0x7f0000400000, rand.Intn(99999),
		0x7f0000400000, 0x7f0000500000, rand.Intn(99999),
		0x7ffd00000000, 0x7ffd00100000,
		0x7ffd00100000, 0x7ffd00101000)
	os.WriteFile(path, []byte(data), 0644)
}

func (pe *PageMapEngine) GetStats() map[string]interface{} {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	return map[string]interface{}{
		"running":       pe.running,
		"access_events": pe.accessEvents,
		"alerts":        pe.alerts,
		"last_alert":    pe.lastAlert,
		"tracked_pids":  len(pe.knownProcMaps),
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
