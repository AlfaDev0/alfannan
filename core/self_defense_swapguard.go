package core

import (
	"os"
	"runtime"
	"sync"
	"syscall"
	"time"
)

// ─── Swap Guard Engine ─────────────────────────────────────────
// منع تسريب البيانات الحساسة عبر الـ swap

type SwapGuardEngine struct {
	mu            sync.RWMutex
	running       bool
	stopCh        chan struct{}
	lockedPages   int64
	swapDisabled  bool
	lastLockAt    time.Time
	mlocked       [][]byte
}

var GlobalSwapGuard *SwapGuardEngine

func InitSwapGuardEngine() *SwapGuardEngine {
	s := &SwapGuardEngine{
		stopCh: make(chan struct{}),
	}
	GlobalSwapGuard = s
	return s
}

func (sg *SwapGuardEngine) Start() {
	sg.mu.Lock()
	defer sg.mu.Unlock()
	if sg.running {
		return
	}
	sg.running = true

	sg.disableSwapping()
}

func (sg *SwapGuardEngine) Stop() {
	close(sg.stopCh)
	sg.mu.Lock()
	sg.running = false
	sg.unlockAll()
	sg.mu.Unlock()
}

func (sg *SwapGuardEngine) disableSwapping() {
	swapDevices, err := os.ReadFile("/proc/swaps")
	if err != nil {
		return
	}

	_ = swapDevices

	os.WriteFile("/proc/sys/vm/swappiness", []byte("0"), 0644)

	sg.swapDisabled = true
}

func (sg *SwapGuardEngine) LockPages(count int) []byte {
	pages := make([]byte, count*4096)

	for i := range pages {
		pages[i] = byte(i % 256)
	}

	err := syscall.Mlock(pages)
	if err == nil {
		sg.mu.Lock()
		sg.mlocked = append(sg.mlocked, pages)
		sg.lockedPages += int64(count)
		sg.lastLockAt = time.Now()
		sg.mu.Unlock()
	}

	runtime.KeepAlive(pages)
	return pages
}

func (sg *SwapGuardEngine) LockBuffer(buf []byte) error {
	err := syscall.Mlock(buf)
	if err != nil {
		return err
	}

	sg.mu.Lock()
	sg.mlocked = append(sg.mlocked, buf)
	sg.lockedPages += int64(len(buf) / 4096)
	if len(buf)%4096 != 0 {
		sg.lockedPages++
	}
	sg.lastLockAt = time.Now()
	sg.mu.Unlock()

	runtime.KeepAlive(buf)
	return nil
}

func (sg *SwapGuardEngine) LockAll() {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)

	lockedSize := int(m.Alloc / 4096)
	if lockedSize < 256 {
		lockedSize = 256
	}
	if lockedSize > 4096 {
		lockedSize = 4096
	}

	sg.LockPages(lockedSize)
}

func (sg *SwapGuardEngine) unlockAll() {
	for _, buf := range sg.mlocked {
		syscall.Munlock(buf)
	}
	sg.mlocked = nil
	sg.lockedPages = 0
}

func (sg *SwapGuardEngine) Mlockall() error {
	_, _, errno := syscall.Syscall(syscall.SYS_MLOCKALL, syscall.MCL_CURRENT|syscall.MCL_FUTURE, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}

func (sg *SwapGuardEngine) IsSwapDisabled() bool {
	sg.mu.RLock()
	defer sg.mu.RUnlock()
	return sg.swapDisabled
}

func (sg *SwapGuardEngine) GetStats() map[string]interface{} {
	sg.mu.RLock()
	defer sg.mu.RUnlock()
	return map[string]interface{}{
		"running":       sg.running,
		"locked_pages":  sg.lockedPages,
		"swap_disabled": sg.swapDisabled,
		"last_lock":     sg.lastLockAt,
		"buffers":       len(sg.mlocked),
	}
}
