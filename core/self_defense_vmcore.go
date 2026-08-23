package core

import (
	"fmt"
	"math/rand"
	"os"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

type VMCoreEngine struct {
	mu          sync.RWMutex
	running     bool
	stopCh      chan struct{}
	accessCount int64
	alerts      int64
	lastAlert   time.Time
	memFiles    []string
}

var GlobalVMCore *VMCoreEngine

var memPaths = []string{
	"/dev/mem",
	"/dev/kmem",
	"/dev/crash",
	"/proc/vmcore",
	"/proc/kcore",
	"/dev/mem",
	"/proc/kallsyms",
	"/sys/kernel/debug/vmcore",
}

func InitVMCoreEngine() *VMCoreEngine {
	v := &VMCoreEngine{stopCh: make(chan struct{})}
	GlobalVMCore = v
	return v
}

func (vc *VMCoreEngine) Start() {
	vc.mu.Lock()
	defer vc.mu.Unlock()
	if vc.running {
		return
	}
	vc.running = true
	go vc.loop()
}

func (vc *VMCoreEngine) loop() {
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-vc.stopCh:
			return
		case <-ticker.C:
			vc.scanMemAccess()
		}
	}
}

func (vc *VMCoreEngine) scanMemAccess() {
	for _, path := range memPaths {
		if _, err := os.Stat(path); err != nil {
			continue
		}

		accessTime, err := vc.getAccessTime(path)
		if err != nil {
			continue
		}

		if time.Since(accessTime) < 5*time.Minute && accessTime.After(vc.lastAlert) {
			vc.mu.Lock()
			vc.accessCount++
			vc.alerts++
			vc.lastAlert = time.Now()
			vc.mu.Unlock()
		}
	}
}

func (vc *VMCoreEngine) getAccessTime(path string) (time.Time, error) {
	var stat unix.Stat_t
	err := unix.Stat(path, &stat)
	if err != nil {
		return time.Time{}, err
	}
	return time.Unix(stat.Atim.Unix()), nil
}

func (vc *VMCoreEngine) BlockMemoryAccess(pid int) {
	for _, path := range memPaths {
		var stat unix.Stat_t
		if err := unix.Stat(path, &stat); err != nil {
			continue
		}
		unix.Umask(0o777)
		os.Chmod(path, 0o0)
		os.Chown(path, 0, 0)
	}
}

func (vc *VMCoreEngine) FakeCoreDump(path string) {
	fakeData := []byte(fmt.Sprintf("ELF core dump\nPID: %d\nUID: 0\nCOMM: (bash)\n",
		1000+rand.Intn(60000)))
	os.WriteFile(path, fakeData, 0644)
}

func (vc *VMCoreEngine) WriteFakeKallsyms(path string) {
	symbols := []string{
		"sys_call_table",
		"proc_root",
		"init_task",
		"do_fork",
		"do_exit",
		"sys_read",
		"sys_write",
		"sys_open",
		"sys_close",
		"sys_mmap",
	}
	data := ""
	for _, sym := range symbols {
		addr := uint64(0xffffffff80000000 + rand.Uint64()&0x0fffffff)
		if rand.Intn(2) == 0 {
			data += fmt.Sprintf("%016x T %s\n", addr, sym)
		} else {
			data += fmt.Sprintf("%016x D %s\n", addr, sym)
		}
	}
	os.WriteFile(path, []byte(data), 0444)
}

func (vc *VMCoreEngine) GetAccessCount() int64 {
	vc.mu.RLock()
	defer vc.mu.RUnlock()
	return vc.accessCount
}

func (vc *VMCoreEngine) GetStats() map[string]interface{} {
	vc.mu.RLock()
	defer vc.mu.RUnlock()
	return map[string]interface{}{
		"running":      vc.running,
		"access_count": vc.accessCount,
		"alerts":       vc.alerts,
		"last_alert":   vc.lastAlert,
	}
}

var _ = rand.Int
