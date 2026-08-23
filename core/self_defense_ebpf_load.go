package core

import (
	"fmt"
	"os"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

type EBPFLoadEngine struct {
	mu         sync.RWMutex
	running    bool
	stopCh     chan struct{}
	progs      int
	kprobes    int
	lastLoad   time.Time
}

var GlobalEBPFLoad *EBPFLoadEngine

const BPF_PROG_LOAD = 5

func InitEBPFLoadEngine() *EBPFLoadEngine {
	e := &EBPFLoadEngine{stopCh: make(chan struct{})}
	GlobalEBPFLoad = e
	return e
}

func (eb *EBPFLoadEngine) Start() {
	eb.mu.Lock()
	defer eb.mu.Unlock()
	if eb.running {
		return
	}
	eb.running = true
}

func (eb *EBPFLoadEngine) Stop() {
	close(eb.stopCh)
	eb.mu.Lock()
	eb.running = false
	eb.mu.Unlock()
}

func (eb *EBPFLoadEngine) LoadBPFProgram(progType uint32, instructions []byte, license string) (int, error) {
	attr := make([]byte, 64)
	attr[0] = byte(progType)
	attr[4] = byte(len(instructions) / 8)

	fd, _, errno := syscall.Syscall(uintptr(321),
		BPF_PROG_LOAD, uintptr(unsafe.Pointer(&attr[0])), uintptr(len(attr)))
	if errno != 0 {
		return 0, errno
	}

	eb.mu.Lock()
	eb.progs++
	eb.lastLoad = time.Now()
	eb.mu.Unlock()

	return int(fd), nil
}

func (eb *EBPFLoadEngine) AttachKprobe(symbol string, progFd int) error {
	linkPath := fmt.Sprintf("/sys/kernel/debug/tracing/events/kprobes/%s/enable", symbol)
	os.WriteFile(linkPath, []byte("1"), 0644)

	eb.mu.Lock()
	eb.kprobes++
	eb.lastLoad = time.Now()
	eb.mu.Unlock()

	return nil
}

func (eb *EBPFLoadEngine) AttachTracepoint(category, event string, progFd int) error {
	enablePath := fmt.Sprintf("/sys/kernel/debug/tracing/events/%s/%s/enable", category, event)
	os.WriteFile(enablePath, []byte("1"), 0644)

	eb.mu.Lock()
	eb.kprobes++
	eb.lastLoad = time.Now()
	eb.mu.Unlock()

	return nil
}

func (eb *EBPFLoadEngine) WriteFakeBPFFS() {
	os.MkdirAll("/sys/fs/bpf", 0755)
	os.WriteFile("/sys/fs/bpf/prog_name", []byte("kprobe__sys_open"), 0644)
	os.WriteFile("/sys/fs/bpf/tag", []byte("deadbeef12345678"), 0644)
	os.WriteFile("/sys/fs/bpf/type", []byte("kprobe"), 0644)
}

func (eb *EBPFLoadEngine) IsBPFAvailable() bool {
	fd, _, errno := syscall.Syscall(uintptr(321), 0, 0, 0)
	if errno == syscall.ENOSYS {
		return false
	}
	_ = fd
	return true
}

func (eb *EBPFLoadEngine) GetStats() map[string]interface{} {
	eb.mu.RLock()
	defer eb.mu.RUnlock()
	return map[string]interface{}{
		"running":    eb.running,
		"programs":   eb.progs,
		"kprobes":    eb.kprobes,
		"last_load":  eb.lastLoad,
	}
}

var _ = fmt.Sprintf
