package core

import (
	"crypto/rand"
	"os"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// ─── Anonymous Memory Engine ───────────────────────────────────
// ذاكرة مجهولة عبر memfd_create و secure buffers

type AnonMemEngine struct {
	mu           sync.RWMutex
	running      bool
	stopCh       chan struct{}
	fds          []int
	buffers      [][]byte
	totalAlloc   int64
	lastAlloc    time.Time
	numAllocs    int64
}

var GlobalAnonMem *AnonMemEngine

func InitAnonMemEngine() *AnonMemEngine {
	a := &AnonMemEngine{
		stopCh: make(chan struct{}),
	}
	GlobalAnonMem = a
	return a
}

func (am *AnonMemEngine) Start() {
	am.mu.Lock()
	defer am.mu.Unlock()
	if am.running {
		return
	}
	am.running = true
}

func (am *AnonMemEngine) Stop() {
	close(am.stopCh)
	am.mu.Lock()
	am.running = false
	am.cleanup()
	am.mu.Unlock()
}

func (am *AnonMemEngine) CreateMemfd(name string) (int, error) {
	fd, _, errno := syscall.Syscall(uintptr(319), uintptr(unsafe.Pointer(&name)), uintptr(syscall.O_RDWR|syscall.O_CLOEXEC), 0)
	if errno != 0 {
		return 0, errno
	}

	fdInt := int(fd)

	am.mu.Lock()
	am.fds = append(am.fds, fdInt)
	am.totalAlloc++
	am.lastAlloc = time.Now()
	am.numAllocs++
	am.mu.Unlock()

	return fdInt, nil
}

func (am *AnonMemEngine) WriteToMemfd(fd int, data []byte) error {
	_, err := syscall.Write(fd, data)
	return err
}

func (am *AnonMemEngine) ReadFromMemfd(fd int, size int) ([]byte, error) {
	buf := make([]byte, size)
	_, err := syscall.Read(fd, buf)
	if err != nil {
		return nil, err
	}
	return buf, nil
}

func (am *AnonMemEngine) AnonymousMMap(size int) ([]byte, error) {
	buf, err := syscall.Mmap(-1, 0, size, syscall.PROT_READ|syscall.PROT_WRITE, syscall.MAP_ANONYMOUS|syscall.MAP_PRIVATE)
	if err != nil {
		return nil, err
	}

	am.mu.Lock()
	am.buffers = append(am.buffers, buf)
	am.totalAlloc += int64(size)
	am.lastAlloc = time.Now()
	am.numAllocs++
	am.mu.Unlock()

	return buf, nil
}

func (am *AnonMemEngine) AnonymousMMapLocked(size int) ([]byte, error) {
	buf, err := am.AnonymousMMap(size)
	if err != nil {
		return nil, err
	}

	syscall.Mlock(buf)
	return buf, nil
}

func (am *AnonMemEngine) SecureBuffer(size int) []byte {
	buf := make([]byte, size)
	rand.Read(buf)

	syscall.Mlock(buf)

	am.mu.Lock()
	am.buffers = append(am.buffers, buf)
	am.totalAlloc += int64(size)
	am.lastAlloc = time.Now()
	am.numAllocs++
	am.mu.Unlock()

	return buf
}

func (am *AnonMemEngine) WipeBuffer(buf []byte) {
	for i := range buf {
		buf[i] = 0
	}
	syscall.Munlock(buf)
}

func (am *AnonMemEngine) MemfdExec(name string, data []byte) (int, error) {
	os.Unsetenv("LD_PRELOAD")

	tmpFile, err := os.CreateTemp("/dev/shm", name)
	if err != nil {
		return 0, err
	}

	_, err = tmpFile.Write(data)
	if err != nil {
		tmpFile.Close()
		return 0, err
	}

	tmpFile.Chmod(0755)
	tmpFile.Close()

	am.mu.Lock()
	am.totalAlloc += int64(len(data))
	am.lastAlloc = time.Now()
	am.numAllocs++
	am.mu.Unlock()

	return 0, nil
}

func (am *AnonMemEngine) cleanup() {
	for _, buf := range am.buffers {
		syscall.Munlock(buf)
	}
	am.buffers = nil

	for _, fd := range am.fds {
		syscall.Close(fd)
	}
	am.fds = nil

	am.totalAlloc = 0
}

func (am *AnonMemEngine) GetStats() map[string]interface{} {
	am.mu.RLock()
	defer am.mu.RUnlock()
	return map[string]interface{}{
		"running":      am.running,
		"memfds":       len(am.fds),
		"buffers":      len(am.buffers),
		"total_alloc":  am.totalAlloc,
		"num_allocs":   am.numAllocs,
		"last_alloc":   am.lastAlloc,
	}
}
