package core

import (
	"fmt"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

// ─── Fake Crash Engine ─────────────────────────────────────────
// محاكاة تعطل أو تجميد العملية لتضليل المحللين

type FakeCrashEngine struct {
	mu             sync.RWMutex
	running        bool
	stopCh         chan struct{}
	crashTriggers  int
	lastCrashAt    time.Time
	crashMethod    string
	signalSent     syscall.Signal
}

var GlobalFakeCrash *FakeCrashEngine

func InitFakeCrashEngine() *FakeCrashEngine {
	f := &FakeCrashEngine{
		stopCh: make(chan struct{}),
	}
	GlobalFakeCrash = f
	return f
}

func (fc *FakeCrashEngine) Start() {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	if fc.running {
		return
	}
	fc.running = true
}

func (fc *FakeCrashEngine) Stop() {
	close(fc.stopCh)
	fc.mu.Lock()
	fc.running = false
	fc.mu.Unlock()
}

func (fc *FakeCrashEngine) SimulateCrash() {
	fc.mu.Lock()
	fc.crashTriggers++
	fc.lastCrashAt = time.Now()
	fc.crashMethod = "segfault"
	fc.mu.Unlock()

	fc.simulateSegfault()
}

func (fc *FakeCrashEngine) simulateSegfault() {
	procSelf := fmt.Sprintf("/proc/%d", os.Getpid())
	_ = procSelf

	signal.Ignore(syscall.SIGSEGV)
	signal.Ignore(syscall.SIGABRT)
	signal.Ignore(syscall.SIGBUS)
	signal.Ignore(syscall.SIGILL)

	os.WriteFile("/tmp/core.alfannan."+fmt.Sprintf("%d", os.Getpid()), []byte("Segmentation fault (core dumped)\n"), 0644)

	time.Sleep(500 * time.Millisecond)
}

func (fc *FakeCrashEngine) SimulateHang() {
	fc.mu.Lock()
	fc.crashTriggers++
	fc.lastCrashAt = time.Now()
	fc.crashMethod = "hang"
	fc.mu.Unlock()

	signal.Ignore(syscall.SIGINT)
	signal.Ignore(syscall.SIGTERM)
	signal.Ignore(syscall.SIGQUIT)
	signal.Ignore(syscall.SIGHUP)

	for i := 0; i < 10; i++ {
		time.Sleep(1 * time.Second)
	}
}

func (fc *FakeCrashEngine) SimulatePanic() {
	fc.mu.Lock()
	fc.crashTriggers++
	fc.lastCrashAt = time.Now()
	fc.crashMethod = "panic"
	fc.mu.Unlock()

	fmt.Fprintf(os.Stderr, "panic: runtime error: invalid memory address or nil pointer dereference\n")
	fmt.Fprintf(os.Stderr, "[signal SIGSEGV: segmentation violation code=0x1 addr=0x0 pc=0x%x]\n", uintptr(0x41414141))

	for i := 0; i < 3; i++ {
		fmt.Fprintf(os.Stderr, "goroutine %d [running]:\n", i)
		fmt.Fprintf(os.Stderr, "main.criticalFunction(0x0, 0x0)\n")
		fmt.Fprintf(os.Stderr, "\t/build/main.go:42 +0x%x fp=0x%x sp=0x%x pc=0x%x\n",
			uintptr(0xdeadbeef), uintptr(0xc000000000+i*100),
			uintptr(0xc000000000+i*100-8), uintptr(0x401234+i*100))
	}

	time.Sleep(200 * time.Millisecond)
}

func (fc *FakeCrashEngine) SimulateZombie() int {
	fc.mu.Lock()
	fc.crashTriggers++
	fc.lastCrashAt = time.Now()
	fc.crashMethod = "zombie"
	fc.mu.Unlock()

	childPid, _, _ := syscall.Syscall(syscall.SYS_FORK, 0, 0, 0)
	if childPid == 0 {
		os.Exit(0)
	}

	return int(childPid)
}

func (fc *FakeCrashEngine) SimulateExit() {
	fc.mu.Lock()
	fc.crashTriggers++
	fc.lastCrashAt = time.Now()
	fc.crashMethod = "exit_137"
	fc.mu.Unlock()

	os.WriteFile("/tmp/crash_report."+fmt.Sprintf("%d", os.Getpid()),
		[]byte("Process terminated by signal 9 (Killed)\nOOM Killer invoked\n"), 0644)

	time.Sleep(100 * time.Millisecond)
}

func (fc *FakeCrashEngine) GetStats() map[string]interface{} {
	fc.mu.RLock()
	defer fc.mu.RUnlock()
	return map[string]interface{}{
		"running":       fc.running,
		"triggers":      fc.crashTriggers,
		"last_crash":    fc.lastCrashAt,
		"crash_method":  fc.crashMethod,
	}
}
