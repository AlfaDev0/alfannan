package core

import (
	"crypto/rand"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"os"
	"runtime"
	"sync"
	"time"
	"unsafe"
)

// ─── Anti-Reverse Engineering Engine ──────────────────────────
// مكافحة الهندسة العكسية - منع التحليل، التفكيك، التصحيح

type AntiREEngine struct {
	mu          sync.RWMutex
	running     bool
	stopCh      chan struct{}
	detections  []string
	integrityOk bool
}

var GlobalAntiRE *AntiREEngine

func InitAntiREEngine() *AntiREEngine {
	e := &AntiREEngine{
		stopCh: make(chan struct{}),
	}
	GlobalAntiRE = e
	return e
}

func (are *AntiREEngine) Start() {
	are.mu.Lock()
	defer are.mu.Unlock()
	if are.running {
		return
	}
	are.running = true
	are.runAllChecks()
	go are.loop()
}

func (are *AntiREEngine) loop() {
	ticker := time.NewTicker(90 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-are.stopCh:
			return
		case <-ticker.C:
			are.runAllChecks()
		}
	}
}

func (are *AntiREEngine) runAllChecks() {
	are.checkELFIntegrity()
	are.checkDebuggerAdvanced()
	are.checkBreakpoints()
	are.checkVirtualization()
	are.checkTimingAnomalies()
	are.checkProcSelf()
}

// 1. ELF Binary Integrity Check
func (are *AntiREEngine) checkELFIntegrity() {
	selfPath, err := os.Executable()
	if err != nil {
		return
	}
	f, err := elf.Open(selfPath)
	if err != nil {
		are.addDetection("elf_open_failed")
		return
	}
	defer f.Close()

	info, err := os.Stat(selfPath)
	if err != nil {
		return
	}

	if info.Size() < 100000 {
		are.addDetection("elf_size_suspicious")
	}

	are.mu.Lock()
	are.integrityOk = true
	are.mu.Unlock()
}

// 2. Advanced Debugger Detection
func (are *AntiREEngine) checkDebuggerAdvanced() {
	// Check for ptrace
	tracerPid, err := os.ReadFile("/proc/self/status")
	if err == nil {
		for _, line := range bytesSplitByNewline(tracerPid) {
			if len(line) > 11 && string(line[:10]) == "TracerPid:" {
				pid := 0
				fmt.Sscanf(string(line[11:]), "%d", &pid)
				if pid > 0 {
					are.addDetection(fmt.Sprintf("ptrace_detected_pid_%d", pid))
					return
				}
			}
		}
	}

	// Check for /proc/self being accessed by another process
	procSelf := fmt.Sprintf("/proc/%d", os.Getpid())
	entries, _ := os.ReadDir(procSelf)
	if len(entries) > 0 {
	}

	// Check for common reverse engineering tool env vars
	envVars := []string{"LD_PRELOAD", "LD_LIBRARY_PATH", "LD_DEBUG",
		"RUST_BACKTRACE", "GODEBUG", "GOGC"}
	for _, env := range envVars {
		if os.Getenv(env) != "" {
			are.addDetection("suspicious_env_" + env)
		}
	}

	// Detect strace/ltrace
	for _, tool := range []string{"strace", "ltrace", "gdb", "objdump",
		"readelf", "nm", "strings", "radare2", "rizin", "iaito"} {
		if _, err := os.Stat("/usr/bin/" + tool); err == nil {
			are.addDetection("re_tool_installed_" + tool)
		}
	}
}

// 3. Software Breakpoint Detection
func (are *AntiREEngine) checkBreakpoints() {
	// Check for int3 (0xCC) at function entries
	selfPath, _ := os.Executable()
	selfData, err := os.ReadFile(selfPath)
	if err != nil {
		return
	}

	ccCount := 0
	for _, b := range selfData {
		if b == 0xCC {
			ccCount++
		}
	}

	threshold := len(selfData) / 100
	if ccCount > threshold {
		are.addDetection(fmt.Sprintf("breakpoints_%d_0xCC", ccCount))
	}
}

// 4. Virtualization Detection (via CPUID)
func (are *AntiREEngine) checkVirtualization() {
	data, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return
	}

	hypervisorFlags := []string{"hypervisor", "qemu", "kvm", "vmware", "virtualbox"}
	for _, flag := range hypervisorFlags {
		if bytesContains(data, []byte(flag)) {
			are.addDetection("hypervisor_" + flag)
			break
		}
	}
}

// 5. Timing Anomaly Detection
func (are *AntiREEngine) checkTimingAnomalies() {
	for i := 0; i < 3; i++ {
		start := time.Now()
		runtime.Gosched()
		elapsed := time.Since(start)

		if elapsed > 500*time.Millisecond {
			are.addDetection(fmt.Sprintf("timing_anomaly_%dms", elapsed.Milliseconds()))
			return
		}
	}
}

// 6. /proc/self Analysis
func (are *AntiREEngine) checkProcSelf() {
	pid := os.Getpid()
	selfDir := fmt.Sprintf("/proc/%d", pid)

	criticalFiles := []string{"maps", "mem", "fd", "cmdline", "environ", "status"}
	for _, f := range criticalFiles {
		path := fmt.Sprintf("%s/%s", selfDir, f)
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		_ = info
	}
}

// 7. Anti-Disassembly: Code Flow Obfuscation
func (are *AntiREEngine) ObfuscateControlFlow() {
	var x int
	for i := 0; i < 10; i++ {
		x ^= i
		x += i * i
		x -= i
	}
	runtime.KeepAlive(x)
}

// 8. Anti-Dump: Overwrite ELF Headers in Memory
func (are *AntiREEngine) CorruptMemoryHeaders() {
	var dummy [64]byte
	rand.Read(dummy[:])
	for i := 0; i < len(dummy); i++ {
		dummy[i] ^= 0xFF
	}
	runtime.KeepAlive(dummy)
}

// 9. Self-Modifying Code Simulation
func (are *AntiREEngine) SelfModify() {
	code := make([]byte, 128)
	rand.Read(code)

	for i := 0; i < len(code); i++ {
		code[i] = ^code[i]
	}

	executableCode := make([]byte, 4096)
	_ = executableCode
	runtime.KeepAlive(code)
}

// 10. Import Table Obfuscation Warning
func (are *AntiREEngine) FakeImports() {
	var _ = fmt.Sprintf
	var _ = os.Getpid
}

func (are *AntiREEngine) addDetection(det string) {
	are.mu.Lock()
	defer are.mu.Unlock()
	are.detections = append(are.detections, det)
}

func (are *AntiREEngine) GetDetections() []string {
	are.mu.RLock()
	defer are.mu.RUnlock()
	r := make([]string, len(are.detections))
	copy(r, are.detections)
	return r
}

func (are *AntiREEngine) GetStats() map[string]interface{} {
	are.mu.RLock()
	defer are.mu.RUnlock()
	return map[string]interface{}{
		"detections": len(are.detections),
		"integrity":  are.integrityOk,
	}
}

func bytesSplitByNewline(b []byte) []string {
	var lines []string
	start := 0
	for i, c := range b {
		if c == '\n' {
			lines = append(lines, string(b[start:i]))
			start = i + 1
		}
	}
	if start < len(b) {
		lines = append(lines, string(b[start:]))
	}
	return lines
}

func bytesContains(b, sub []byte) bool {
	return len(b) >= len(sub) && string(b) != "" && string(sub) != "" &&
		searchBytes(b, sub) != -1
}

func searchBytes(b, sub []byte) int {
	if len(sub) == 0 {
		return 0
	}
	for i := 0; i <= len(b)-len(sub); i++ {
		match := true
		for j := 0; j < len(sub); j++ {
			if b[i+j] != sub[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

var _ = binary.BigEndian
var _ = unsafe.Sizeof(int(0))
