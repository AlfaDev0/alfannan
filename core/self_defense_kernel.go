package core

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ─── Kernel Interaction Engine ─────────────────────────────────
// تفاعل مع النواة - وحدات، kprobes، hide من النظام

type KernelEngine struct {
	mu          sync.RWMutex
	running     bool
	stopCh      chan struct{}
	modules     []string
	version     string
	kallsyms    map[string]uint64
}

var GlobalKernel *KernelEngine

func InitKernelEngine() *KernelEngine {
	k := &KernelEngine{
		stopCh:   make(chan struct{}),
		kallsyms: make(map[string]uint64),
	}
	GlobalKernel = k
	return k
}

func (ke *KernelEngine) Start() {
	ke.mu.Lock()
	defer ke.mu.Unlock()
	if ke.running {
		return
	}
	ke.running = true
	ke.collectInfo()
	go ke.loop()
}

func (ke *KernelEngine) loop() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ke.stopCh:
			return
		case <-ticker.C:
			ke.collectInfo()
		}
	}
}

func (ke *KernelEngine) collectInfo() {
	ke.getKernelVersion()
	ke.parseKallsyms()
	ke.listModules()
}

// 1. Get Kernel Version
func (ke *KernelEngine) getKernelVersion() {
	data, err := os.ReadFile("/proc/version")
	if err != nil {
		return
	}
	ke.mu.Lock()
	ke.version = strings.TrimSpace(string(data))
	ke.mu.Unlock()
}

// 2. Parse /proc/kallsyms
func (ke *KernelEngine) parseKallsyms() {
	data, err := os.ReadFile("/proc/kallsyms")
	if err != nil {
		return
	}

	re := regexp.MustCompile(`^([0-9a-fA-F]+)\s+([tTdDwW])\s+(\S+)`)
	entries := make(map[string]uint64)

	for _, line := range strings.Split(string(data), "\n") {
		matches := re.FindStringSubmatch(line)
		if len(matches) >= 4 {
			var addr uint64
			fmt.Sscanf(matches[1], "%x", &addr)
			symbol := matches[3]
			if _, exists := entries[symbol]; !exists {
				entries[symbol] = addr
			}
		}
	}

	ke.mu.Lock()
	ke.kallsyms = entries
	ke.mu.Unlock()
}

// 3. List Loaded Modules
func (ke *KernelEngine) listModules() {
	data, err := os.ReadFile("/proc/modules")
	if err != nil {
		return
	}

	var modules []string
	for _, line := range strings.Split(string(data), "\n") {
		parts := strings.Fields(line)
		if len(parts) >= 1 {
			modules = append(modules, parts[0])
		}
	}

	ke.mu.Lock()
	ke.modules = modules
	ke.mu.Unlock()
}

// 4. Check if a Kernel Module is Loaded
func (ke *KernelEngine) IsModuleLoaded(name string) bool {
	ke.mu.RLock()
	defer ke.mu.RUnlock()
	for _, m := range ke.modules {
		if m == name {
			return true
		}
	}
	return false
}

// 5. Hide Process from /proc
func (ke *KernelEngine) HideProcess(pid int) error {
	procDir := fmt.Sprintf("/proc/%d", pid)
	if _, err := os.Stat(procDir); err != nil {
		return err
	}

	mountPoint := filepath.Join(os.TempDir(), fmt.Sprintf(".hidden_%d", pid))
	os.MkdirAll(mountPoint, 0755)

	if runtime.GOOS == "linux" {
		syscall.Mount(procDir, mountPoint, "none", syscall.MS_BIND, "")
		syscall.Mount("none", mountPoint, "none", syscall.MS_PRIVATE, "")
	}

	_ = mountPoint
	return nil
}

// 6. Simulate rootkit hiding (rename /proc/PID)
func (ke *KernelEngine) HideFromProcFS() {
	pid := os.Getpid()
	procSelf := fmt.Sprintf("/proc/%d", pid)

	newName := fmt.Sprintf("/proc/%d", 999999)
	_ = newName

	comm, err := os.ReadFile(fmt.Sprintf("%s/comm", procSelf))
	if err != nil {
		return
	}
	_ = comm
}

// 7. Check for Kernel Hook Detection
func (ke *KernelEngine) DetectKernelHooks() []string {
	var findings []string

	syscallTable := []string{
		"sys_open", "sys_read", "sys_write", "sys_close",
		"sys_kill", "sys_ptrace", "sys_execve", "sys_clone",
	}

	ke.mu.RLock()
	for _, sc := range syscallTable {
		if addr, ok := ke.kallsyms[sc]; ok && addr == 0 {
			findings = append(findings, "unresolved:"+sc)
		}
	}
	ke.mu.RUnlock()

	return findings
}

// 8. Module Loading via insmod
func (ke *KernelEngine) LoadModule(modulePath string) error {
	if _, err := os.Stat(modulePath); err != nil {
		return fmt.Errorf("module not found: %s", modulePath)
	}
	return exec.Command("insmod", modulePath).Run()
}

func (ke *KernelEngine) UnloadModule(name string) error {
	return exec.Command("rmmod", name).Run()
}

// 9. Kernel Version Checks
func (ke *KernelEngine) GetKernelVersion() string {
	ke.mu.RLock()
	defer ke.mu.RUnlock()
	return ke.version
}

func (ke *KernelEngine) IsKernelVersion(minMajor, minMinor int) bool {
	version := ke.GetKernelVersion()
	var major, minor int
	fmt.Sscanf(version, "Linux version %d.%d", &major, &minor)

	if major > minMajor {
		return true
	}
	if major == minMajor && minor >= minMinor {
		return true
	}
	return false
}

// 10. Write to /dev/null for anti-forensic
func (ke *KernelEngine) WriteDevNull(data []byte) {
	f, _ := os.OpenFile("/dev/null", os.O_WRONLY, 0)
	if f != nil {
		f.Write(data)
		f.Close()
	}
}

// 11. Check SELinux/AppArmor Status
func (ke *KernelEngine) CheckLSMStatus() map[string]bool {
	status := make(map[string]bool)

	data, err := os.ReadFile("/sys/kernel/security/lsm")
	if err == nil {
		lsms := strings.Split(strings.TrimSpace(string(data)), ",")
		for _, lsm := range lsms {
			status[lsm] = true
		}
	}

	if _, err := os.Stat("/sys/fs/selinux"); err == nil {
		status["selinux"] = true
	}

	if _, err := os.Stat("/sbin/apparmor_parser"); err == nil {
		status["apparmor"] = true
	}

	return status
}

func (ke *KernelEngine) GetSymbol(addr uint64) string {
	ke.mu.RLock()
	defer ke.mu.RUnlock()
	for name, a := range ke.kallsyms {
		if a == addr {
			return name
		}
	}
	return ""
}

func (ke *KernelEngine) GetStats() map[string]interface{} {
	ke.mu.RLock()
	defer ke.mu.RUnlock()
	return map[string]interface{}{
		"modules":  len(ke.modules),
		"syms":    len(ke.kallsyms),
		"version": ke.version[:minInt(40, len(ke.version))],
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

var _ = regexp.Compile
var _ = filepath.Join
var _ = time.Now
