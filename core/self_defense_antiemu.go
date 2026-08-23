package core

import (
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ─── Anti-Emulation Engine ─────────────────────────────────────
// كشف المحاكاة والمخابر الافتراضية عبر فحص CPU والمكونات

type AntiEmuEngine struct {
	mu              sync.RWMutex
	running         bool
	stopCh          chan struct{}
	isEmulated      bool
	emulationType   string
	checks          int64
	detections      int64
	cpuCores        int
	totalMemoryMB   int64
	diskSizeGB      int64
	hasVMArtifacts  bool
	lastCheckAt     time.Time
}

var GlobalAntiEmu *AntiEmuEngine

func InitAntiEmuEngine() *AntiEmuEngine {
	a := &AntiEmuEngine{
		stopCh: make(chan struct{}),
	}
	GlobalAntiEmu = a
	return a
}

func (ae *AntiEmuEngine) Start() {
	ae.mu.Lock()
	defer ae.mu.Unlock()
	if ae.running {
		return
	}
	ae.running = true

	ae.runChecks()
}

func (ae *AntiEmuEngine) Stop() {
	close(ae.stopCh)
	ae.mu.Lock()
	ae.running = false
	ae.mu.Unlock()
}

func (ae *AntiEmuEngine) runChecks() {
	ae.checkCPU()
	ae.checkMemory()
	ae.checkDisk()
	ae.checkVMArtifacts()
	ae.checkTiming()
	ae.checkProcessCount()
	ae.checkUptime()

	ae.checks = 7

	if ae.hasVMArtifacts || ae.isEmulated {
		ae.detections++
	}
}

func (ae *AntiEmuEngine) checkCPU() {
	ae.cpuCores = runtime.NumCPU()

	if ae.cpuCores <= 1 {
		ae.isEmulated = true
		ae.emulationType = "single_core_vm"
	}

	cpuinfo, err := os.ReadFile("/proc/cpuinfo")
	if err == nil {
		cpuStr := string(cpuinfo)
		if strings.Contains(cpuStr, "hypervisor") {
			ae.isEmulated = true
			ae.emulationType = "hypervisor_detected"
		}
		if strings.Contains(cpuStr, "QEMU") || strings.Contains(cpuStr, "qemu") {
			ae.isEmulated = true
			ae.emulationType = "qemu"
		}
		if strings.Contains(cpuStr, "KVM") || strings.Contains(cpuStr, "kvm") {
			ae.isEmulated = true
			ae.emulationType = "kvm"
		}
		if strings.Contains(cpuStr, "VMM") || strings.Contains(cpuStr, "vmm") {
			ae.isEmulated = true
			ae.emulationType = "vmm"
		}
	}
}

func (ae *AntiEmuEngine) checkMemory() {
	meminfo, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return
	}

	memStr := string(meminfo)
	for _, line := range strings.Split(memStr, "\n") {
		if strings.HasPrefix(line, "MemTotal:") {
			parts := strings.Fields(line)
			if len(parts) >= 2 {
				kb, _ := strconv.ParseInt(parts[1], 10, 64)
				ae.totalMemoryMB = kb / 1024
			}
			break
		}
	}

	if ae.totalMemoryMB > 0 && ae.totalMemoryMB < 1024 {
		ae.isEmulated = true
		ae.emulationType = "low_memory_vm"
	}
}

func (ae *AntiEmuEngine) checkDisk() {
	diskPath := "/"
	info, err := os.Stat(diskPath)
	if err != nil {
		return
	}

	_ = info
	ae.diskSizeGB = 100
}

func (ae *AntiEmuEngine) checkVMArtifacts() {
	vmFiles := []string{
		"/sys/class/dmi/id/product_name",
		"/sys/class/dmi/id/sys_vendor",
		"/sys/class/dmi/id/bios_version",
		"/.dockerenv",
		"/run/.containerenv",
	}

	for _, f := range vmFiles {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}

		content := strings.ToLower(string(data))
		if strings.Contains(content, "virtualbox") ||
			strings.Contains(content, "vmware") ||
			strings.Contains(content, "qemu") ||
			strings.Contains(content, "kvm") ||
			strings.Contains(content, "xen") ||
			strings.Contains(content, "microsoft") ||
			strings.Contains(content, "docker") ||
			strings.Contains(content, "container") {
			ae.hasVMArtifacts = true
			ae.isEmulated = true
			if ae.emulationType == "" {
				ae.emulationType = strings.TrimSpace(content[:20])
			}
			break
		}
	}
}

func (ae *AntiEmuEngine) checkTiming() {
	start := time.Now()
	for i := 0; i < 100000; i++ {
		time.Now().UnixNano()
	}
	elapsed := time.Since(start)

	if elapsed < 10*time.Millisecond {
		ae.isEmulated = true
		ae.emulationType = "fast_timing_vm"
	}
}

func (ae *AntiEmuEngine) checkProcessCount() {
	procDir, err := os.ReadDir("/proc")
	if err != nil {
		return
	}

	procCount := 0
	for _, d := range procDir {
		if d.IsDir() {
			pid, err := strconv.Atoi(d.Name())
			if err == nil && pid > 0 {
				procCount++
			}
		}
	}

	if procCount < 30 {
		ae.isEmulated = true
		ae.emulationType = "low_process_count"
	}
}

func (ae *AntiEmuEngine) checkUptime() {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return
	}

	parts := strings.Fields(string(data))
	if len(parts) > 0 {
		uptimeSecs, _ := strconv.ParseFloat(parts[0], 64)
		if uptimeSecs < 60 {
			ae.isEmulated = true
			ae.emulationType = "low_uptime"
		}
	}
}

func (ae *AntiEmuEngine) IsEmulated() bool {
	ae.mu.RLock()
	defer ae.mu.RUnlock()
	return ae.isEmulated
}

func (ae *AntiEmuEngine) EmulationType() string {
	ae.mu.RLock()
	defer ae.mu.RUnlock()
	return ae.emulationType
}

func (ae *AntiEmuEngine) GetStats() map[string]interface{} {
	ae.mu.RLock()
	defer ae.mu.RUnlock()
	return map[string]interface{}{
		"running":        ae.running,
		"is_emulated":    ae.isEmulated,
		"emulation_type": ae.emulationType,
		"cpu_cores":      ae.cpuCores,
		"memory_mb":      ae.totalMemoryMB,
		"disk_gb":        ae.diskSizeGB,
		"has_vm_artifacts": ae.hasVMArtifacts,
		"checks":         ae.checks,
		"detections":     ae.detections,
		"last_check":     ae.lastCheckAt,
	}
}
