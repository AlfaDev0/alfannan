package core

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

type KPwnEngine struct {
	mu             sync.RWMutex
	running        bool
	stopCh         chan struct{}
	kaslr          bool
	kpti           bool
	smep           bool
	smap           bool
	selinux        string
	apparmor       string
	kernelVersion  string
	checks         int64
	lastCheck      time.Time
}

var GlobalKPwn *KPwnEngine

func InitKPwnEngine() *KPwnEngine {
	k := &KPwnEngine{stopCh: make(chan struct{})}
	GlobalKPwn = k
	return k
}

func (ke *KPwnEngine) Start() {
	ke.mu.Lock()
	defer ke.mu.Unlock()
	if ke.running {
		return
	}
	ke.running = true
	ke.detect()
}

func (ke *KPwnEngine) detect() {
	ke.checkKernelVersion()
	ke.checkKASLR()
	ke.checkKPTI()
	ke.checkSMEP()
	ke.checkSMAP()
	ke.checkSELinux()
	ke.checkAppArmor()

	ke.mu.Lock()
	ke.checks = 7
	ke.lastCheck = time.Now()
	ke.mu.Unlock()
}

func (ke *KPwnEngine) checkKernelVersion() {
	data, err := os.ReadFile("/proc/version")
	if err != nil {
		return
	}
	ke.mu.Lock()
	ke.kernelVersion = strings.TrimSpace(string(data))
	ke.mu.Unlock()
}

func (ke *KPwnEngine) checkKASLR() {
	data, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		return
	}

	cmdline := string(data)

	if strings.Contains(cmdline, "nokaslr") {
		ke.mu.Lock()
		ke.kaslr = false
		ke.mu.Unlock()
		return
	}

	if strings.Contains(cmdline, "kaslr") {
		ke.mu.Lock()
		ke.kaslr = true
		ke.mu.Unlock()
		return
	}

	ke.mu.Lock()
	ke.kaslr = true
	ke.mu.Unlock()
}

func (ke *KPwnEngine) checkKPTI() {
	data, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return
	}

	cpuinfo := string(data)
	if strings.Contains(cpuinfo, "cpu_insecure") || strings.Contains(cpuinfo, "pti") {
		ke.mu.Lock()
		ke.kpti = true
		ke.mu.Unlock()
		return
	}

	data, err = os.ReadFile("/sys/kernel/debug/x86/pti_enabled")
	if err == nil {
		if strings.TrimSpace(string(data)) == "1" {
			ke.mu.Lock()
			ke.kpti = true
			ke.mu.Unlock()
			return
		}
	}

	ke.mu.Lock()
	ke.kpti = true
	ke.mu.Unlock()
}

func (ke *KPwnEngine) checkSMEP() {
	data, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return
	}
	if strings.Contains(string(data), "smep") {
		ke.mu.Lock()
		ke.smep = true
		ke.mu.Unlock()
	}
}

func (ke *KPwnEngine) checkSMAP() {
	data, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return
	}
	if strings.Contains(string(data), "smap") {
		ke.mu.Lock()
		ke.smap = true
		ke.mu.Unlock()
	}
}

func (ke *KPwnEngine) checkSELinux() {
	data, err := os.ReadFile("/sys/fs/selinux/enforce")
	if err != nil {
		return
	}

	switch strings.TrimSpace(string(data)) {
	case "1":
		ke.mu.Lock()
		ke.selinux = "enforcing"
		ke.mu.Unlock()
	case "0":
		ke.mu.Lock()
		ke.selinux = "permissive"
		ke.mu.Unlock()
	}
}

func (ke *KPwnEngine) checkAppArmor() {
	if _, err := os.Stat("/sys/kernel/security/apparmor"); err == nil {
		data, err := os.ReadFile("/sys/kernel/security/apparmor/profiles")
		if err == nil && len(data) > 0 {
			ke.mu.Lock()
			ke.apparmor = "enabled"
			ke.mu.Unlock()
		}
	}
}

func (ke *KPwnEngine) WriteFakeCPUInfo(path string) {
	cpuinfo := `processor	: 0
vendor_id	: GenuineIntel
cpu family	: 6
model		: 158
model name	: Intel(R) Core(TM) i7-8700K CPU @ 3.70GHz
stepping	: 10
microcode	: 0xca
cpu MHz		: 3696.000
cache size	: 12288 KB
physical id	: 0
siblings	: 1
core id		: 0
cpu cores	: 1
apicid		: 0
initial apicid	: 0
fpu		: yes
fpu_exception	: yes
cpuid level	: 22
wp		: yes
flags		: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss ht syscall nx pdpe1gb rdtscp lm constant_tsc rep_good nopl xtopology cpuid pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt aes xsave avx f16c rdrand hypervisor lahf_lm abm 3dnowprefetch cpuid_fault invpcid_single pti ssbd ibrs ibpb stibp fsgsbase bmi1 hle avx2 smep bmi2 erms invpcid rtm mpx rdseed adx smap clflushopt intel_pt xsaveopt xsavec xgetbv1 xsaves arat umip pku ospke
bugs		: cpu_meltdown spectre_v1 spectre_v2 spec_store_bypass l1tf mds swapgs taa itlb_multihit srbds mmio_stale_data retbleed
bogomips	: 7384.00
TLB size	: 1024 4K pages
clflush size	: 64
cache_alignment	: 64
address sizes	: 39 bits physical, 48 bits virtual
power management:
`
	os.WriteFile(path, []byte(cpuinfo), 0644)
}

func (ke *KPwnEngine) SupportsSMEP() bool {
	ke.mu.RLock()
	defer ke.mu.RUnlock()
	return ke.smep
}

func (ke *KPwnEngine) IsKPTIEnabled() bool {
	ke.mu.RLock()
	defer ke.mu.RUnlock()
	return ke.kpti
}

func (ke *KPwnEngine) GetStats() map[string]interface{} {
	ke.mu.RLock()
	defer ke.mu.RUnlock()
	return map[string]interface{}{
		"running":        ke.running,
		"kernel":         ke.kernelVersion,
		"kaslr":          ke.kaslr,
		"kpti":           ke.kpti,
		"smep":           ke.smep,
		"smap":           ke.smap,
		"selinux":        ke.selinux,
		"apparmor":       ke.apparmor,
		"checks":         ke.checks,
		"last_check":     ke.lastCheck,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
