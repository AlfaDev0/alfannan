package core

import (
	"fmt"
	"math/rand"
	"os"
	"sync"
)

type CPUFeaturesEngine struct {
	mu        sync.RWMutex
	running   bool
	stopCh    chan struct{}
	cpuCores  int
	fakeCores int
	features  []string
}

var GlobalCPUFeatures *CPUFeaturesEngine

func InitCPUFeaturesEngine() *CPUFeaturesEngine {
	c := &CPUFeaturesEngine{stopCh: make(chan struct{})}
	GlobalCPUFeatures = c
	return c
}

func (ce *CPUFeaturesEngine) Start() {
	ce.mu.Lock()
	defer ce.mu.Unlock()
	if ce.running {
		return
	}
	ce.running = true
}

func (ce *CPUFeaturesEngine) SetFakeCores(n int) {
	ce.mu.Lock()
	defer ce.mu.Unlock()
	ce.fakeCores = n
}

func (ce *CPUFeaturesEngine) WriteFakeCPUInfo(path string) {
	ce.mu.RLock()
	cores := ce.fakeCores
	ce.mu.RUnlock()
	if cores == 0 {
		cores = 2
	}

	vendor := []string{"GenuineIntel", "AuthenticAMD"}
	v := vendor[rand.Intn(len(vendor))]

	models := []string{
		"Intel(R) Core(TM) i7-8700K CPU @ 3.70GHz",
		"Intel(R) Xeon(R) Gold 6238R CPU @ 2.20GHz",
		"AMD Ryzen 9 5950X 16-Core Processor",
		"AMD EPYC 7742 64-Core Processor",
		"Intel(R) Core(TM) i5-12400F CPU @ 2.50GHz",
	}
	model := models[rand.Intn(len(models))]

	data := ""
	for i := 0; i < cores; i++ {
		physID := i
		if cores > 1 {
			physID = i / 2
		}
		coreID := i % 2

		data += fmt.Sprintf("processor\t: %d\n", i)
		data += fmt.Sprintf("vendor_id\t: %s\n", v)
		data += fmt.Sprintf("cpu family\t: %d\n", 6+rand.Intn(2))
		data += fmt.Sprintf("model\t\t: %d\n", 158+rand.Intn(10))
		data += fmt.Sprintf("model name\t: %s\n", model)
		data += fmt.Sprintf("stepping\t: %d\n", rand.Intn(10))
		data += fmt.Sprintf("microcode\t: 0x%x\n", rand.Intn(0xff))
		data += fmt.Sprintf("cpu MHz\t\t: %d.%03d\n", 2000+rand.Intn(2000), rand.Intn(1000))
		data += fmt.Sprintf("cache size\t: %d KB\n", (rand.Intn(4)+1)*4096)
		data += fmt.Sprintf("physical id\t: %d\n", physID)
		data += fmt.Sprintf("siblings\t: %d\n", 2)
		data += fmt.Sprintf("core id\t\t: %d\n", coreID)
		data += fmt.Sprintf("cpu cores\t: %d\n", cores/2)
		data += fmt.Sprintf("apicid\t\t: %d\n", i)
		data += fmt.Sprintf("initial apicid\t: %d\n", i)
		data += fmt.Sprintf("fpu\t\t: yes\n")
		data += fmt.Sprintf("fpu_exception\t: yes\n")
		data += fmt.Sprintf("cpuid level\t: %d\n", 22+rand.Intn(5))
		data += fmt.Sprintf("wp\t\t: yes\n")
		data += "flags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss ht syscall nx pdpe1gb rdtscp lm constant_tsc arch_perfmon rep_good nopl xtopology cpuid pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt aes xsave avx f16c rdrand hypervisor lahf_lm abm 3dnowprefetch cpuid_fault invpcid_single pti ssbd ibrs ibpb stibp fsgsbase bmi1 avx2 smep bmi2 erms invpcid mpx rdseed adx smap clflushopt intel_pt xsaveopt xsavec xgetbv1 xsaves arat umip pku ospke\n"
		data += fmt.Sprintf("bugs\t\t: cpu_meltdown spectre_v1 spectre_v2 spec_store_bypass l1tf mds swapgs\n")
		data += fmt.Sprintf("bogomips\t: %d.%02d\n", 6000+rand.Intn(2000), rand.Intn(100))
		data += fmt.Sprintf("TLB size\t: %d 4K pages\n", 1024+rand.Intn(512))
		data += fmt.Sprintf("clflush size\t: 64\n")
		data += fmt.Sprintf("cache_alignment\t: 64\n")
		data += fmt.Sprintf("address sizes\t: %d bits physical, %d bits virtual\n", 39+rand.Intn(7), 48)
		data += "power management:\n\n"
	}

	os.WriteFile(path, []byte(data), 0644)
}

func (ce *CPUFeaturesEngine) WriteFakeCPUInfoToProc() {
	ce.WriteFakeCPUInfo("/proc/cpuinfo")
}

func (ce *CPUFeaturesEngine) GetStats() map[string]interface{} {
	ce.mu.RLock()
	defer ce.mu.RUnlock()
	return map[string]interface{}{
		"running":    ce.running,
		"cpu_cores":  ce.cpuCores,
		"fake_cores": ce.fakeCores,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
