package core

import (
	"fmt"
	"math/rand"
	"os"
	"sync"
	"time"
)

type FakeResourceEngine struct {
	mu            sync.RWMutex
	running       bool
	stopCh        chan struct{}
	cpuUsage      float64
	memUsageMB    int64
	uptimeHours   int64
	loadAvg       [3]float64
	lastUpdate    time.Time
	operations    int64
}

var GlobalFakeResource *FakeResourceEngine

func InitFakeResourceEngine() *FakeResourceEngine {
	f := &FakeResourceEngine{
		stopCh: make(chan struct{}),
	}
	GlobalFakeResource = f
	return f
}

func (fr *FakeResourceEngine) Start() {
	fr.mu.Lock()
	defer fr.mu.Unlock()
	if fr.running {
		return
	}
	fr.running = true

	fr.generateBaseline()
	go fr.loop()
}

func (fr *FakeResourceEngine) loop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-fr.stopCh:
			return
		case <-ticker.C:
			fr.generateBaseline()
		}
	}
}

func (fr *FakeResourceEngine) generateBaseline() {
	fr.cpuUsage = 2.0 + rand.Float64()*15.0
	fr.memUsageMB = int64(200 + rand.Intn(800))
	fr.uptimeHours = int64(48 + rand.Intn(720))
	fr.loadAvg = [3]float64{
		0.1 + rand.Float64()*2.0,
		0.1 + rand.Float64()*1.5,
		0.1 + rand.Float64()*1.0,
	}
	fr.lastUpdate = time.Now()
	fr.operations++
}

func (fr *FakeResourceEngine) WriteFakeStat(path string) error {
	now := time.Now()
	bootTime := now.Add(-time.Duration(fr.uptimeHours) * time.Hour)

	a := rand.Intn(1000000)
	b := rand.Intn(1000)
	c := rand.Intn(500000)
	d := rand.Intn(5000000)
	e := rand.Intn(100000)
	f := rand.Intn(1000)

	content := fmt.Sprintf(`cpu  %d %d %d %d %d %d %d %d %d %d
cpu0  %d %d %d %d %d %d %d %d %d %d
intr %d %d %d %d %d %d %d %d %d
ctxt %d
btime %d
processes %d
procs_running %d
procs_blocked %d
softirq %d %d %d %d %d %d %d
`,
		a, b, c, d, e, f, f, f, 0, 0,
		a/2, b, c/2, d/2, e/2, f/2, f/2, f/2, 0, 0,
		a/10, b, c/10, d/10, e/10, f, f, f, f,
		rand.Intn(10000000),
		bootTime.Unix(),
		10000+rand.Intn(50000),
		rand.Intn(10), rand.Intn(5),
		a/20, e/10, f/2, a/30, e/20, f/3, a/40,
	)

	return os.WriteFile(path, []byte(content), 0644)
}

func (fr *FakeResourceEngine) WriteFakeMeminfo(path string) error {
	totalMB := 2048 + rand.Intn(32768)
	freeMB := totalMB/4 + rand.Intn(totalMB/4)
	availMB := freeMB + rand.Intn(totalMB/8)
	buffersMB := rand.Intn(totalMB / 10)
	cachedMB := rand.Intn(totalMB / 5)

	content := fmt.Sprintf(`MemTotal:       %d kB
MemFree:        %d kB
MemAvailable:   %d kB
Buffers:        %d kB
Cached:         %d kB
SwapCached:     %d kB
Active:         %d kB
Inactive:       %d kB
Active(anon):   %d kB
Inactive(anon): %d kB
Active(file):   %d kB
Inactive(file): %d kB
Unevictable:    %d kB
Mlocked:        %d kB
SwapTotal:      %d kB
SwapFree:       %d kB
Dirty:          %d kB
Writeback:      %d kB
AnonPages:      %d kB
Mapped:         %d kB
Shmem:          %d kB
Slab:           %d kB
SReclaimable:   %d kB
SUnreclaim:     %d kB
KernelStack:    %d kB
PageTables:     %d kB
NFS_Unstable:   0 kB
Bounce:         0 kB
WritebackTmp:   0 kB
CommitLimit:    %d kB
Committed_AS:   %d kB
VmallocTotal:   34359738367 kB
VmallocUsed:    %d kB
VmallocChunk:   34214773880 kB
HardwareCorrupted: 0 kB
AnonHugePages:  %d kB
ShmemHugePages: 0 kB
ShmemPmdMapped: 0 kB
CmaTotal:       0 kB
CmaFree:        0 kB
HugePages_Total:   0
HugePages_Free:    0
HugePages_Rsvd:    0
HugePages_Surp:    0
Hugepagesize:   2048 kB
DirectMap4k:    %d kB
DirectMap2M:    %d kB
DirectMap1G:    %d kB
`,
		totalMB*1024, freeMB*1024, availMB*1024,
		buffersMB*1024, cachedMB*1024, rand.Intn(100)*1024,
		rand.Intn(totalMB)*1024, rand.Intn(totalMB)*1024,
		rand.Intn(totalMB)*1024, rand.Intn(totalMB)*1024,
		rand.Intn(totalMB)*1024, rand.Intn(totalMB)*1024,
		rand.Intn(100)*1024, rand.Intn(100)*1024,
		2048*1024, 1024*1024,
		rand.Intn(1000)*1024, 0,
		rand.Intn(totalMB)*1024, rand.Intn(totalMB/2)*1024,
		rand.Intn(totalMB/4)*1024, rand.Intn(totalMB/10)*1024,
		rand.Intn(totalMB/20)*1024, rand.Intn(totalMB/20)*1024,
		rand.Intn(1000)*1024, rand.Intn(10000)*1024,
		totalMB*1024*2, rand.Intn(totalMB)*1024,
		rand.Intn(10000)*1024,
		rand.Intn(10000)*1024,
		rand.Intn(1000000), rand.Intn(1000000), rand.Intn(1000000),
	)

	return os.WriteFile(path, []byte(content), 0644)
}

func (fr *FakeResourceEngine) GetStats() map[string]interface{} {
	fr.mu.RLock()
	defer fr.mu.RUnlock()
	return map[string]interface{}{
		"running":      fr.running,
		"cpu_usage":    fr.cpuUsage,
		"mem_usage_mb": fr.memUsageMB,
		"uptime_hours": fr.uptimeHours,
		"load_avg":     fmt.Sprintf("%.2f %.2f %.2f", fr.loadAvg[0], fr.loadAvg[1], fr.loadAvg[2]),
		"operations":   fr.operations,
	}
}
