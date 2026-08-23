package core

import (
	"fmt"
	"math/rand"
	"os"
	"sync"
)

type FakeMemInfoEngine struct {
	mu        sync.RWMutex
	running   bool
	stopCh    chan struct{}
	memTotal  int
	memAvail  int
}

var GlobalFakeMemInfo *FakeMemInfoEngine

func InitFakeMemInfoEngine() *FakeMemInfoEngine {
	f := &FakeMemInfoEngine{stopCh: make(chan struct{})}
	GlobalFakeMemInfo = f
	return f
}

func (fe *FakeMemInfoEngine) Start() {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	if fe.running {
		return
	}
	fe.running = true
}

func (fe *FakeMemInfoEngine) SetMemory(totalMB, availMB int) {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	fe.memTotal = totalMB
	fe.memAvail = availMB
}

func (fe *FakeMemInfoEngine) WriteFakeMemInfo(path string) {
	fe.mu.RLock()
	total := fe.memTotal
	avail := fe.memAvail
	fe.mu.RUnlock()

	if total == 0 {
		total = 8000 + rand.Intn(8000)
	}
	if avail == 0 {
		avail = total - rand.Intn(total/3)
	}

	totalKb := total * 1024
	availKb := avail * 1024
	freeKb := availKb - rand.Intn(500*1024)
	buffersKb := rand.Intn(500 * 1024)
	cachedKb := totalKb - availKb - buffersKb + rand.Intn(100*1024)
	swapTotalKb := 2000 * 1024
	swapFreeKb := 1800 * 1024

	data := fmt.Sprintf(`MemTotal:       %10d kB
MemFree:        %10d kB
MemAvailable:   %10d kB
Buffers:        %10d kB
Cached:         %10d kB
SwapCached:     %10d kB
Active:         %10d kB
Inactive:       %10d kB
Active(anon):   %10d kB
Inactive(anon): %10d kB
Active(file):   %10d kB
Inactive(file): %10d kB
Unevictable:    %10d kB
Mlocked:        %10d kB
SwapTotal:      %10d kB
SwapFree:       %10d kB
Dirty:          %10d kB
Writeback:      %10d kB
AnonPages:      %10d kB
Mapped:         %10d kB
Shmem:          %10d kB
Slab:           %10d kB
SReclaimable:   %10d kB
SUnreclaim:     %10d kB
KernelStack:    %10d kB
PageTables:     %10d kB
NFS_Unstable:   %10d kB
Bounce:         %10d kB
WritebackTmp:   %10d kB
CommitLimit:    %10d kB
Committed_AS:   %10d kB
VmallocTotal:   %10d kB
VmallocUsed:    %10d kB
VmallocChunk:   %10d kB
HardwareCorrupted: %10d kB
AnonHugePages:  %10d kB
HugePages_Total:    %d
HugePages_Free:     %d
HugePages_Rsvd:     %d
HugePages_Surp:     %d
Hugepagesize:      %d kB
DirectMap4k:    %10d kB
DirectMap2M:    %10d kB
DirectMap1G:    %10d kB
`,
		totalKb, freeKb, availKb, buffersKb, cachedKb,
		rand.Intn(1000), availKb-rand.Intn(100000), freeKb+rand.Intn(50000),
		rand.Intn(500000), rand.Intn(500000), rand.Intn(500000),
		rand.Intn(500000), rand.Intn(10000), rand.Intn(10000),
		swapTotalKb, swapFreeKb,
		rand.Intn(50000), rand.Intn(1000), totalKb-availKb-rand.Intn(100000),
		rand.Intn(300000), rand.Intn(100000), rand.Intn(200000),
		rand.Intn(100000), rand.Intn(100000), rand.Intn(10000),
		rand.Intn(10000), rand.Intn(1000), rand.Intn(1000),
		rand.Intn(1000), totalKb, availKb,
		33554432, rand.Intn(100000), 33550336,
		rand.Intn(1000), rand.Intn(50000),
		rand.Intn(200), rand.Intn(100), rand.Intn(100), rand.Intn(10),
		2048, rand.Intn(50000), rand.Intn(500000), rand.Intn(1048576))

	os.WriteFile(path, []byte(data), 0644)
}

func (fe *FakeMemInfoEngine) WriteFakeSlabInfo(path string) {
	data := `slabinfo - version: 2.1
# name            <active_objs> <num_objs> <objsize> <objperslab> <pagesperslab> : tunables <limit> <batchcount> <sharedfactor> : slabdata <active_slabs> <num_slabs> <sharedavail>
ext4_inode_cache    50000    60000    1024    16    4 : tunables    0    0    0 : slabdata   4000   4000    0
dentry              200000   250000   256    32    2 : tunables    0    0    0 : slabdata   8000   8000    0
buffer_head         30000    40000    104    39    1 : tunables    0    0    0 : slabdata   1024   1024    0
vm_area_struct      15000    20000    200    20    1 : tunables    0    0    0 : slabdata   1000   1000    0
mm_struct           5000     6000     1152    14    4 : tunables    0    0    0 : slabdata   500    500    0
task_struct         5000     6000     3520    9     8 : tunables    0    0    0 : slabdata   600    600    0
`
	os.WriteFile(path, []byte(data), 0644)
}

func (fe *FakeMemInfoEngine) GetStats() map[string]interface{} {
	fe.mu.RLock()
	defer fe.mu.RUnlock()
	return map[string]interface{}{
		"running":       fe.running,
		"mem_total_mb":  fe.memTotal,
		"mem_avail_mb":  fe.memAvail,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
