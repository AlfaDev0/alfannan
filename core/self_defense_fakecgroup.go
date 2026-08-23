package core

import (
	"fmt"
	"math/rand"
	"os"
	"sync"
)

type FakeCGroupEngine struct {
	mu       sync.RWMutex
	running  bool
	stopCh   chan struct{}
}

var GlobalFakeCGroup *FakeCGroupEngine

func InitFakeCGroupEngine() *FakeCGroupEngine {
	f := &FakeCGroupEngine{stopCh: make(chan struct{})}
	GlobalFakeCGroup = f
	return f
}

func (fe *FakeCGroupEngine) Start() {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	if fe.running {
		return
	}
	fe.running = true
}

func (fe *FakeCGroupEngine) WriteFakeCGroup(dir string) {
	os.MkdirAll(dir, 0755)
	os.MkdirAll(dir+"/memory", 0755)
	os.MkdirAll(dir+"/cpu", 0755)
	os.MkdirAll(dir+"/cpuset", 0755)
	os.MkdirAll(dir+"/pids", 0755)
	os.MkdirAll(dir+("/io"), 0755)
	os.MkdirAll(dir+("/blkio"), 0755)
	os.MkdirAll(dir+("/net_prio"), 0755)
	os.MkdirAll(dir+("/hugetlb"), 0755)
	os.MkdirAll(dir+("/rdma"), 0755)
	os.MkdirAll(dir+("/systemd"), 0755)

	memDir := dir + "/memory"
	os.WriteFile(memDir+("/memory.current"), []byte(fmt.Sprintf("%d\n", rand.Intn(999999999))), 0644)
	os.WriteFile(memDir+("/memory.max"), []byte(fmt.Sprintf("%d\n", rand.Intn(999999999))), 0644)
	os.WriteFile(memDir+("/memory.swap.current"), []byte(fmt.Sprintf("%d\n", rand.Intn(999999))), 0644)
	os.WriteFile(memDir+("/memory.low"), []byte(fmt.Sprintf("%d\n", rand.Intn(999999999))), 0644)
	os.WriteFile(memDir+("/memory.high"), []byte(fmt.Sprintf("%d\n", rand.Intn(999999999))), 0644)
	os.WriteFile(memDir+("/memory.min"), []byte(fmt.Sprintf("%d\n", rand.Intn(999999999))), 0644)
	os.WriteFile(memDir+("/memory.oom.group"), []byte("0\n"), 0644)

	cpuDir := dir + "/cpu"
	os.WriteFile(cpuDir+("/cpu.max"), []byte(fmt.Sprintf("%d %d\n", rand.Intn(100000), 100000)), 0644)
	os.WriteFile(cpuDir+("/cpu.weight"), []byte(fmt.Sprintf("%d\n", 1+rand.Intn(10000))), 0644)
	os.WriteFile(cpuDir+("/cpu.weight.nice"), []byte(fmt.Sprintf("%d\n", rand.Intn(39))), 0644)
	os.WriteFile(cpuDir+("/cpu.stat"), []byte(fmt.Sprintf("usage_usec %d\nuser_usec %d\nsystem_usec %d\n",
		rand.Intn(99999999), rand.Intn(99999999), rand.Intn(99999999))), 0644)

	cpusetDir := dir + "/cpuset"
	os.WriteFile(cpusetDir+("/cpuset.cpus"), []byte("0-3\n"), 0644)
	os.WriteFile(cpusetDir+("/cpuset.mems"), []byte("0\n"), 0644)
	os.WriteFile(cpusetDir+("/cpuset.cpu_exclusive"), []byte("0\n"), 0644)

	pidsDir := dir + "/pids"
	os.WriteFile(pidsDir+("/pids.current"), []byte(fmt.Sprintf("%d\n", rand.Intn(1000))), 0644)
	os.WriteFile(pidsDir+("/pids.max"), []byte("max\n"), 0644)

	ioDir := dir + "/io"
	os.WriteFile(ioDir+("/io.stat"), []byte(fmt.Sprintf("8:0 rbytes=%d wbytes=%d rios=%d wios=%d\n",
		rand.Intn(99999999), rand.Intn(99999999), rand.Intn(99999), rand.Intn(99999))), 0644)
	os.WriteFile(ioDir+("/io.max"), []byte("8:0 rbps=1048576 wbps=1048576 riops=1000 wiops=1000\n"), 0644)

	os.WriteFile(dir+("cgroup.procs"), []byte(fmt.Sprintf("%d\n%d\n%d\n", 1, rand.Intn(9999), rand.Intn(9999))), 0644)
	os.WriteFile(dir+("/cgroup.controllers"), []byte("cpuset cpu io memory hugetlb pids rdma\n"), 0644)
	os.WriteFile(dir+("/cgroup.subtree_control"), []byte("cpuset cpu io memory pids\n"), 0644)
}

func (fe *FakeCGroupEngine) WriteFakeProcCGroup(path string) {
	content := fmt.Sprintf("0::/system.slice/alfannan-%d.service\n", rand.Intn(9999))
	content += "1:name=systemd:/system.slice/alfannan.service\n"
	content += "2:memory:/system.slice/alfannan.service\n"
	content += "3:cpu,cpuacct:/system.slice/alfannan.service\n"
	os.WriteFile(path, []byte(content), 0644)
}

func (fe *FakeCGroupEngine) GetStats() map[string]interface{} {
	fe.mu.RLock()
	defer fe.mu.RUnlock()
	return map[string]interface{}{
		"running": fe.running,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
