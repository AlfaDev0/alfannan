package core

import (
	"fmt"
	"math/rand"
	"os"
	"sync"
	"time"
)

type FakeProcStatEngine struct {
	mu          sync.RWMutex
	running     bool
	stopCh      chan struct{}
	cpuCores    int
	fakeCores   int
	btime       int64
	alerts      int64
}

var GlobalFakeProcStat *FakeProcStatEngine

func InitFakeProcStatEngine() *FakeProcStatEngine {
	f := &FakeProcStatEngine{stopCh: make(chan struct{})}
	GlobalFakeProcStat = f
	return f
}

func (fe *FakeProcStatEngine) Start() {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	if fe.running {
		return
	}
	fe.running = true
	fe.detectCPU()
}

func (fe *FakeProcStatEngine) detectCPU() {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return
	}

	count := 0
	lines := string(data)
	for _, line := range lines {
		if line == 'c' {
			count++
		}
	}

	fe.mu.Lock()
	fe.cpuCores = count
	fe.fakeCores = count
	fe.mu.Unlock()
}

func (fe *FakeProcStatEngine) SetFakeCores(n int) {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	fe.fakeCores = n
}

func (fe *FakeProcStatEngine) WriteFakeProcStat(path string) {
	fe.mu.RLock()
	cores := fe.fakeCores
	fe.mu.RUnlock()

	btime := time.Now().Unix() - int64(rand.Intn(86400*30))

	data := fmt.Sprintf("cpu  %d %d %d %d %d %d %d %d %d %d\n",
		rand.Intn(9999999), rand.Intn(999999), rand.Intn(9999999),
		rand.Intn(99999999), rand.Intn(999999), rand.Intn(99999),
		rand.Intn(99999), rand.Intn(99999), rand.Intn(99999), rand.Intn(99999))

	for i := 0; i < cores; i++ {
		data += fmt.Sprintf("cpu%d %d %d %d %d %d %d %d %d %d %d\n",
			i,
			rand.Intn(9999999), rand.Intn(999999), rand.Intn(9999999),
			rand.Intn(99999999), rand.Intn(999999), rand.Intn(99999),
			rand.Intn(99999), rand.Intn(99999), rand.Intn(99999), rand.Intn(99999))
	}

	data += fmt.Sprintf("intr %d %d %d %d %d %d %d %d %d %d\n",
		rand.Intn(99999999), rand.Intn(99999), rand.Intn(99999),
		rand.Intn(99999), rand.Intn(99999), rand.Intn(99999),
		rand.Intn(99999), rand.Intn(99999), rand.Intn(99999), rand.Intn(99999))
	data += fmt.Sprintf("ctxt %d\n", rand.Intn(999999999))
	data += fmt.Sprintf("btime %d\n", btime)
	data += fmt.Sprintf("processes %d\n", 1000+rand.Intn(99999))
	data += fmt.Sprintf("procs_running %d\n", 1+rand.Intn(8))
	data += fmt.Sprintf("procs_blocked %d\n", rand.Intn(3))

	os.WriteFile(path, []byte(data), 0644)
}

func (fe *FakeProcStatEngine) WriteFakeLoadAvg(path string) {
	load := fmt.Sprintf("%.2f %.2f %.2f %d/%d %d\n",
		float64(rand.Intn(100))/10.0,
		float64(rand.Intn(100))/10.0,
		float64(rand.Intn(100))/10.0,
		1+rand.Intn(100), 100+rand.Intn(9999), rand.Intn(999999))
	os.WriteFile(path, []byte(load), 0644)
}

func (fe *FakeProcStatEngine) WriteFakeUptime(path string) {
	uptime := fmt.Sprintf("%.2f %.2f\n",
		float64(86400+rand.Intn(86400*30)),
		float64(rand.Intn(99999))/10.0)
	os.WriteFile(path, []byte(uptime), 0644)
}

func (fe *FakeProcStatEngine) GetStats() map[string]interface{} {
	fe.mu.RLock()
	defer fe.mu.RUnlock()
	return map[string]interface{}{
		"running":    fe.running,
		"cpu_cores":  fe.cpuCores,
		"fake_cores": fe.fakeCores,
		"alerts":     fe.alerts,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
