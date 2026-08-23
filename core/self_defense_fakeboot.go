package core

import (
	"fmt"
	"math/rand"
	"os"
	"sync"
	"time"
)

type FakeBootEngine struct {
	mu         sync.RWMutex
	running    bool
	stopCh     chan struct{}
	bootID     string
	bootTime   time.Time
	uptime     time.Duration
}

var GlobalFakeBoot *FakeBootEngine

func InitFakeBootEngine() *FakeBootEngine {
	f := &FakeBootEngine{stopCh: make(chan struct{})}
	GlobalFakeBoot = f
	return f
}

func (fe *FakeBootEngine) Start() {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	if fe.running {
		return
	}
	fe.running = true
	fe.readBoot()
}

func (fe *FakeBootEngine) readBoot() {
	data, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err == nil {
		fe.bootID = string(data)
	}

	data, err = os.ReadFile("/proc/stat")
	if err == nil {
	}

	fe.bootTime = time.Now().Add(-24 * time.Hour * time.Duration(rand.Intn(30)))
}

func (fe *FakeBootEngine) SetFakeBootTime(t time.Time) {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	fe.bootTime = t
}

func (fe *FakeBootEngine) WriteFakeBootID(path string) {
	id := fmt.Sprintf("%08x-%04x-%04x-%04x-%012x\n",
		rand.Uint32(), rand.Intn(0xFFFF), rand.Intn(0xFFFF),
		rand.Intn(0xFFFF), rand.Intn(0xFFFFFFFFFFFFFF))
	os.WriteFile(path, []byte(id), 0644)
}

func (fe *FakeBootEngine) WriteFakeBootConfig(dir string) {
	os.MkdirAll(dir, 0755)
	fe.WriteFakeBootID(dir + "/boot_id")
	os.WriteFile(dir+"/diskseq", []byte(fmt.Sprintf("%08x\n", rand.Uint32())), 0644)
	os.WriteFile(dir+("/node_name"), []byte("alfannan\n"), 0644)
}

func (fe *FakeBootEngine) WriteFakeProcVersion(path string) {
	kernels := []string{
		"Linux version 5.15.0-generic (buildd@lcy02) (gcc (Ubuntu 11.4.0) 11.4.0) #1 SMP Ubuntu",
		"Linux version 6.2.0-26-generic (buildd@lcy02) (gcc (Ubuntu 12.3.0) 12.3.0) #1 SMP Ubuntu",
		"Linux version 5.4.0-150-generic (buildd@lcy02) (gcc (Ubuntu 9.4.0) 9.4.0) #1 SMP Ubuntu",
		"Linux version 4.15.0-213-generic (buildd@lcy02) (gcc (Ubuntu 7.5.0) 7.5.0) #1 SMP Ubuntu",
	}
	version := kernels[rand.Intn(len(kernels))]
	os.WriteFile(path, []byte(version+"\n"), 0644)
}

func (fe *FakeBootEngine) GetBootTime() time.Time {
	fe.mu.RLock()
	defer fe.mu.RUnlock()
	return fe.bootTime
}

func (fe *FakeBootEngine) GetStats() map[string]interface{} {
	fe.mu.RLock()
	defer fe.mu.RUnlock()
	return map[string]interface{}{
		"running":   fe.running,
		"boot_id":   fe.bootID,
		"boot_time": fe.bootTime,
		"uptime":    fe.uptime.String(),
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
