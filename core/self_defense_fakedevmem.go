package core

import (
	"fmt"
	"math/rand"
	"os"
	"sync"
	"time"
)

type FakeDevMemEngine struct {
	mu          sync.RWMutex
	running     bool
	stopCh      chan struct{}
	devMemPath  string
	devPortPath string
	devIOMemPath string
	alerts      int64
}

var GlobalFakeDevMem *FakeDevMemEngine

func InitFakeDevMemEngine() *FakeDevMemEngine {
	f := &FakeDevMemEngine{stopCh: make(chan struct{})}
	GlobalFakeDevMem = f
	return f
}

func (fe *FakeDevMemEngine) Start() {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	if fe.running {
		return
	}
	fe.running = true
	fe.detect()
	go fe.loop()
}

func (fe *FakeDevMemEngine) loop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-fe.stopCh:
			return
		case <-ticker.C:
			fe.detect()
		}
	}
}

func (fe *FakeDevMemEngine) detect() {
	fe.mu.Lock()
	defer fe.mu.Unlock()

	if _, err := os.Stat("/dev/mem"); err == nil {
		fe.devMemPath = "/dev/mem"
		fe.alerts++
	}
	if _, err := os.Stat("/dev/port"); err == nil {
		fe.devPortPath = "/dev/port"
		fe.alerts++
	}
	if _, err := os.Stat("/dev/iomem"); err == nil {
		fe.devIOMemPath = "/dev/iomem"
	}
	if _, err := os.Stat("/proc/iomem"); err == nil {
		_ = err
	}
}

func (fe *FakeDevMemEngine) WriteFakeDevMem(dir string) {
	os.MkdirAll(dir+("/dev"), 0755)

	data := make([]byte, 4096)
	for i := range data {
		data[i] = byte(rand.Intn(256))
	}
	os.WriteFile(dir+"/dev/mem", data, 0644)
	os.WriteFile(dir+("/dev/port"), data[:1024], 0644)
	os.WriteFile(dir+("/dev/iomem"), []byte("00000000-000fffff : System RAM\n00100000-07ffffff : System RAM\n"), 0644)

	os.WriteFile(dir+("/proc/iomem"), []byte("00000000-000fffff : Reserved\n00100000-07ffffff : System RAM\n08000000-08ffffff : ACPI Tables\n"), 0644)
}

func (fe *FakeDevMemEngine) GetStats() map[string]interface{} {
	fe.mu.RLock()
	defer fe.mu.RUnlock()
	return map[string]interface{}{
		"running":       fe.running,
		"dev_mem":       fe.devMemPath != "",
		"dev_port":      fe.devPortPath != "",
		"dev_iomem":     fe.devIOMemPath != "",
		"alerts":        fe.alerts,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
