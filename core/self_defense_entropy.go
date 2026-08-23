package core

import (
	"fmt"
	"math/rand"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type EntropyEngine struct {
	mu            sync.RWMutex
	running       bool
	stopCh        chan struct{}
	avail         int64
	poolSize      int64
	readOps       int64
	alerts        int64
	lowEntropy    int64
	lastAlert     time.Time
}

var GlobalEntropy *EntropyEngine

func InitEntropyEngine() *EntropyEngine {
	e := &EntropyEngine{stopCh: make(chan struct{})}
	GlobalEntropy = e
	return e
}

func (ee *EntropyEngine) Start() {
	ee.mu.Lock()
	defer ee.mu.Unlock()
	if ee.running {
		return
	}
	ee.running = true
	ee.readEntropy()
	go ee.loop()
}

func (ee *EntropyEngine) loop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ee.stopCh:
			return
		case <-ticker.C:
			ee.readEntropy()
		}
	}
}

func (ee *EntropyEngine) readEntropy() {
	data, err := os.ReadFile("/proc/sys/kernel/random/entropy_avail")
	if err == nil {
		avail, _ := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
		ee.mu.Lock()
		ee.avail = avail
		if avail < 100 {
			ee.lowEntropy++
			ee.alerts++
			ee.lastAlert = time.Now()
		}
		ee.mu.Unlock()
	}

	data, err = os.ReadFile("/proc/sys/kernel/random/poolsize")
	if err == nil {
		size, _ := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
		ee.mu.Lock()
		ee.poolSize = size
		ee.mu.Unlock()
	}

	_, err = os.ReadFile("/dev/random")
	if err == nil {
		ee.mu.Lock()
		ee.readOps++
		ee.mu.Unlock()
	}
}

func (ee *EntropyEngine) Exhaust() {
	for i := 0; i < 100; i++ {
		buf := make([]byte, 4096)
		os.ReadFile("/dev/random")
		_ = buf
	}
}

func (ee *EntropyEngine) Feed(count int) {
	for i := 0; i < count; i++ {
		val := fmt.Sprintf("%d", rand.Intn(99999999))
		os.WriteFile("/proc/sys/kernel/random/write_wakeup_threshold", []byte(val+"\n"), 0644)
	}
}

func (ee *EntropyEngine) WriteFakeEntropy(path string) {
	data := fmt.Sprintf("entropy_avail: %d\npoolsize: %d\n",
		200+rand.Intn(4000), 4096)
	os.WriteFile(path, []byte(data), 0644)
}

func (ee *EntropyEngine) WriteFakeRandom(path string, size int) {
	data := make([]byte, size)
	for i := range data {
		data[i] = byte(rand.Intn(256))
	}
	os.WriteFile(path, data, 0644)
}

func (ee *EntropyEngine) GetAvailable() int64 {
	ee.mu.RLock()
	defer ee.mu.RUnlock()
	return ee.avail
}

func (ee *EntropyEngine) GetStats() map[string]interface{} {
	ee.mu.RLock()
	defer ee.mu.RUnlock()
	return map[string]interface{}{
		"running":      ee.running,
		"available":    ee.avail,
		"pool_size":    ee.poolSize,
		"read_ops":     ee.readOps,
		"alerts":       ee.alerts,
		"low_entropy":  ee.lowEntropy,
		"last_alert":   ee.lastAlert,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
