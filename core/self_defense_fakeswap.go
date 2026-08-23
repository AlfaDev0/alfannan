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

type FakeSwapEngine struct {
	mu          sync.RWMutex
	running     bool
	stopCh      chan struct{}
	totalSwap   int64
	freeSwap    int64
	swapIn      int64
	swapOut     int64
	changes     int64
	alerts      int64
}

var GlobalFakeSwap *FakeSwapEngine

func InitFakeSwapEngine() *FakeSwapEngine {
	f := &FakeSwapEngine{stopCh: make(chan struct{})}
	GlobalFakeSwap = f
	return f
}

func (fe *FakeSwapEngine) Start() {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	if fe.running {
		return
	}
	fe.running = true
	fe.readMemInfo()
	go fe.loop()
}

func (fe *FakeSwapEngine) loop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-fe.stopCh:
			return
		case <-ticker.C:
			fe.readMemInfo()
		}
	}
}

func (fe *FakeSwapEngine) readMemInfo() {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return
	}

	lines := strings.Split(string(data), "\n")
	var total, free, si, so int64

	for _, line := range lines {
		if strings.HasPrefix(line, "SwapTotal:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				total, _ = strconv.ParseInt(fields[1], 10, 64)
			}
		}
		if strings.HasPrefix(line, "SwapFree:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				free, _ = strconv.ParseInt(fields[1], 10, 64)
			}
		}
	}

	data, err = os.ReadFile("/proc/vmstat")
	if err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			if fields[0] == "pswpin" {
				si, _ = strconv.ParseInt(fields[1], 10, 64)
			}
			if fields[0] == "pswpout" {
				so, _ = strconv.ParseInt(fields[1], 10, 64)
			}
		}
	}

	fe.mu.Lock()
	defer fe.mu.Unlock()

	if fe.totalSwap != 0 && total != fe.totalSwap {
		fe.changes++
		fe.alerts++
	}
	if fe.swapIn != 0 && si-fe.swapIn > 1000 {
		fe.alerts++
	}

	fe.totalSwap = total
	fe.freeSwap = free
	fe.swapIn = si
	fe.swapOut = so
}

func (fe *FakeSwapEngine) WriteFakeSwapFile(path string, mb int) {
	data := make([]byte, mb*1024*1024)
	for i := range data {
		data[i] = byte(rand.Intn(256))
	}
	os.WriteFile(path, data, 0600)
}

func (fe *FakeSwapEngine) DisableSwap() {
	data, _ := os.ReadFile("/proc/swaps")
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && strings.HasPrefix(fields[0], "/") {
			os.Remove(fields[0])
		}
	}
	os.Truncate("/proc/swaps", 0)
}

func (fe *FakeSwapEngine) GetStats() map[string]interface{} {
	fe.mu.RLock()
	defer fe.mu.RUnlock()
	return map[string]interface{}{
		"running":   fe.running,
		"swap_mb":   fe.totalSwap / 1024,
		"free_mb":   fe.freeSwap / 1024,
		"swap_in":   fe.swapIn,
		"swap_out":  fe.swapOut,
		"changes":   fe.changes,
		"alerts":    fe.alerts,
	}
}

var _ = fmt.Sprintf
