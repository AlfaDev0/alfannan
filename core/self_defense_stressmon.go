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

type StressMonEngine struct {
	mu               sync.RWMutex
	running          bool
	stopCh           chan struct{}
	cpuLoad          float64
	memUsed          int64
	memPercent       float64
	load1            float64
	load5            float64
	load15           float64
	samples          int64
	highLoadEvents   int64
	alerts           int64
	lastHighLoad     time.Time
}

var GlobalStressMon *StressMonEngine

func InitStressMonEngine() *StressMonEngine {
	s := &StressMonEngine{stopCh: make(chan struct{})}
	GlobalStressMon = s
	return s
}

func (se *StressMonEngine) Start() {
	se.mu.Lock()
	defer se.mu.Unlock()
	if se.running {
		return
	}
	se.running = true
	go se.loop()
}

func (se *StressMonEngine) loop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-se.stopCh:
			return
		case <-ticker.C:
			se.readStats()
		}
	}
}

func (se *StressMonEngine) readStats() {
	se.readLoad()
	se.readMem()
	se.readCPU()

	se.mu.Lock()
	se.samples++

	if se.load1 > 5.0 || se.cpuLoad > 90.0 {
		se.highLoadEvents++
		se.alerts++
		se.lastHighLoad = time.Now()
	}
	se.mu.Unlock()
}

func (se *StressMonEngine) readLoad() {
	data, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return
	}

	fields := strings.Fields(string(data))
	if len(fields) >= 3 {
		se.mu.Lock()
		fmt.Sscanf(fields[0], "%f", &se.load1)
		fmt.Sscanf(fields[1], "%f", &se.load5)
		fmt.Sscanf(fields[2], "%f", &se.load15)
		se.mu.Unlock()
	}
}

func (se *StressMonEngine) readMem() {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return
	}

	var total, available uint64
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "MemTotal:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				total, _ = strconv.ParseUint(fields[1], 10, 64)
			}
		}
		if strings.HasPrefix(line, "MemAvailable:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				available, _ = strconv.ParseUint(fields[1], 10, 64)
			}
		}
	}

	if total > 0 {
		used := total - available
		se.mu.Lock()
		se.memUsed = int64(used)
		se.memPercent = float64(used) / float64(total) * 100.0
		se.mu.Unlock()
	}
}

func (se *StressMonEngine) readCPU() {
	data1, err := os.ReadFile("/proc/stat")
	if err != nil {
		return
	}

	time.Sleep(500 * time.Millisecond)

	data2, err := os.ReadFile("/proc/stat")
	if err != nil {
		return
	}

	cpu1 := cpuTicks(string(data1))
	cpu2 := cpuTicks(string(data2))

	totalDelta := float64(cpu2.total - cpu1.total)
	if totalDelta > 0 {
		idleDelta := float64(cpu2.idle - cpu1.idle)
		used := (totalDelta - idleDelta) / totalDelta * 100.0

		se.mu.Lock()
		se.cpuLoad = used
		se.mu.Unlock()
	}
}

type cpuStats struct {
	total uint64
	idle  uint64
}

func cpuTicks(data string) cpuStats {
	for _, line := range strings.Split(data, "\n") {
		if strings.HasPrefix(line, "cpu ") {
			fields := strings.Fields(line)
			if len(fields) < 5 {
				continue
			}
			var user, nice, system, idle uint64
			fmt.Sscanf(fields[1], "%d", &user)
			fmt.Sscanf(fields[2], "%d", &nice)
			fmt.Sscanf(fields[3], "%d", &system)
			fmt.Sscanf(fields[4], "%d", &idle)
			return cpuStats{
				total: user + nice + system + idle,
				idle:  idle,
			}
		}
	}
	return cpuStats{}
}

func (se *StressMonEngine) IsUnderStress() bool {
	se.mu.RLock()
	defer se.mu.RUnlock()
	return se.load1 > 5.0 || se.cpuLoad > 90.0
}

func (se *StressMonEngine) GetStats() map[string]interface{} {
	se.mu.RLock()
	defer se.mu.RUnlock()
	return map[string]interface{}{
		"running":         se.running,
		"cpu_load":        se.cpuLoad,
		"mem_percent":     se.memPercent,
		"load_1":          se.load1,
		"load_5":          se.load5,
		"load_15":         se.load15,
		"samples":         se.samples,
		"high_load_events": se.highLoadEvents,
		"alerts":          se.alerts,
		"last_high_load":  se.lastHighLoad,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
