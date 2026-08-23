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

type IOStatEngine struct {
	mu          sync.RWMutex
	running     bool
	stopCh      chan struct{}
	readKb      int64
	writeKb     int64
	iops        int64
	alerts      int64
	lastSample  time.Time
}

var GlobalIOStat *IOStatEngine

func InitIOStatEngine() *IOStatEngine {
	i := &IOStatEngine{stopCh: make(chan struct{})}
	GlobalIOStat = i
	return i
}

func (ie *IOStatEngine) Start() {
	ie.mu.Lock()
	defer ie.mu.Unlock()
	if ie.running {
		return
	}
	ie.running = true
	go ie.loop()
}

func (ie *IOStatEngine) loop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ie.stopCh:
			return
		case <-ticker.C:
			ie.readStats()
		}
	}
}

func (ie *IOStatEngine) readStats() {
	data, err := os.ReadFile("/proc/diskstats")
	if err != nil {
		return
	}

	var totalRead, totalWrite int64
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		device := fields[2]
		if !strings.HasPrefix(device, "sd") && !strings.HasPrefix(device, "nvme") {
			continue
		}

		rsec, _ := strconv.ParseInt(fields[5], 10, 64)
		wsec, _ := strconv.ParseInt(fields[9], 10, 64)
		totalRead += rsec
		totalWrite += wsec
	}

	ie.mu.Lock()
	defer ie.mu.Unlock()

	readDelta := (totalRead - ie.readKb) / 2
	writeDelta := (totalWrite - ie.writeKb) / 2

	if readDelta > 1024*1024 {
		ie.alerts++
	}
	if writeDelta > 1024*512 {
		ie.alerts++
	}

	ie.readKb = totalRead
	ie.writeKb = totalWrite
	ie.iops = readDelta + writeDelta
	ie.lastSample = time.Now()
}

func (ie *IOStatEngine) WriteFakeDiskStats(path string) {
	data := `   8       0 sda 512000 256000 20480000 500000 256000 128000 10240000 250000 0 300000 500000 0 0 0 0
   8       1 sda1 256000 128000 10240000 250000 128000 64000 5120000 125000 0 150000 250000 0 0 0 0
   8      16 sdb 128000 64000 5120000 125000 64000 32000 2560000 62500 0 75000 125000 0 0 0 0
   8      32 sdc 64000 32000 2560000 62500 32000 16000 1280000 31250 0 37500 62500 0 0 0 0
`
	os.WriteFile(path, []byte(data), 0644)
}

func (ie *IOStatEngine) GetStats() map[string]interface{} {
	ie.mu.RLock()
	defer ie.mu.RUnlock()
	return map[string]interface{}{
		"running":    ie.running,
		"read_kb":    ie.readKb,
		"write_kb":   ie.writeKb,
		"iops":       ie.iops,
		"alerts":     ie.alerts,
		"last_sample": ie.lastSample,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
