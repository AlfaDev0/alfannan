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

type DiskMonEngine struct {
	mu             sync.RWMutex
	running        bool
	stopCh         chan struct{}
	readBytes      int64
	writeBytes     int64
	readOps        int64
	writeOps       int64
	iops           int64
	alerts         int64
	lastRead       int64
	lastWrite      int64
	snapshotTime   time.Time
}

var GlobalDiskMon *DiskMonEngine

func InitDiskMonEngine() *DiskMonEngine {
	d := &DiskMonEngine{stopCh: make(chan struct{})}
	GlobalDiskMon = d
	return d
}

func (de *DiskMonEngine) Start() {
	de.mu.Lock()
	defer de.mu.Unlock()
	if de.running {
		return
	}
	de.running = true
	de.snapshotIO()
	go de.loop()
}

func (de *DiskMonEngine) loop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-de.stopCh:
			return
		case <-ticker.C:
			de.monitorIO()
		}
	}
}

func (de *DiskMonEngine) snapshotIO() {
	data, err := os.ReadFile("/proc/diskstats")
	if err != nil {
		return
	}

	var totalRead, totalWrite, readOps, writeOps int64

	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 14 {
			continue
		}

		device := fields[2]
		if device == "sda" || device == "sdb" || device == "nvme0n1" {
			rio, _ := strconv.ParseInt(fields[3], 10, 64)
			rbytes, _ := strconv.ParseInt(fields[5], 10, 64)
			wio, _ := strconv.ParseInt(fields[7], 10, 64)
			wbytes, _ := strconv.ParseInt(fields[9], 10, 64)

			readOps += rio
			writeOps += wio
			totalRead += rbytes
			totalWrite += wbytes
		}
	}

	de.mu.Lock()
	defer de.mu.Unlock()
	de.readOps = readOps
	de.writeOps = writeOps
	de.readBytes = totalRead
	de.writeBytes = totalWrite
	de.snapshotTime = time.Now()
}

func (de *DiskMonEngine) monitorIO() {
	data, err := os.ReadFile("/proc/diskstats")
	if err != nil {
		return
	}

	var totalRead, totalWrite, readOps, writeOps int64

	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 14 {
			continue
		}

		device := fields[2]
		if device == "sda" || device == "sdb" || device == "nvme0n1" {
			rio, _ := strconv.ParseInt(fields[3], 10, 64)
			rbytes, _ := strconv.ParseInt(fields[5], 10, 64)
			wio, _ := strconv.ParseInt(fields[7], 10, 64)
			wbytes, _ := strconv.ParseInt(fields[9], 10, 64)

			readOps += rio
			writeOps += wio
			totalRead += rbytes
			totalWrite += wbytes
		}
	}

	de.mu.Lock()
	defer de.mu.Unlock()

	readDelta := totalRead - de.readBytes
	writeDelta := totalWrite - de.writeBytes

	de.iops = (readOps - de.readOps) + (writeOps - de.writeOps)
	de.readOps = readOps
	de.writeOps = writeOps
	de.readBytes = totalRead
	de.writeBytes = totalWrite

	if readDelta > 1024*1024*100 {
		de.alerts++
		de.lastRead = totalRead
	}

	if writeDelta > 1024*1024*50 {
		de.alerts++
		de.lastWrite = totalWrite
	}

	de.snapshotTime = time.Now()
}

func (de *DiskMonEngine) WriteFakeDiskActivity(path string) {
	data := `   8       0 sda 10000 5000 2048000 25000 8000 3000 1024000 15000 0 15000 25000 0 0 0 0
   8       1 sda1 8000 4000 1048000 20000 6000 2000 512000 10000 0 10000 20000 0 0 0 0
   8      16 sdb 5000 2000 512000 10000 4000 1000 256000 5000 0 5000 10000 0 0 0 0
`
	os.WriteFile(path, []byte(data), 0644)
}

func (de *DiskMonEngine) GetStats() map[string]interface{} {
	de.mu.RLock()
	defer de.mu.RUnlock()
	return map[string]interface{}{
		"running":    de.running,
		"read_mb":    de.readBytes / (1024 * 1024),
		"write_mb":   de.writeBytes / (1024 * 1024),
		"iops":       de.iops,
		"alerts":     de.alerts,
		"read_ops":   de.readOps,
		"write_ops":  de.writeOps,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
