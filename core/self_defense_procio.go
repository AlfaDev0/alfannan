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

type ProcIOEngine struct {
	mu           sync.RWMutex
	running      bool
	stopCh       chan struct{}
	totalRead    int64
	totalWrite   int64
	highIOpids   []int
	alerts       int64
	lastAlert    time.Time
}

var GlobalProcIO *ProcIOEngine

func InitProcIOEngine() *ProcIOEngine {
	p := &ProcIOEngine{
		stopCh:     make(chan struct{}),
		highIOpids: make([]int, 0),
	}
	GlobalProcIO = p
	return p
}

func (pe *ProcIOEngine) Start() {
	pe.mu.Lock()
	defer pe.mu.Unlock()
	if pe.running {
		return
	}
	pe.running = true
	go pe.loop()
}

func (pe *ProcIOEngine) loop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-pe.stopCh:
			return
		case <-ticker.C:
			pe.checkIO()
		}
	}
}

func (pe *ProcIOEngine) checkIO() {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return
	}

	var highIO []int
	var totalR, totalW int64

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}

		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid == 0 {
			continue
		}

		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/io", pid))
		if err != nil {
			continue
		}

		var rchar, wchar int64
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "read_bytes:") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					rchar, _ = strconv.ParseInt(fields[1], 10, 64)
				}
			}
			if strings.HasPrefix(line, "write_bytes:") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					wchar, _ = strconv.ParseInt(fields[1], 10, 64)
				}
			}
		}

		totalR += rchar
		totalW += wchar

		if rchar > 1024*1024*100 || wchar > 1024*1024*100 {
			highIO = append(highIO, pid)
		}
	}

	pe.mu.Lock()
	defer pe.mu.Unlock()

	readDelta := totalR - pe.totalRead
	writeDelta := totalW - pe.totalWrite

	if readDelta > 1024*1024*500 || writeDelta > 1024*1024*200 {
		pe.alerts++
		pe.lastAlert = time.Now()
	}

	pe.totalRead = totalR
	pe.totalWrite = totalW
	pe.highIOpids = highIO
}

func (pe *ProcIOEngine) GetHighIOPIDs() []int {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	pids := make([]int, len(pe.highIOpids))
	copy(pids, pe.highIOpids)
	return pids
}

func (pe *ProcIOEngine) WriteFakeProcIO(pid int, path string) {
	data := fmt.Sprintf("rchar: %d\nwchar: %d\nread_bytes: %d\nwrite_bytes: %d\ncancelled_write_bytes: 0\n",
		1000000+rand.Intn(999999000),
		1000000+rand.Intn(999999000),
		1000000+rand.Intn(999999000),
		1000000+rand.Intn(999999000))
	os.WriteFile(path, []byte(data), 0644)
}

func (pe *ProcIOEngine) GetStats() map[string]interface{} {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	return map[string]interface{}{
		"running":    pe.running,
		"read_bytes": pe.totalRead,
		"write_bytes": pe.totalWrite,
		"high_io":    len(pe.highIOpids),
		"alerts":     pe.alerts,
		"last_alert": pe.lastAlert,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
