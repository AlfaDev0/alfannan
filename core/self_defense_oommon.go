package core

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

type OOMMonEngine struct {
	mu             sync.RWMutex
	running        bool
	stopCh         chan struct{}
	oomCount       int64
	alerts         int64
	lastOOM        time.Time
	lastKmsgSize   int64
}

var GlobalOOMMon *OOMMonEngine

func InitOOMMonEngine() *OOMMonEngine {
	o := &OOMMonEngine{stopCh: make(chan struct{})}
	GlobalOOMMon = o
	return o
}

func (oe *OOMMonEngine) Start() {
	oe.mu.Lock()
	defer oe.mu.Unlock()
	if oe.running {
		return
	}
	oe.running = true
	go oe.loop()
}

func (oe *OOMMonEngine) loop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-oe.stopCh:
			return
		case <-ticker.C:
			oe.checkOOM()
		}
	}
}

func (oe *OOMMonEngine) checkOOM() {
	data, err := os.ReadFile("/var/log/kern.log")
	if err != nil {
		return
	}

	lines := strings.Split(string(data), "\n")
	for _, line := range lines {
		if strings.Contains(line, "Out of memory") || strings.Contains(line, "oom_killer") ||
			strings.Contains(line, "Killed process") {
			oe.mu.Lock()
			oe.oomCount++
			oe.alerts++
			oe.lastOOM = time.Now()
			oe.mu.Unlock()
			break
		}
	}
}

func (oe *OOMMonEngine) ReadOOMScore(pid int) string {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/oom_score", pid))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func (oe *OOMMonEngine) SetOOMScore(pid, score int) {
	path := fmt.Sprintf("/proc/%d/oom_score_adj", pid)
	os.WriteFile(path, []byte(fmt.Sprintf("%d\n", score)), 0644)
}

func (oe *OOMMonEngine) ProtectProcess(pid int) {
	oe.SetOOMScore(pid, -1000)
}

func (oe *OOMMonEngine) WriteFakeOOMLog(path string) {
	entries := []string{
		fmt.Sprintf("Jun %d %02d:%02d:%%02d host kernel: [%d] Out of memory: Killed process %d (chrome) total-vm:%dkB, anon-rss:%dkB, file-rss:%dkB, shmem-rss:%dkB",
			time.Now().Day(), time.Now().Hour(), rand.Intn(59), rand.Intn(999999), 1000+rand.Intn(50000), 1000000+rand.Intn(999999), 500000+rand.Intn(99999), rand.Intn(99999), rand.Intn(99999)),
		fmt.Sprintf("Jun %d %02d:%02d:%02d host kernel: [%d] oom_reaper: reaped process %d (%s), now anon-rss:%dkB",
			time.Now().Day(), time.Now().Hour(), rand.Intn(59), rand.Intn(59), rand.Intn(999999), 1000+rand.Intn(50000), "firefox", rand.Intn(99999)),
	}

	data := ""
	for _, entry := range entries {
		data += entry + "\n"
	}
	os.WriteFile(path, []byte(data), 0644)
}

func (oe *OOMMonEngine) GetStats() map[string]interface{} {
	oe.mu.RLock()
	defer oe.mu.RUnlock()
	return map[string]interface{}{
		"running":  oe.running,
		"oom_count": oe.oomCount,
		"alerts":   oe.alerts,
		"last_oom": oe.lastOOM,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
