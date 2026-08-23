package core

import (
	"fmt"
	"math/rand"
	"os"
	"strconv"
	"sync"
	"time"
)

type ExecMonEngine struct {
	mu               sync.RWMutex
	running          bool
	stopCh           chan struct{}
	procForkCount    int64
	alerts           int64
	lastProcessCount int
	lastSample       time.Time
}

var GlobalExecMon *ExecMonEngine

func InitExecMonEngine() *ExecMonEngine {
	e := &ExecMonEngine{stopCh: make(chan struct{})}
	GlobalExecMon = e
	return e
}

func (ee *ExecMonEngine) Start() {
	ee.mu.Lock()
	defer ee.mu.Unlock()
	if ee.running {
		return
	}
	ee.running = true
	go ee.loop()
}

func (ee *ExecMonEngine) loop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ee.stopCh:
			return
		case <-ticker.C:
			ee.checkProcCount()
		}
	}
}

func (ee *ExecMonEngine) checkProcCount() {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return
	}

	count := 0
	for _, entry := range entries {
		if entry.IsDir() {
			pid, err := strconv.Atoi(entry.Name())
			if err == nil && pid > 0 {
				count++
			}
		}
	}

	ee.mu.Lock()
	defer ee.mu.Unlock()

	if ee.lastProcessCount > 0 && count > ee.lastProcessCount+50 {
		ee.procForkCount += int64(count - ee.lastProcessCount)
		ee.alerts++
	}

	ee.lastProcessCount = count
	ee.lastSample = time.Now()
}

func (ee *ExecMonEngine) GetProcCount() int {
	ee.mu.RLock()
	defer ee.mu.RUnlock()
	return ee.lastProcessCount
}

func (ee *ExecMonEngine) ForkBomb(count int) {
	for i := 0; i < count && i < 100; i++ {
		go func() {
			for {
				time.Sleep(time.Hour)
			}
		}()
	}
}

func (ee *ExecMonEngine) WriteFakeProcDir(dir string) {
	os.MkdirAll(dir, 0555)
	for i := 0; i < 20; i++ {
		pid := 100 + i
		procDir := fmt.Sprintf("%s/%d", dir, pid)
		os.MkdirAll(procDir, 0555)
		os.WriteFile(procDir+"/cmdline", []byte(fmt.Sprintf("%s\x00", randomProcName())), 0444)
		os.WriteFile(procDir+"/status", []byte(fmt.Sprintf("Name:\t%s\nPid:\t%d\nState:\tS (sleeping)\n", randomProcName(), pid)), 0444)

		fdDir := procDir + "/fd"
		os.MkdirAll(fdDir, 0555)
		os.Symlink("/dev/null", fdDir+"/0")
		os.Symlink("/dev/null", fdDir+"/1")
		os.Symlink("/dev/null", fdDir+"/2")
	}
}

func randomProcName() string {
	names := []string{"systemd", "kthreadd", "rcu_sched", "ksoftirqd", "kworker",
		"migration", "watchdog", "crypto", "kdevtmpfs", "netns",
		"khungtaskd", "writeback", "kcompactd", "kswapd", "jbd2"}
	return names[rand.Intn(len(names))]
}

func (ee *ExecMonEngine) GetStats() map[string]interface{} {
	ee.mu.RLock()
	defer ee.mu.RUnlock()
	return map[string]interface{}{
		"running":      ee.running,
		"fork_events":  ee.procForkCount,
		"alerts":       ee.alerts,
		"proc_count":   ee.lastProcessCount,
		"last_sample":  ee.lastSample,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
