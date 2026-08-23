package core

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

type CGroupV2Engine struct {
	mu            sync.RWMutex
	running       bool
	stopCh        chan struct{}
	cgroupPath    string
	cgroupVersion int
	controllers   []string
	alerts        int64
}

var GlobalCGroupV2 *CGroupV2Engine

func InitCGroupV2Engine() *CGroupV2Engine {
	c := &CGroupV2Engine{stopCh: make(chan struct{})}
	GlobalCGroupV2 = c
	return c
}

func (ce *CGroupV2Engine) Start() {
	ce.mu.Lock()
	defer ce.mu.Unlock()
	if ce.running {
		return
	}
	ce.running = true
	ce.detect()
	go ce.loop()
}

func (ce *CGroupV2Engine) loop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ce.stopCh:
			return
		case <-ticker.C:
			ce.detect()
		}
	}
}

func (ce *CGroupV2Engine) detect() {
	ce.mu.Lock()
	defer ce.mu.Unlock()

	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err == nil {
		ce.cgroupVersion = 2
		ce.cgroupPath = "/sys/fs/cgroup"

		data, err := os.ReadFile("/sys/fs/cgroup/cgroup.controllers")
		if err == nil {
			ce.controllers = strings.Fields(string(data))
		}
	} else if _, err := os.Stat("/sys/fs/cgroup/systemd"); err == nil {
		ce.cgroupVersion = 1
		ce.cgroupPath = "/sys/fs/cgroup"
	} else {
		ce.cgroupVersion = 0
	}

	if ce.cgroupVersion == 2 {
		data, err := os.ReadFile("/sys/fs/cgroup/memory.current")
		if err == nil {
			_ = data
		}
	}
}

func (ce *CGroupV2Engine) WriteFakeCGroupV2(dir string) {
	os.MkdirAll(dir+("/cgroup"), 0755)

	os.WriteFile(dir+("/cgroup/cgroup.controllers"), []byte("cpuset cpu io memory hugetlb pids rdma misc\n"), 0644)
	os.WriteFile(dir+("/cgroup/cgroup.procs"), []byte("1\n"), 0644)
	os.WriteFile(dir+("/cgroup/memory.current"), []byte("4294967296\n"), 0644)
	os.WriteFile(dir+("/cgroup/memory.max"), []byte("8589934592\n"), 0644)
	os.WriteFile(dir+("/cgroup/cpu.max"), []byte("100000 100000\n"), 0644)
	os.WriteFile(dir+("/cgroup/pids.current"), []byte("42\n"), 0644)
	os.WriteFile(dir+("/cgroup/pids.max"), []byte("max\n"), 0644)
}

func (ce *CGroupV2Engine) GetStats() map[string]interface{} {
	ce.mu.RLock()
	defer ce.mu.RUnlock()
	return map[string]interface{}{
		"running":        ce.running,
		"cgroup_version": ce.cgroupVersion,
		"cgroup_path":    ce.cgroupPath,
		"controllers":    len(ce.controllers),
		"alerts":         ce.alerts,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
