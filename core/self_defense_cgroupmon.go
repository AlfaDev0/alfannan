package core

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

type CGroupMonEngine struct {
	mu            sync.RWMutex
	running       bool
	stopCh        chan struct{}
	cgroupV1      bool
	cgroupV2      bool
	controllers   []string
	changes       int64
	alerts        int64
	lastChange    time.Time
}

var GlobalCGroupMon *CGroupMonEngine

func InitCGroupMonEngine() *CGroupMonEngine {
	c := &CGroupMonEngine{stopCh: make(chan struct{})}
	GlobalCGroupMon = c
	return c
}

func (ce *CGroupMonEngine) Start() {
	ce.mu.Lock()
	defer ce.mu.Unlock()
	if ce.running {
		return
	}
	ce.running = true
	ce.detect()
	go ce.loop()
}

func (ce *CGroupMonEngine) loop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ce.stopCh:
			return
		case <-ticker.C:
			ce.detect()
			ce.checkProcCGroup()
		}
	}
}

func (ce *CGroupMonEngine) detect() {
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err == nil {
		ce.mu.Lock()
		ce.cgroupV2 = true
		ce.cgroupV1 = false
		ce.mu.Unlock()

		data, _ := os.ReadFile("/sys/fs/cgroup/cgroup.controllers")
		ce.mu.Lock()
		ce.controllers = strings.Fields(string(data))
		ce.mu.Unlock()
		return
	}

	if _, err := os.Stat("/sys/fs/cgroup/unified"); err == nil {
		ce.mu.Lock()
		ce.cgroupV1 = true
		ce.cgroupV2 = false
		ce.mu.Unlock()

		entries, _ := os.ReadDir("/sys/fs/cgroup")
		var ctrls []string
		for _, e := range entries {
			if e.IsDir() && e.Name() != "unified" {
				ctrls = append(ctrls, e.Name())
			}
		}
		ce.mu.Lock()
		ce.controllers = ctrls
		ce.mu.Unlock()
	}
}

func (ce *CGroupMonEngine) checkProcCGroup() {
	data, err := os.ReadFile("/proc/1/cgroup")
	if err != nil {
		return
	}

	content := string(data)

	if strings.Contains(content, "docker") || strings.Contains(content, "kubepods") ||
		strings.Contains(content, "lxc") || strings.Contains(content, "containerd") {
		ce.mu.Lock()
		ce.alerts++
		ce.lastChange = time.Now()
		ce.mu.Unlock()
	}
}

func (ce *CGroupMonEngine) IsContainerized() bool {
	ce.mu.RLock()
	defer ce.mu.RUnlock()

	data, err := os.ReadFile("/proc/1/cgroup")
	if err != nil {
		return false
	}
	return strings.Contains(string(data), "docker") || strings.Contains(string(data), "kubepods")
}

func (ce *CGroupMonEngine) WriteFakeCGroupConfig(dir string) {
	os.MkdirAll(dir, 0755)
	os.WriteFile(dir+"/cgroup.controllers", []byte("cpuset cpu io memory hugetlb pids"), 0644)
	os.WriteFile(dir+"/cgroup.subtree_control", []byte("cpuset cpu io memory pids"), 0644)
	os.WriteFile(dir+("/cgroup.procs"), []byte("1\n2\n3\n"), 0644)

	memDir := dir + "/memory"
	os.MkdirAll(memDir, 0755)
	os.WriteFile(memDir+"/memory.current", []byte("104857600\n"), 0644)
	os.WriteFile(memDir+("/memory.max"), []byte("1073741824\n"), 0644)
	os.WriteFile(memDir+("/memory.swap.current"), []byte("0\n"), 0644)

	cpuDir := dir + "/cpu"
	os.MkdirAll(cpuDir, 0755)
	os.WriteFile(cpuDir+("/cpu.max"), []byte("100000 100000\n"), 0644)
	os.WriteFile(cpuDir+("/cpu.stat"), []byte("usage_usec 123456789\nuser_usec 100000000\nsystem_usec 23456789\n"), 0644)
}

func (ce *CGroupMonEngine) GetStats() map[string]interface{} {
	ce.mu.RLock()
	defer ce.mu.RUnlock()
	return map[string]interface{}{
		"running":      ce.running,
		"cgroup_v1":    ce.cgroupV1,
		"cgroup_v2":    ce.cgroupV2,
		"controllers":  ce.controllers,
		"changes":      ce.changes,
		"alerts":       ce.alerts,
		"last_change":  ce.lastChange,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
