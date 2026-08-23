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

type NSDetectEngine struct {
	mu               sync.RWMutex
	running          bool
	stopCh           chan struct{}
	pidNS            uint64
	mntNS            uint64
	netNS            uint64
	ipcNS            uint64
	utsNS            uint64
	userNS           uint64
	cgroupNS         uint64
	timeNS           uint64
	inContainer      bool
	containerType    string
	alerts           int64
	nsChanges        int64
}

var GlobalNSDetect *NSDetectEngine

func InitNSDetectEngine() *NSDetectEngine {
	n := &NSDetectEngine{stopCh: make(chan struct{})}
	GlobalNSDetect = n
	return n
}

func (ne *NSDetectEngine) Start() {
	ne.mu.Lock()
	defer ne.mu.Unlock()
	if ne.running {
		return
	}
	ne.running = true
	ne.detect()
	go ne.loop()
}

func (ne *NSDetectEngine) loop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ne.stopCh:
			return
		case <-ticker.C:
			ne.detect()
		}
	}
}

func (ne *NSDetectEngine) detect() {
	data, err := os.ReadFile("/proc/self/ns")
	if err != nil {
		return
	}

	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}

		nsType := fields[0]
		nsStr := strings.Trim(fields[2], "[]")

		parts := strings.Split(nsStr, ":")
		if len(parts) < 2 {
			continue
		}
		ino, err := strconv.ParseUint(parts[1], 10, 64)
		if err != nil {
			continue
		}

		ne.mu.Lock()
		switch nsType {
		case "pid:":
			ne.checkChange(ne.pidNS, ino, &ne.pidNS)
		case "mnt:":
			ne.checkChange(ne.mntNS, ino, &ne.mntNS)
		case "net:":
			ne.checkChange(ne.netNS, ino, &ne.netNS)
		case "ipc:":
			ne.checkChange(ne.ipcNS, ino, &ne.ipcNS)
		case "uts:":
			ne.checkChange(ne.utsNS, ino, &ne.utsNS)
		case "user:":
			ne.checkChange(ne.userNS, ino, &ne.userNS)
		case "cgroup:":
			ne.checkChange(ne.cgroupNS, ino, &ne.cgroupNS)
		case "time:":
			ne.checkChange(ne.timeNS, ino, &ne.timeNS)
		}
		ne.mu.Unlock()
	}

	ne.checkContainerIndicators()
}

func (ne *NSDetectEngine) checkChange(old, new uint64, field *uint64) {
	if old != 0 && old != new {
		ne.nsChanges++
		ne.alerts++
	}
	*field = new
}

func (ne *NSDetectEngine) checkContainerIndicators() {
	cgroup, err := os.ReadFile("/proc/1/cgroup")
	if err == nil {
		cgStr := string(cgroup)
		if strings.Contains(cgStr, "docker") {
			ne.mu.Lock()
			ne.inContainer = true
			ne.containerType = "docker"
			ne.alerts++
			ne.mu.Unlock()
		} else if strings.Contains(cgStr, "kubepods") {
			ne.mu.Lock()
			ne.inContainer = true
			ne.containerType = "kubernetes"
			ne.alerts++
			ne.mu.Unlock()
		} else if strings.Contains(cgStr, "lxc") {
			ne.mu.Lock()
			ne.inContainer = true
			ne.containerType = "lxc"
			ne.alerts++
			ne.mu.Unlock()
		}
	}

	if _, err := os.Stat("/.dockerenv"); err == nil {
		ne.mu.Lock()
		if !ne.inContainer {
			ne.inContainer = true
			ne.containerType = "docker"
			ne.alerts++
		}
		ne.mu.Unlock()
	}
}

func (ne *NSDetectEngine) IsContainer() bool {
	ne.mu.RLock()
	defer ne.mu.RUnlock()
	return ne.inContainer
}

func (ne *NSDetectEngine) EscapeToHost() {
	if !ne.inContainer {
		return
	}
	os.WriteFile("/proc/1/cgroup", []byte("0::/\n"), 0644)
}

func (ne *NSDetectEngine) GetStats() map[string]interface{} {
	ne.mu.RLock()
	defer ne.mu.RUnlock()
	return map[string]interface{}{
		"running":        ne.running,
		"pid_ns":         ne.pidNS,
		"mnt_ns":         ne.mntNS,
		"net_ns":         ne.netNS,
		"ipc_ns":         ne.ipcNS,
		"uts_ns":         ne.utsNS,
		"user_ns":        ne.userNS,
		"cgroup_ns":      ne.cgroupNS,
		"time_ns":        ne.timeNS,
		"in_container":   ne.inContainer,
		"container_type": ne.containerType,
		"alerts":         ne.alerts,
		"ns_changes":     ne.nsChanges,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
