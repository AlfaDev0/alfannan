package core

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

type NetlinkMonEngine struct {
	mu            sync.RWMutex
	running       bool
	stopCh        chan struct{}
	sockets       int
	netlinkProcs  []string
	alerts        int64
	lastAlert     time.Time
}

var GlobalNetlinkMon *NetlinkMonEngine

func InitNetlinkMonEngine() *NetlinkMonEngine {
	n := &NetlinkMonEngine{
		stopCh:       make(chan struct{}),
		netlinkProcs: make([]string, 0),
	}
	GlobalNetlinkMon = n
	return n
}

func (ne *NetlinkMonEngine) Start() {
	ne.mu.Lock()
	defer ne.mu.Unlock()
	if ne.running {
		return
	}
	ne.running = true
	go ne.loop()
}

func (ne *NetlinkMonEngine) loop() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ne.stopCh:
			return
		case <-ticker.C:
			ne.checkNetlinks()
		}
	}
}

func (ne *NetlinkMonEngine) checkNetlinks() {
	entries, err := os.ReadDir("/proc/net/netlink")
	if err != nil {
		return
	}

	ne.mu.Lock()
	ne.sockets = len(entries)
	ne.mu.Unlock()

	for _, entry := range entries {
		data, _ := os.ReadFile(fmt.Sprintf("/proc/net/netlink/%s", entry.Name()))
		fields := strings.Fields(string(data))
		if len(fields) > 1 {
			pid := fields[0]
			_ = pid
		}
	}
}

func (ne *NetlinkMonEngine) CheckProcNetlinks() {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return
	}

	tcpdumpProcs := []string{"tcpdump", "tcpflow", "ngrep", "wireshark", "tshark",
		"dumpcap", "ettercap", "snort", "zeek", "bro"}

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}

		pid := entry.Name()
		fdDir := fmt.Sprintf("/proc/%s/fd", pid)
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}

		for _, fd := range fds {
			link, err := os.Readlink(fmt.Sprintf("%s/%s", fdDir, fd.Name()))
			if err != nil {
				continue
			}
			if strings.Contains(link, "netlink") {
				cmdline, _ := os.ReadFile(fmt.Sprintf("/proc/%s/cmdline", pid))
				cmd := string(cmdline)
				for _, tool := range tcpdumpProcs {
					if strings.Contains(strings.ToLower(cmd), tool) {
						ne.mu.Lock()
						ne.netlinkProcs = append(ne.netlinkProcs, fmt.Sprintf("%s(%s)", pid, tool))
						ne.alerts++
						ne.lastAlert = time.Now()
						ne.mu.Unlock()
						return
					}
				}
			}
		}
	}
}

func (ne *NetlinkMonEngine) GetNetlinkCount() int {
	entries, _ := os.ReadDir("/proc/net/netlink")
	return len(entries)
}

func (ne *NetlinkMonEngine) GetStats() map[string]interface{} {
	ne.mu.RLock()
	defer ne.mu.RUnlock()
	return map[string]interface{}{
		"running":        ne.running,
		"sockets":        ne.sockets,
		"netlink_procs":  ne.netlinkProcs,
		"alerts":         ne.alerts,
		"last_alert":     ne.lastAlert,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
