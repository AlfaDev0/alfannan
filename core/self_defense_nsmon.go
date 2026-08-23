package core

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

type NamespaceMonEngine struct {
	mu            sync.RWMutex
	running       bool
	stopCh        chan struct{}
	namespaces    []string
	nsChanges     int64
	alerts        int64
	lastAlert     time.Time
}

var GlobalNamespaceMon *NamespaceMonEngine

func InitNamespaceMonEngine() *NamespaceMonEngine {
	n := &NamespaceMonEngine{stopCh: make(chan struct{})}
	GlobalNamespaceMon = n
	return n
}

func (ne *NamespaceMonEngine) Start() {
	ne.mu.Lock()
	defer ne.mu.Unlock()
	if ne.running {
		return
	}
	ne.running = true
	ne.detect()
	go ne.loop()
}

func (ne *NamespaceMonEngine) loop() {
	ticker := time.NewTicker(20 * time.Second)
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

func (ne *NamespaceMonEngine) detect() {
	ne.mu.Lock()
	defer ne.mu.Unlock()

	nsTypes := []string{"cgroup", "ipc", "mnt", "net", "pid", "user", "uts", "time"}
	var current []string

	for _, ns := range nsTypes {
		path := fmt.Sprintf("/proc/self/ns/%s", ns)
		link, err := os.Readlink(path)
		if err != nil {
			continue
		}
		current = append(current, fmt.Sprintf("%s:%s", ns, link))
	}

	if len(ne.namespaces) == 0 {
		ne.namespaces = current
		return
	}

	if len(current) != len(ne.namespaces) {
		ne.nsChanges++
		ne.alerts++
		ne.lastAlert = time.Now()
		ne.namespaces = current
		return
	}

	for i := range current {
		if current[i] != ne.namespaces[i] {
			ne.nsChanges++
			ne.alerts++
			ne.lastAlert = time.Now()
			ne.namespaces = current
			return
		}
	}
}

func (ne *NamespaceMonEngine) IsInsideContainer() bool {
	ne.mu.RLock()
	defer ne.mu.RUnlock()

	for _, ns := range ne.namespaces {
		if strings.Contains(ns, "pid:") && !strings.Contains(ns, "pid:[") {
			continue
		}
	}

	data, err := os.ReadFile("/proc/1/cgroup")
	if err != nil {
		return false
	}
	return strings.Contains(string(data), "docker") || strings.Contains(string(data), "kubepods")
}

func (ne *NamespaceMonEngine) GetStats() map[string]interface{} {
	ne.mu.RLock()
	defer ne.mu.RUnlock()
	return map[string]interface{}{
		"running":     ne.running,
		"ns_count":    len(ne.namespaces),
		"ns_changes":  ne.nsChanges,
		"alerts":      ne.alerts,
		"last_alert":  ne.lastAlert,
		"in_container": ne.IsInsideContainer(),
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
