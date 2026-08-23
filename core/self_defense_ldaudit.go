package core

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

type LdAuditEngine struct {
	mu          sync.RWMutex
	running     bool
	stopCh      chan struct{}
	ldPreloads  []string
	unauthorized int64
	alerts      int64
	lastAlert   time.Time
}

var GlobalLdAudit *LdAuditEngine

func InitLdAuditEngine() *LdAuditEngine {
	l := &LdAuditEngine{stopCh: make(chan struct{})}
	GlobalLdAudit = l
	return l
}

func (le *LdAuditEngine) Start() {
	le.mu.Lock()
	defer le.mu.Unlock()
	if le.running {
		return
	}
	le.running = true
	le.detect()
	go le.loop()
}

func (le *LdAuditEngine) loop() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-le.stopCh:
			return
		case <-ticker.C:
			le.detect()
		}
	}
}

func (le *LdAuditEngine) detect() {
	le.mu.Lock()
	defer le.mu.Unlock()

	env := os.Getenv("LD_PRELOAD")
	if env != "" {
		libs := strings.Split(env, " ")
		for _, lib := range libs {
			lib = strings.TrimSpace(lib)
			if lib == "" {
				continue
			}
			found := false
			for _, existing := range le.ldPreloads {
				if existing == lib {
					found = true
					break
				}
			}
			if !found {
				le.ldPreloads = append(le.ldPreloads, lib)
				le.unauthorized++
				le.alerts++
				le.lastAlert = time.Now()
			}
		}
	}

	data, err := os.ReadFile("/etc/ld.so.preload")
	if err == nil {
		content := strings.TrimSpace(string(data))
		if content != "" {
			for _, lib := range strings.Split(content, "\n") {
				lib = strings.TrimSpace(lib)
				if lib == "" || strings.HasPrefix(lib, "#") {
					continue
				}
				found := false
				for _, existing := range le.ldPreloads {
					if existing == lib {
						found = true
						break
					}
				}
				if !found {
					le.ldPreloads = append(le.ldPreloads, lib)
					le.alerts++
					le.lastAlert = time.Now()
				}
			}
		}
	}

	procSelf, err := os.ReadFile("/proc/self/maps")
	if err == nil {
		for _, line := range strings.Split(string(procSelf), "\n") {
			if strings.Contains(line, "libfakeroot") || strings.Contains(line, "libinject") {
				le.alerts++
				le.lastAlert = time.Now()
			}
		}
	}
}

func (le *LdAuditEngine) GetStats() map[string]interface{} {
	le.mu.RLock()
	defer le.mu.RUnlock()
	return map[string]interface{}{
		"running":      le.running,
		"ld_preloads":  len(le.ldPreloads),
		"unauthorized": le.unauthorized,
		"alerts":       le.alerts,
		"last_alert":   le.lastAlert,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
