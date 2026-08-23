package core

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

type PerfMonEngine struct {
	mu            sync.RWMutex
	running       bool
	stopCh        chan struct{}
	perfEvents    int64
	alerts        int64
	lastAlert     time.Time
	traceTools    []string
}

var GlobalPerfMon *PerfMonEngine

func InitPerfMonEngine() *PerfMonEngine {
	p := &PerfMonEngine{
		stopCh:     make(chan struct{}),
		traceTools: make([]string, 0),
	}
	GlobalPerfMon = p
	return p
}

func (pe *PerfMonEngine) Start() {
	pe.mu.Lock()
	defer pe.mu.Unlock()
	if pe.running {
		return
	}
	pe.running = true
	go pe.loop()
}

func (pe *PerfMonEngine) loop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-pe.stopCh:
			return
		case <-ticker.C:
			pe.checkPerf()
		}
	}
}

func (pe *PerfMonEngine) checkPerf() {
	perfDir, err := os.ReadDir("/sys/kernel/debug/tracing/events")
	if err != nil {
		return
	}

	var eventCount int
	for _, entry := range perfDir {
		if entry.IsDir() {
			eventCount++
		}
	}

	if eventCount > 100 {
		pe.mu.Lock()
		pe.perfEvents++
		pe.alerts++
		pe.lastAlert = time.Now()
		pe.mu.Unlock()
	}

	data, err := os.ReadFile("/sys/kernel/debug/tracing/tracing_on")
	if err == nil {
		if strings.TrimSpace(string(data)) == "1" {
			pe.mu.Lock()
			pe.perfEvents++
			pe.alerts++
			pe.lastAlert = time.Now()
			pe.mu.Unlock()
		}
	}

	entries, err := os.ReadDir("/proc")
	if err != nil {
		return
	}

	traceTools := []string{"perf", "trace", "bpftrace", "ftrace", "systemtap"}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		cmdline, _ := os.ReadFile(fmt.Sprintf("/proc/%s/cmdline", entry.Name()))
		cmd := string(cmdline)
		for _, tool := range traceTools {
			if strings.Contains(cmd, tool) {
				pe.mu.Lock()
				pe.traceTools = append(pe.traceTools, fmt.Sprintf("%s(%s)", entry.Name(), tool))
				pe.perfEvents++
				pe.alerts++
				pe.lastAlert = time.Now()
				pe.mu.Unlock()
				return
			}
		}
	}
}

func (pe *PerfMonEngine) DisableTracing() {
	os.WriteFile("/sys/kernel/debug/tracing/tracing_on", []byte("0"), 0644)
}

func (pe *PerfMonEngine) ClearTraceBuffer() {
	os.WriteFile("/sys/kernel/debug/tracing/trace", []byte(""), 0644)
}

func (pe *PerfMonEngine) WriteFakeTraceData(path string) {
	data := `# tracer: nop
#
# entries-in-buffer/entries-written: 0/0   #P:4
#
#                              _-----=> irqs-off
#                             / _----=> need-resched
#                            | / _---=> hardirq/softirq
#                            || / _--=> preempt-depth
#                            ||| /     delay
#           TASK-PID   CPU#  ||||    TIMESTAMP  FUNCTION
#              | |       |   ||||       |         |
          <idle>-0     [000] d..2  1234.5678: tick_nohz_idle_enter
          <idle>-0     [000] d..2  1234.5679: tick_nohz_idle_exit
          <idle>-0     [000] d..2  1234.5680: rcu_idle_enter
          <idle>-0     [000] d..2  1234.5681: rcu_idle_exit
          <idle>-0     [001] d..2  1234.5682: tick_nohz_idle_enter
          <idle>-0     [001] d..2  1234.5683: tick_nohz_idle_exit
`
	os.WriteFile(path, []byte(data), 0644)
}

func (pe *PerfMonEngine) GetStats() map[string]interface{} {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	return map[string]interface{}{
		"running":     pe.running,
		"perf_events": pe.perfEvents,
		"alerts":      pe.alerts,
		"last_alert":  pe.lastAlert,
		"trace_tools": pe.traceTools,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
