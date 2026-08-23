package core

import (
	"fmt"
	"math/rand"
	"sync"
	"time"
)

type WatchdogEngine struct {
	mu          sync.RWMutex
	running     bool
	stopCh      chan struct{}
	ticks       int64
	missedTicks int64
	engines     []WatchdogEntry
}

type WatchdogEntry struct {
	Name    string
	Check   func() bool
	Restart func()
}

var GlobalWatchdog *WatchdogEngine

func InitWatchdogEngine() *WatchdogEngine {
	w := &WatchdogEngine{
		stopCh:  make(chan struct{}),
		engines: make([]WatchdogEntry, 0),
	}
	GlobalWatchdog = w
	return w
}

func (we *WatchdogEngine) Register(name string, check func() bool, restart func()) {
	we.mu.Lock()
	defer we.mu.Unlock()
	we.engines = append(we.engines, WatchdogEntry{
		Name: name, Check: check, Restart: restart,
	})
}

func (we *WatchdogEngine) Start() {
	we.mu.Lock()
	defer we.mu.Unlock()
	if we.running {
		return
	}
	we.running = true
	go we.loop()
}

func (we *WatchdogEngine) Stop() {
	we.mu.Lock()
	defer we.mu.Unlock()
	if !we.running {
		return
	}
	we.running = false
	close(we.stopCh)
}

func (we *WatchdogEngine) loop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-we.stopCh:
			return
		case <-ticker.C:
			we.bark()
		}
	}
}

func (we *WatchdogEngine) bark() {
	we.mu.Lock()
	defer we.mu.Unlock()

	we.ticks++

	for _, entry := range we.engines {
		if entry.Check == nil {
			continue
		}
		if !entry.Check() {
			we.missedTicks++
			if entry.Restart != nil {
				go entry.Restart()
			}
		}
	}
}

func (we *WatchdogEngine) RegisterSelfDefenseEngines() {
	engines := []struct {
		name    string
		state   *bool
		startFn func()
	}{
		{"procguard", &GlobalProcGuard.running, GlobalProcGuard.Start},
		{"memguard", &GlobalMemGuard.running, GlobalMemGuard.Start},
		{"timingshield", &GlobalTimingShield.running, GlobalTimingShield.Start},
		{"anomaly", &GlobalAnomaly.running, GlobalAnomaly.Start},
		{"sanitizer", &GlobalSanitizer.running, GlobalSanitizer.Start},
		{"seccomp", &GlobalSeccompMon.running, GlobalSeccompMon.Start},
		{"kernel", &GlobalKernel.running, GlobalKernel.Start},
	}

	for _, e := range engines {
		name, state, startFn := e.name, e.state, e.startFn
		we.Register(name,
			func() bool { return *state },
			startFn,
		)
	}
}

func (we *WatchdogEngine) GetStats() map[string]interface{} {
	we.mu.RLock()
	defer we.mu.RUnlock()
	return map[string]interface{}{
		"running":      we.running,
		"ticks":        we.ticks,
		"missed_ticks": we.missedTicks,
		"engines":      len(we.engines),
		"health":       we.missedTicks == 0,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
