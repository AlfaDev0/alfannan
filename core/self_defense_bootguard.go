package core

import (
	"fmt"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

type BootGuardEngine struct {
	mu             sync.RWMutex
	running        bool
	stopCh         chan struct{}
	blockedSignals int64
	lastSignal     syscall.Signal
	lastSignalAt   time.Time
	rebootBlocked  int64
	protectedPIDs  map[int]bool
}

var GlobalBootGuard *BootGuardEngine

func InitBootGuardEngine() *BootGuardEngine {
	b := &BootGuardEngine{
		stopCh:       make(chan struct{}),
		protectedPIDs: make(map[int]bool),
	}
	GlobalBootGuard = b
	return b
}

func (bg *BootGuardEngine) Start() {
	bg.mu.Lock()
	defer bg.mu.Unlock()
	if bg.running {
		return
	}
	bg.running = true
	bg.blockSignals()
}

func (bg *BootGuardEngine) Stop() {
	close(bg.stopCh)
	bg.mu.Lock()
	bg.running = false
	bg.mu.Unlock()
}

func (bg *BootGuardEngine) blockSignals() {
	signal.Ignore(syscall.SIGTERM)
	signal.Ignore(syscall.SIGINT)
	signal.Ignore(syscall.SIGQUIT)
	signal.Ignore(syscall.SIGHUP)
	signal.Ignore(syscall.SIGPIPE)

	signalChan := make(chan os.Signal, 64)
	signal.Notify(signalChan,
		syscall.SIGTERM, syscall.SIGINT, syscall.SIGQUIT,
		syscall.SIGHUP, syscall.SIGPIPE, syscall.SIGUSR1,
		syscall.SIGUSR2, syscall.SIGXCPU, syscall.SIGXFSZ,
	)

	go func() {
		for {
			select {
			case <-bg.stopCh:
				return
			case sig := <-signalChan:
				bg.mu.Lock()
				bg.blockedSignals++
				bg.lastSignal = sig.(syscall.Signal)
				bg.lastSignalAt = time.Now()
				if sig == syscall.SIGTERM || sig == syscall.SIGQUIT {
					bg.rebootBlocked++
				}
				bg.mu.Unlock()
			}
		}
	}()
}

func (bg *BootGuardEngine) ProtectProcess(pid int) {
	bg.mu.Lock()
	defer bg.mu.Unlock()
	bg.protectedPIDs[pid] = true
}

func (bg *BootGuardEngine) BlockRebootCommands() {
	go func() {
		ticker := time.NewTicker(60 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-bg.stopCh:
				return
			case <-ticker.C:
				os.WriteFile("/proc/sys/kernel/sysrq", []byte("0"), 0644)
				os.WriteFile("/proc/sys/kernel/ctrl-alt-del", []byte("0"), 0644)
				os.WriteFile("/proc/sys/kernel/panic", []byte("0"), 0644)
				os.WriteFile("/proc/sys/kernel/panic_on_oops", []byte("0"), 0644)
			}
		}
	}()
}

func (bg *BootGuardEngine) PreventOOM() {
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-bg.stopCh:
				return
			case <-ticker.C:
				oomPath := fmt.Sprintf("/proc/%d/oom_score_adj", os.Getpid())
				os.WriteFile(oomPath, []byte("-1000"), 0644)
				oomPath2 := fmt.Sprintf("/proc/%d/oom_adj", os.Getpid())
				os.WriteFile(oomPath2, []byte("-17"), 0644)
			}
		}
	}()
}

func (bg *BootGuardEngine) BlockedCount() int64 {
	bg.mu.RLock()
	defer bg.mu.RUnlock()
	return bg.blockedSignals
}

func (bg *BootGuardEngine) GetStats() map[string]interface{} {
	bg.mu.RLock()
	defer bg.mu.RUnlock()
	return map[string]interface{}{
		"running":         bg.running,
		"blocked_signals": bg.blockedSignals,
		"last_signal":     bg.lastSignal.String(),
		"last_signal_at":  bg.lastSignalAt,
		"reboot_blocked":  bg.rebootBlocked,
		"protected_pids":  len(bg.protectedPIDs),
	}
}
