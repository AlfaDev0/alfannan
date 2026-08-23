package core

import (
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"
)

type SecureDaemonEngine struct {
	mu               sync.RWMutex
	running          bool
	stopCh           chan struct{}
	watchdog         bool
	watchdogInterval time.Duration
	resurrections    int64
	lastResurrect    time.Time
	children         map[int]string
	lastHeartbeat    time.Time
}

var GlobalSecureDaemon *SecureDaemonEngine

func InitSecureDaemonEngine() *SecureDaemonEngine {
	s := &SecureDaemonEngine{
		stopCh:           make(chan struct{}),
		watchdogInterval: 10 * time.Second,
		children:         make(map[int]string),
	}
	GlobalSecureDaemon = s
	return s
}

func (sd *SecureDaemonEngine) Start() {
	sd.mu.Lock()
	defer sd.mu.Unlock()
	if sd.running {
		return
	}
	sd.running = true

	sd.daemonize()
}

func (sd *SecureDaemonEngine) daemonize() {
	syscall.Umask(0)

	_, err := syscall.Setsid()
	if err != nil {
		os.Exit(0)
	}

	os.Chdir("/")

	f, err := os.OpenFile("/dev/null", os.O_RDWR, 0)
	if err == nil {
		syscall.Dup2(int(f.Fd()), int(os.Stdin.Fd()))
		syscall.Dup2(int(f.Fd()), int(os.Stdout.Fd()))
		syscall.Dup2(int(f.Fd()), int(os.Stderr.Fd()))
		f.Close()
	}

	sd.lastHeartbeat = time.Now()

	go sd.watchdogLoop()
}

func (sd *SecureDaemonEngine) watchdogLoop() {
	ticker := time.NewTicker(sd.watchdogInterval)
	defer ticker.Stop()

	for {
		select {
		case <-sd.stopCh:
			return
		case <-ticker.C:
			sd.checkChildren()
		}
	}
}

func (sd *SecureDaemonEngine) checkChildren() {
	sd.mu.Lock()
	defer sd.mu.Unlock()

	for pid, name := range sd.children {
		procPath := fmt.Sprintf("/proc/%d", pid)
		if _, err := os.Stat(procPath); os.IsNotExist(err) {
			newPid, err := sd.respawn(name)
			if err == nil {
				delete(sd.children, pid)
				sd.children[newPid] = name
				sd.resurrections++
				sd.lastResurrect = time.Now()
			}
		}
	}

	sd.lastHeartbeat = time.Now()
}

func (sd *SecureDaemonEngine) respawn(name string) (int, error) {
	cmd := exec.Command(name)
	if err := cmd.Start(); err != nil {
		return 0, err
	}
	return cmd.Process.Pid, nil
}

func (sd *SecureDaemonEngine) SpawnChild(name string) (int, error) {
	cmd := exec.Command(name)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	if err := cmd.Start(); err != nil {
		return 0, err
	}

	pid := cmd.Process.Pid
	sd.mu.Lock()
	sd.children[pid] = name
	sd.mu.Unlock()

	go func() {
		cmd.Wait()
		sd.mu.Lock()
		delete(sd.children, pid)
		sd.mu.Unlock()
	}()

	return pid, nil
}

func (sd *SecureDaemonEngine) SpawnSelf() (int, error) {
	selfPath, err := os.Executable()
	if err != nil {
		return 0, err
	}

	cmd := exec.Command(selfPath, "--daemon")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	if err := cmd.Start(); err != nil {
		return 0, err
	}

	pid := cmd.Process.Pid
	sd.mu.Lock()
	sd.children[pid] = selfPath
	sd.mu.Unlock()

	go cmd.Wait()

	return pid, nil
}

func (sd *SecureDaemonEngine) IsHeartbeatFresh() bool {
	sd.mu.RLock()
	defer sd.mu.RUnlock()
	return time.Since(sd.lastHeartbeat) < sd.watchdogInterval*2
}

func (sd *SecureDaemonEngine) Stop() {
	close(sd.stopCh)
	sd.mu.Lock()
	sd.running = false
	for pid := range sd.children {
		syscall.Kill(pid, syscall.SIGTERM)
	}
	sd.children = nil
	sd.mu.Unlock()
	os.Exit(0)
}

func (sd *SecureDaemonEngine) ResetWatchdog() {
	sd.mu.Lock()
	sd.lastHeartbeat = time.Now()
	sd.mu.Unlock()
}

func (sd *SecureDaemonEngine) GetStats() map[string]interface{} {
	sd.mu.RLock()
	defer sd.mu.RUnlock()
	return map[string]interface{}{
		"running":        sd.running,
		"watchdog":       sd.watchdog,
		"children":       len(sd.children),
		"resurrections":  sd.resurrections,
		"last_resurrect": sd.lastResurrect,
		"heartbeat_age":  time.Since(sd.lastHeartbeat).String(),
	}
}

var _ = rand.Int
