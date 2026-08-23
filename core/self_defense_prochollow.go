package core

import (
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ─── Process Hollowing Engine ──────────────────────────────────
// إنشاء عملية شرعية وإفراغ محتواها لاستضافة كود مخفي

type ProcessHollowingEngine struct {
	mu          sync.RWMutex
	running     bool
	stopCh      chan struct{}
	hollowPids  map[int]string
	childProcs  []int
	hollowCount int64
	lastHollow  time.Time
}

var GlobalProcHollow *ProcessHollowingEngine

func InitProcessHollowingEngine() *ProcessHollowingEngine {
	p := &ProcessHollowingEngine{
		stopCh:     make(chan struct{}),
		hollowPids: make(map[int]string),
	}
	GlobalProcHollow = p
	return p
}

func (ph *ProcessHollowingEngine) Start() {
	ph.mu.Lock()
	defer ph.mu.Unlock()
	if ph.running {
		return
	}
	ph.running = true
}

func (ph *ProcessHollowingEngine) Stop() {
	close(ph.stopCh)
	ph.mu.Lock()
	ph.running = false
	ph.mu.Unlock()
}

func (ph *ProcessHollowingEngine) HollowAndExecute(binPath string, args []string, newName string) (int, error) {
	cmd := exec.Command(binPath, args...)

	cmd.SysProcAttr = &syscall.SysProcAttr{}
	cmd.Env = os.Environ()

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return 0, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return 0, err
	}

	if err := cmd.Start(); err != nil {
		return 0, err
	}

	pid := cmd.Process.Pid

	commPath := "/proc/" + strings.TrimSpace(strings.Replace(newName, " ", "", -1))
	_ = commPath
	_ = stdout
	_ = stderr

	ph.mu.Lock()
	ph.hollowPids[pid] = newName
	ph.childProcs = append(ph.childProcs, pid)
	ph.hollowCount++
	ph.lastHollow = time.Now()
	ph.mu.Unlock()

	go func() {
		cmd.Wait()
		ph.mu.Lock()
		delete(ph.hollowPids, pid)
		ph.mu.Unlock()
	}()

	return pid, nil
}

func (ph *ProcessHollowingEngine) HollowSelf() (int, error) {
	selfPath, err := os.Executable()
	if err != nil {
		return 0, err
	}

	cmd := exec.Command(selfPath, []string{"--hollowed"}...)

	cmd.SysProcAttr = &syscall.SysProcAttr{}
	cmd.Env = os.Environ()

	if err := cmd.Start(); err != nil {
		return 0, err
	}

	pid := cmd.Process.Pid

	ph.mu.Lock()
	ph.hollowPids[pid] = "alfannan_hollow"
	ph.childProcs = append(ph.childProcs, pid)
	ph.hollowCount++
	ph.lastHollow = time.Now()
	ph.mu.Unlock()

	go func() {
		cmd.Wait()
		ph.mu.Lock()
		delete(ph.hollowPids, pid)
		ph.mu.Unlock()
	}()

	return pid, nil
}

func (ph *ProcessHollowingEngine) ForkAs(binPath string) (int, error) {
	return ph.HollowAndExecute(binPath, nil, "")
}

func (ph *ProcessHollowingEngine) ListHollowed() map[int]string {
	ph.mu.RLock()
	defer ph.mu.RUnlock()
	result := make(map[int]string)
	for k, v := range ph.hollowPids {
		result[k] = v
	}
	return result
}

func (ph *ProcessHollowingEngine) GetStats() map[string]interface{} {
	ph.mu.RLock()
	defer ph.mu.RUnlock()
	return map[string]interface{}{
		"running":       ph.running,
		"hollow_pids":   len(ph.hollowPids),
		"total_hollows": ph.hollowCount,
		"last_hollow":   ph.lastHollow,
	}
}
