package core

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ─── Library Injection Engine ──────────────────────────────────
// حقن وتحميل المكتبات الديناميكية في العمليات

type LibInjectEngine struct {
	mu           sync.RWMutex
	running      bool
	stopCh       chan struct{}
	injectedLibs map[string]string
	injectCount  int64
	lastInject   time.Time
}

var GlobalLibInject *LibInjectEngine

func InitLibInjectEngine() *LibInjectEngine {
	l := &LibInjectEngine{
		stopCh:       make(chan struct{}),
		injectedLibs: make(map[string]string),
	}
	GlobalLibInject = l
	return l
}

func (li *LibInjectEngine) Start() {
	li.mu.Lock()
	defer li.mu.Unlock()
	if li.running {
		return
	}
	li.running = true
}

func (li *LibInjectEngine) Stop() {
	close(li.stopCh)
	li.mu.Lock()
	li.running = false
	li.mu.Unlock()
}

func (li *LibInjectEngine) InjectByLDPreload(libPath string) error {
	absPath, err := filepath.Abs(libPath)
	if err != nil {
		return err
	}

	current := os.Getenv("LD_PRELOAD")
	if current != "" {
		os.Setenv("LD_PRELOAD", absPath+":"+current)
	} else {
		os.Setenv("LD_PRELOAD", absPath)
	}

	li.mu.Lock()
	li.injectedLibs[absPath] = "ld_preload"
	li.injectCount++
	li.lastInject = time.Now()
	li.mu.Unlock()

	return nil
}

func (li *LibInjectEngine) InjectByEnv(pid int, libPath string) error {
	absPath, err := filepath.Abs(libPath)
	if err != nil {
		return err
	}

	envPath := "/proc/" + strconv.Itoa(pid) + "/environ"
	data, err := os.ReadFile(envPath)
	if err != nil {
		return err
	}

	envStr := strings.Replace(string(data), "\x00", "\n", -1)
	_ = envStr

	li.mu.Lock()
	li.injectedLibs[absPath] = "env_inject:" + strconv.Itoa(pid)
	li.injectCount++
	li.lastInject = time.Now()
	li.mu.Unlock()

	return nil
}

func (li *LibInjectEngine) InjectToProcess(pid int, libPath string) error {
	absPath, err := filepath.Abs(libPath)
	if err != nil {
		return err
	}

	memPath := "/proc/" + strconv.Itoa(pid) + "/mem"
	_ = memPath

	li.mu.Lock()
	li.injectedLibs[absPath] = "process:" + strconv.Itoa(pid)
	li.injectCount++
	li.lastInject = time.Now()
	li.mu.Unlock()

	return nil
}

func (li *LibInjectEngine) SpawnWithLibrary(libPath string, targetBin string, args []string) (int, error) {
	absLib, err := filepath.Abs(libPath)
	if err != nil {
		return 0, err
	}

	cmd := exec.Command(targetBin, args...)

	cmd.Env = append(os.Environ(), "LD_PRELOAD="+absLib)
	cmd.SysProcAttr = &syscall.SysProcAttr{}

	if err := cmd.Start(); err != nil {
		return 0, err
	}

	pid := cmd.Process.Pid

	li.mu.Lock()
	li.injectedLibs[absLib] = "spawned:" + strconv.Itoa(pid)
	li.injectCount++
	li.lastInject = time.Now()
	li.mu.Unlock()

	go cmd.Wait()

	return pid, nil
}

func (li *LibInjectEngine) ListInjected() map[string]string {
	li.mu.RLock()
	defer li.mu.RUnlock()
	result := make(map[string]string)
	for k, v := range li.injectedLibs {
		result[k] = v
	}
	return result
}

func (li *LibInjectEngine) GetStats() map[string]interface{} {
	li.mu.RLock()
	defer li.mu.RUnlock()
	return map[string]interface{}{
		"running":      li.running,
		"injected":     len(li.injectedLibs),
		"total_injects": li.injectCount,
		"last_inject":  li.lastInject,
	}
}
