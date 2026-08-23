package core

import (
	"os"
	"strings"
	"sync"
	"time"
)

// ─── Environment Faker Engine ──────────────────────────────────
// تزيين متغيرات البيئة لإخفاء الهوية والتضليل

type EnvFakerEngine struct {
	mu           sync.RWMutex
	running      bool
	stopCh       chan struct{}
	fakeEnv      map[string]string
	originalEnv  map[string]string
	frozen       bool
	lastFreeze   time.Time
}

var GlobalEnvFaker *EnvFakerEngine

func InitEnvFakerEngine() *EnvFakerEngine {
	e := &EnvFakerEngine{
		stopCh:      make(chan struct{}),
		fakeEnv:     make(map[string]string),
		originalEnv: make(map[string]string),
	}
	GlobalEnvFaker = e
	return e
}

func (ef *EnvFakerEngine) Start() {
	ef.mu.Lock()
	defer ef.mu.Unlock()
	if ef.running {
		return
	}
	ef.running = true
	ef.snapshot()
	ef.applyDefaults()
}

func (ef *EnvFakerEngine) Stop() {
	close(ef.stopCh)
	ef.mu.Lock()
	ef.running = false
	ef.restore()
	ef.mu.Unlock()
}

func (ef *EnvFakerEngine) snapshot() {
	for _, e := range os.Environ() {
		parts := strings.SplitN(e, "=", 2)
		if len(parts) == 2 {
			ef.originalEnv[parts[0]] = parts[1]
		}
	}
}

func (ef *EnvFakerEngine) applyDefaults() {
	ef.setFake("USER", "root")
	ef.setFake("LOGNAME", "root")
	ef.setFake("HOME", "/root")
	ef.setFake("SHELL", "/bin/bash")
	ef.setFake("PWD", "/root")
	ef.setFake("TERM", "xterm-256color")
}

func (ef *EnvFakerEngine) setFake(key, value string) {
	ef.fakeEnv[key] = value
	os.Setenv(key, value)
}

func (ef *EnvFakerEngine) SetEnv(key, value string) {
	ef.mu.Lock()
	defer ef.mu.Unlock()
	ef.fakeEnv[key] = value
	os.Setenv(key, value)
}

func (ef *EnvFakerEngine) RemoveEnv(key string) {
	ef.mu.Lock()
	defer ef.mu.Unlock()
	delete(ef.fakeEnv, key)
	os.Unsetenv(key)
}

func (ef *EnvFakerEngine) Freeze() {
	ef.mu.Lock()
	defer ef.mu.Unlock()
	ef.frozen = true
	ef.lastFreeze = time.Now()

	for k, v := range ef.fakeEnv {
		os.Setenv(k, v)
	}
}

func (ef *EnvFakerEngine) Unfreeze() {
	ef.mu.Lock()
	defer ef.mu.Unlock()
	ef.frozen = false
}

func (ef *EnvFakerEngine) MaskSensitive() {
	sensitive := []string{
		"HOME", "USER", "LOGNAME", "PATH",
		"PWD", "SHELL", "LANG", "LC_ALL",
	}

	ef.mu.Lock()
	for _, key := range sensitive {
		if val, ok := ef.originalEnv[key]; ok {
			switch key {
			case "HOME":
				ef.fakeEnv[key] = "/root"
			case "USER", "LOGNAME":
				ef.fakeEnv[key] = "root"
			case "SHELL":
				ef.fakeEnv[key] = "/bin/bash"
			case "PWD":
				ef.fakeEnv[key] = "/root"
			default:
				ef.fakeEnv[key] = val
			}
			os.Setenv(key, ef.fakeEnv[key])
		}
	}
	ef.mu.Unlock()
}

func (ef *EnvFakerEngine) restore() {
	for k := range ef.fakeEnv {
		if orig, ok := ef.originalEnv[k]; ok {
			os.Setenv(k, orig)
		} else {
			os.Unsetenv(k)
		}
	}
}

func (ef *EnvFakerEngine) GetFakeEnv(key string) (string, bool) {
	ef.mu.RLock()
	defer ef.mu.RUnlock()
	val, ok := ef.fakeEnv[key]
	return val, ok
}

func (ef *EnvFakerEngine) GetStats() map[string]interface{} {
	ef.mu.RLock()
	defer ef.mu.RUnlock()
	return map[string]interface{}{
		"running":      ef.running,
		"fake_vars":    len(ef.fakeEnv),
		"originals":    len(ef.originalEnv),
		"frozen":       ef.frozen,
		"last_freeze":  ef.lastFreeze,
	}
}
