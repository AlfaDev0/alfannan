package core

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

type SysReqEngine struct {
	mu               sync.RWMutex
	running          bool
	stopCh           chan struct{}
	sysrqTriggered   int64
	alerts           int64
	lastTrigger      time.Time
	originalSetting  string
}

var GlobalSysReq *SysReqEngine

func InitSysReqEngine() *SysReqEngine {
	s := &SysReqEngine{stopCh: make(chan struct{})}
	GlobalSysReq = s
	return s
}

func (se *SysReqEngine) Start() {
	se.mu.Lock()
	defer se.mu.Unlock()
	if se.running {
		return
	}
	se.running = true
	se.readSetting()
	go se.loop()
}

func (se *SysReqEngine) readSetting() {
	data, err := os.ReadFile("/proc/sys/kernel/sysrq")
	if err != nil {
		return
	}
	se.originalSetting = strings.TrimSpace(string(data))
}

func (se *SysReqEngine) loop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-se.stopCh:
			return
		case <-ticker.C:
			se.checkSysReq()
		}
	}
}

func (se *SysReqEngine) checkSysReq() {
	data, err := os.ReadFile("/proc/sys/kernel/sysrq")
	if err != nil {
		return
	}

	current := strings.TrimSpace(string(data))

	se.mu.Lock()
	defer se.mu.Unlock()

	if current != se.originalSetting {
		se.sysrqTriggered++
		se.alerts++
		se.lastTrigger = time.Now()
		se.originalSetting = current
	}
}

func (se *SysReqEngine) DisableSysReq() {
	os.WriteFile("/proc/sys/kernel/sysrq", []byte("0"), 0644)
}

func (se *SysReqEngine) EnableSysReq() {
	os.WriteFile("/proc/sys/kernel/sysrq", []byte("1"), 0644)
}

func (se *SysReqEngine) SetSysReqLevel(level int) {
	os.WriteFile("/proc/sys/kernel/sysrq", []byte(fmt.Sprintf("%d\n", level)), 0644)
}

func (se *SysReqEngine) WasTriggered() bool {
	se.mu.RLock()
	defer se.mu.RUnlock()
	return se.sysrqTriggered > 0
}

func (se *SysReqEngine) GetStats() map[string]interface{} {
	se.mu.RLock()
	defer se.mu.RUnlock()
	return map[string]interface{}{
		"running":          se.running,
		"sysrq_triggered":  se.sysrqTriggered,
		"alerts":           se.alerts,
		"last_trigger":     se.lastTrigger,
		"original_setting": se.originalSetting,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
