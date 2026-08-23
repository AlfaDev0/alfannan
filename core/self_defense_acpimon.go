package core

import (
	"fmt"
	"math/rand"
	"os"
	"sync"
	"time"
)

type ACPIMonEngine struct {
	mu             sync.RWMutex
	running        bool
	stopCh         chan struct{}
	lidState       string
	acpiEvents     int64
	alerts         int64
	lastEvent      time.Time
}

var GlobalACPIMon *ACPIMonEngine

func InitACPIMonEngine() *ACPIMonEngine {
	a := &ACPIMonEngine{stopCh: make(chan struct{})}
	GlobalACPIMon = a
	return a
}

func (ae *ACPIMonEngine) Start() {
	ae.mu.Lock()
	defer ae.mu.Unlock()
	if ae.running {
		return
	}
	ae.running = true
	ae.readLid()
	go ae.loop()
}

func (ae *ACPIMonEngine) loop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ae.stopCh:
			return
		case <-ticker.C:
			ae.readLid()
			ae.checkACPI()
		}
	}
}

func (ae *ACPIMonEngine) readLid() {
	data, err := os.ReadFile("/proc/acpi/button/lid/LID0/state")
	if err != nil {
		return
	}

	state := string(data)
	ae.mu.Lock()
	if ae.lidState != "" && ae.lidState != state {
		ae.acpiEvents++
		ae.alerts++
		ae.lastEvent = time.Now()
	}
	ae.lidState = state
	ae.mu.Unlock()
}

func (ae *ACPIMonEngine) checkACPI() {
	if _, err := os.Stat("/sys/firmware/acpi/tables/DSDT"); err == nil {
		info, err := os.Stat("/sys/firmware/acpi/tables")
		if err == nil {
			ae.mu.Lock()
			if info.ModTime().After(ae.lastEvent.Add(-5 * time.Second)) {
				ae.acpiEvents++
			}
			ae.mu.Unlock()
		}
	}
}

func (ae *ACPIMonEngine) WriteFakeACPI(dir string) {
	os.MkdirAll(dir+"/tables", 0755)
	os.WriteFile(dir+"/tables/DSDT", []byte("DSDT"), 0644)
	os.WriteFile(dir+"/tables/SSDT", []byte("SSDT"), 0644)
	os.WriteFile(dir+"/tables/MCFG", []byte("MCFG"), 0644)
	os.WriteFile(dir+"/tables/FACP", []byte("FACP"), 0644)
	os.WriteFile(dir+"/button/lid/LID0/state", []byte("state:      open\n"), 0644)
	os.WriteFile(dir+"/ac_adapter/AC0/state", []byte("state:      on-line\n"), 0644)
}

func (ae *ACPIMonEngine) WriteFakeLidState(state string) {
	os.WriteFile("/proc/acpi/button/lid/LID0/state", []byte(state+"\n"), 0644)
}

func (ae *ACPIMonEngine) GetStats() map[string]interface{} {
	ae.mu.RLock()
	defer ae.mu.RUnlock()
	return map[string]interface{}{
		"running":     ae.running,
		"lid_state":   ae.lidState,
		"events":      ae.acpiEvents,
		"alerts":      ae.alerts,
		"last_event":  ae.lastEvent,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
