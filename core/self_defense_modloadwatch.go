package core

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

type ModLoadWatchEngine struct {
	mu         sync.RWMutex
	running    bool
	stopCh     chan struct{}
	knownMods  map[string]bool
	loadEvents int64
	unloadEvents int64
	alerts     int64
	lastAlert  time.Time
}

var GlobalModLoadWatch *ModLoadWatchEngine

func InitModLoadWatchEngine() *ModLoadWatchEngine {
	m := &ModLoadWatchEngine{
		stopCh:    make(chan struct{}),
		knownMods: make(map[string]bool),
	}
	GlobalModLoadWatch = m
	return m
}

func (me *ModLoadWatchEngine) Start() {
	me.mu.Lock()
	defer me.mu.Unlock()
	if me.running {
		return
	}
	me.running = true
	me.snapshot()
	go me.loop()
}

func (me *ModLoadWatchEngine) loop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-me.stopCh:
			return
		case <-ticker.C:
			me.checkModules()
		}
	}
}

func (me *ModLoadWatchEngine) snapshot() {
	data, err := os.ReadFile("/proc/modules")
	if err != nil {
		return
	}

	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 {
			me.knownMods[fields[0]] = true
		}
	}
}

func (me *ModLoadWatchEngine) checkModules() {
	data, err := os.ReadFile("/proc/modules")
	if err != nil {
		return
	}

	current := make(map[string]bool)
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 {
			current[fields[0]] = true
		}
	}

	me.mu.Lock()
	defer me.mu.Unlock()

	for mod := range current {
		if !me.knownMods[mod] {
			me.loadEvents++
			me.alerts++
			me.lastAlert = time.Now()
			me.knownMods[mod] = true
		}
	}

	for mod := range me.knownMods {
		if !current[mod] {
			me.unloadEvents++
			delete(me.knownMods, mod)
		}
	}
}

func (me *ModLoadWatchEngine) WriteFakeModules(path string) {
	data := `hid 45000 0 - Live 0xffffffffc0000000
usb_storage 78000 0 - Live 0xffffffffc0011000
nvme 120000 3 - Live 0xffffffffc0034000
ahci 54000 0 - Live 0xffffffffc0054000
ehci_hcd 38000 0 - Live 0xffffffffc0062000
xhci_hcd 62000 0 - Live 0xffffffffc006c000
snd_hda_intel 82000 0 - Live 0xffffffffc007e000
evdev 28000 0 - Live 0xffffffffc0092000
joydev 24000 0 - Live 0xffffffffc0098000
serio_raw 22000 0 - Live 0xffffffffc009d000
`
	os.WriteFile(path, []byte(data), 0644)
}

func (me *ModLoadWatchEngine) RemoveModule(name string) {
	data, _ := os.ReadFile("/proc/modules")
	var filtered []string
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, name) {
			filtered = append(filtered, line)
		}
	}
	os.WriteFile("/proc/modules", []byte(strings.Join(filtered, "\n")), 0444)

	me.mu.Lock()
	delete(me.knownMods, name)
	me.mu.Unlock()
}

func (me *ModLoadWatchEngine) IsModuleLoaded(name string) bool {
	me.mu.RLock()
	defer me.mu.RUnlock()
	return me.knownMods[name]
}

func (me *ModLoadWatchEngine) GetStats() map[string]interface{} {
	me.mu.RLock()
	defer me.mu.RUnlock()
	return map[string]interface{}{
		"running":      me.running,
		"known_mods":   len(me.knownMods),
		"load_events":  me.loadEvents,
		"unload_events": me.unloadEvents,
		"alerts":       me.alerts,
		"last_alert":   me.lastAlert,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
