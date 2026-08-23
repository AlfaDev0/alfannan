package core

import (
	"fmt"
	"math/rand"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

type PromiscEngine struct {
	mu              sync.RWMutex
	running         bool
	stopCh          chan struct{}
	promiscIfaces   []string
	checks          int64
	alerts          int64
	lastAlert       time.Time
}

var GlobalPromisc *PromiscEngine

func InitPromiscEngine() *PromiscEngine {
	p := &PromiscEngine{stopCh: make(chan struct{})}
	GlobalPromisc = p
	return p
}

func (pe *PromiscEngine) Start() {
	pe.mu.Lock()
	defer pe.mu.Unlock()
	if pe.running {
		return
	}
	pe.running = true
	go pe.loop()
}

func (pe *PromiscEngine) loop() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-pe.stopCh:
			return
		case <-ticker.C:
			pe.checkPromisc()
		}
	}
}

func (pe *PromiscEngine) checkPromisc() {
	pe.mu.Lock()
	pe.checks++
	pe.mu.Unlock()

	ifaces, err := net.Interfaces()
	if err != nil {
		return
	}

	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}

		if iface.Flags&net.FlagUp == 0 {
			continue
		}

		if pe.isPromiscuous(iface.Name) {
			pe.mu.Lock()
			pe.promiscIfaces = append(pe.promiscIfaces, iface.Name)
			pe.alerts++
			pe.lastAlert = time.Now()
			pe.mu.Unlock()
		}
	}
}

func (pe *PromiscEngine) isPromiscuous(name string) bool {
	data, err := os.ReadFile(fmt.Sprintf("/sys/class/net/%s/flags", name))
	if err != nil {
		return false
	}

	var flags uint64
	fmt.Sscanf(strings.TrimSpace(string(data)), "%x", &flags)

	return flags&0x100 != 0
}

func (pe *PromiscEngine) IsPromiscDetected() bool {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	return len(pe.promiscIfaces) > 0
}

func (pe *PromiscEngine) SetPromiscOff(iface string) {
	flagsPath := fmt.Sprintf("/sys/class/net/%s/flags", iface)
	data, _ := os.ReadFile(flagsPath)
	var flags uint64
	fmt.Sscanf(strings.TrimSpace(string(data)), "%x", &flags)
	flags &^= 0x100

	os.WriteFile(flagsPath, []byte(fmt.Sprintf("0x%x\n", flags)), 0644)
}

func (pe *PromiscEngine) GetStats() map[string]interface{} {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	return map[string]interface{}{
		"running":        pe.running,
		"promisc_ifaces": pe.promiscIfaces,
		"checks":         pe.checks,
		"alerts":         pe.alerts,
		"last_alert":     pe.lastAlert,
	}
}

var _ = rand.Int
