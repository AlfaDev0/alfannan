package core

import (
	"fmt"
	"math/rand"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type ConnMonEngine struct {
	mu              sync.RWMutex
	running         bool
	stopCh          chan struct{}
	totalConns      int64
	suspiciousConns int64
	alerts          int64
	lastAlert       time.Time
	knownConns      map[string]bool
}

var GlobalConnMon *ConnMonEngine

var suspiciousPorts = map[int]string{
	22:   "SSH",
	23:   "Telnet",
	3389: "RDP",
	5900: "VNC",
	4444: "Metasploit",
	5555: "AndroidADB",
	6666: "IRC",
	6667: "IRC",
	7777: "Backdoor",
	8888: "Backdoor",
	9999: "Backdoor",
	1337: "Leet",
	31337: "Elite",
	44445: "Backdoor",
}

func InitConnMonEngine() *ConnMonEngine {
	c := &ConnMonEngine{
		stopCh:     make(chan struct{}),
		knownConns: make(map[string]bool),
	}
	GlobalConnMon = c
	return c
}

func (ce *ConnMonEngine) Start() {
	ce.mu.Lock()
	defer ce.mu.Unlock()
	if ce.running {
		return
	}
	ce.running = true
	go ce.loop()
}

func (ce *ConnMonEngine) loop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ce.stopCh:
			return
		case <-ticker.C:
			ce.scanConns()
		}
	}
}

func (ce *ConnMonEngine) scanConns() {
	data, err := os.ReadFile("/proc/net/tcp")
	if err != nil {
		return
	}

	lines := strings.Split(string(data), "\n")
	for _, line := range lines[1:] {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}

		remoteAddr := fields[2]
		parts := strings.Split(remoteAddr, ":")
		if len(parts) != 2 {
			continue
		}

		portHex := parts[1]
		port, err := strconv.ParseInt(portHex, 16, 32)
		if err != nil {
			continue
		}

		addrHex := parts[0]
		if addrHex == "00000000" || addrHex == "0100007F" {
			continue
		}

		connKey := fmt.Sprintf("%s:%d", addrHex, port)

		ce.mu.Lock()
		if !ce.knownConns[connKey] {
			ce.knownConns[connKey] = true
			ce.totalConns++

			if desc, found := suspiciousPorts[int(port)]; found {
				ce.suspiciousConns++
				ce.alerts++
				ce.lastAlert = time.Now()
				_ = desc
			}
		}
		ce.mu.Unlock()
	}
}

func (ce *ConnMonEngine) GetSuspiciousCount() int64 {
	ce.mu.RLock()
	defer ce.mu.RUnlock()
	return ce.suspiciousConns
}

func (ce *ConnMonEngine) GetStats() map[string]interface{} {
	ce.mu.RLock()
	defer ce.mu.RUnlock()
	return map[string]interface{}{
		"running":           ce.running,
		"total_connections": ce.totalConns,
		"suspicious":        ce.suspiciousConns,
		"alerts":            ce.alerts,
		"last_alert":        ce.lastAlert,
		"known_connections": len(ce.knownConns),
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
