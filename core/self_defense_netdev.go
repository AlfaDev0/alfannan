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

type NetDevEngine struct {
	mu          sync.RWMutex
	running     bool
	stopCh      chan struct{}
	rxBytes     int64
	txBytes     int64
	rxPackets   int64
	txPackets   int64
	alerts      int64
	interfaces  int
}

var GlobalNetDev *NetDevEngine

func InitNetDevEngine() *NetDevEngine {
	n := &NetDevEngine{stopCh: make(chan struct{})}
	GlobalNetDev = n
	return n
}

func (ne *NetDevEngine) Start() {
	ne.mu.Lock()
	defer ne.mu.Unlock()
	if ne.running {
		return
	}
	ne.running = true
	ne.snapshot()
	go ne.loop()
}

func (ne *NetDevEngine) loop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ne.stopCh:
			return
		case <-ticker.C:
			ne.readStats()
		}
	}
}

func (ne *NetDevEngine) snapshot() {
	data, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return
	}

	var rx, tx int64
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.Contains(line, ":") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		r, _ := strconv.ParseInt(fields[1], 10, 64)
		t, _ := strconv.ParseInt(fields[9], 10, 64)
		rx += r
		tx += t
	}

	ne.mu.Lock()
	ne.rxBytes = rx
	ne.txBytes = tx
	ne.mu.Unlock()
}

func (ne *NetDevEngine) readStats() {
	data, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return
	}

	var rxTotal, txTotal int64
	ifaceCount := 0

	for _, line := range strings.Split(string(data), "\n") {
		if !strings.Contains(line, ":") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 10 {
			continue
		}
		name := strings.TrimRight(fields[0], ":")
		if name == "lo" {
			continue
		}
		r, _ := strconv.ParseInt(fields[1], 10, 64)
		t, _ := strconv.ParseInt(fields[9], 10, 64)
		rxTotal += r
		txTotal += t
		ifaceCount++
	}

	ne.mu.Lock()
	defer ne.mu.Unlock()

	rxDelta := rxTotal - ne.rxBytes
	txDelta := txTotal - ne.txBytes

	if rxDelta > 1024*1024*100 {
		ne.alerts++
	}
	if txDelta > 1024*1024*50 {
		ne.alerts++
	}

	ne.rxBytes = rxTotal
	ne.txBytes = txTotal
	ne.rxPackets += rxDelta / 1500
	ne.txPackets += txDelta / 1500
	ne.interfaces = ifaceCount
}

func (ne *NetDevEngine) WriteFakeNetDev(path string) {
	data := `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
  lo: 12345678   98765    0    0    0     0          0         0 12345678   98765    0    0    0     0       0          0
eth0: 987654321 1234567   0    0    0     0          0         0 456789012 1234567   0    0    0     0       0          0
eth1: 123456789 2345678   0    0    0     0          0         0 234567890 2345678   0    0    0     0       0          0
wlan0:45678901  567890    0    0    0     0          0         0 12345678  567890    0    0    0     0       0          0
docker0:1234567 12345     0    0    0     0          0         0 7654321   12345     0    0    0     0       0          0
`
	os.WriteFile(path, []byte(data), 0644)
}

func (ne *NetDevEngine) GetStats() map[string]interface{} {
	ne.mu.RLock()
	defer ne.mu.RUnlock()
	return map[string]interface{}{
		"running":     ne.running,
		"rx_bytes":    ne.rxBytes,
		"tx_bytes":    ne.txBytes,
		"rx_packets":  ne.rxPackets,
		"tx_packets":  ne.txPackets,
		"alerts":      ne.alerts,
		"interfaces":  ne.interfaces,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
