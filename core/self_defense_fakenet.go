package core

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

type FakeNetEngine struct {
	mu            sync.RWMutex
	running       bool
	stopCh        chan struct{}
	fakeIPs       []string
	fakeIfaces    []string
	interfaces    int
	changes       int64
	alerts        int64
}

var GlobalFakeNet *FakeNetEngine

func InitFakeNetEngine() *FakeNetEngine {
	f := &FakeNetEngine{
		stopCh:    make(chan struct{}),
		fakeIPs:   make([]string, 0),
		fakeIfaces: make([]string, 0),
	}
	GlobalFakeNet = f
	return f
}

func (fe *FakeNetEngine) Start() {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	if fe.running {
		return
	}
	fe.running = true
	go fe.loop()
}

func (fe *FakeNetEngine) loop() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-fe.stopCh:
			return
		case <-ticker.C:
			fe.checkInterfaces()
		}
	}
}

func (fe *FakeNetEngine) checkInterfaces() {
	entries, err := os.ReadDir("/sys/class/net")
	if err != nil {
		return
	}

	currentCount := 0
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, "lo") {
			continue
		}
		currentCount++
	}

	fe.mu.Lock()
	defer fe.mu.Unlock()

	if fe.interfaces != 0 && currentCount != fe.interfaces {
		fe.changes++
		fe.alerts++
	}
	fe.interfaces = currentCount
}

func (fe *FakeNetEngine) WriteFakeInterface(dir, name string) {
	os.MkdirAll(dir, 0755)
	os.WriteFile(dir+"/address", []byte(fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x\n",
		rand.Intn(256), rand.Intn(256), rand.Intn(256),
		rand.Intn(256), rand.Intn(256), rand.Intn(256))), 0644)
	os.WriteFile(dir+"/addr_len", []byte("6\n"), 0644)
	os.WriteFile(dir+"/dev_id", []byte("0x0\n"), 0644)
	os.WriteFile(dir+"/ifindex", []byte(fmt.Sprintf("%d\n", rand.Intn(99))), 0644)
	os.WriteFile(dir+"/iflink", []byte("1\n"), 0644)
	os.WriteFile(dir+"/mtu", []byte("1500\n"), 0644)
	os.WriteFile(dir+"/operstate", []byte("up\n"), 0644)
	os.WriteFile(dir+"/speed", []byte("1000\n"), 0644)
	os.WriteFile(dir+"/type", []byte("1\n"), 0644)
	os.WriteFile(dir+"/tx_queue_len", []byte("1000\n"), 0644)

	flags := rand.Intn(0x1003)
	os.WriteFile(dir+"/flags", []byte(fmt.Sprintf("0x%x\n", flags)), 0644)
}

func (fe *FakeNetEngine) WriteFakeARPTable(path string, count int) {
	data := "IP address       HW type     Flags       HW address            Mask     Device\n"
	for i := 0; i < count; i++ {
		ip := fmt.Sprintf("10.0.%d.%d", rand.Intn(256), 1+rand.Intn(254))
		mac := fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x",
			rand.Intn(256), rand.Intn(256), rand.Intn(256),
			rand.Intn(256), rand.Intn(256), rand.Intn(256))
		data += fmt.Sprintf("%-15s 0x1      0x2      %-17s *        eth%d\n",
			ip, mac, rand.Intn(9))
	}
	os.WriteFile(path, []byte(data), 0644)
}

func (fe *FakeNetEngine) WriteFakeRoute(path string) {
	data := `default via 10.0.2.1 dev eth0 proto dhcp src 10.0.2.15 metric 100
10.0.2.0/24 dev eth0 proto kernel scope link src 10.0.2.15 metric 100
172.16.0.0/12 dev eth1 proto kernel scope link src 172.16.0.50
`
	os.WriteFile(path, []byte(data), 0644)
}

func (fe *FakeNetEngine) AddFakeIP(ip string) {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	fe.fakeIPs = append(fe.fakeIPs, ip)
}

func (fe *FakeNetEngine) GetStats() map[string]interface{} {
	fe.mu.RLock()
	defer fe.mu.RUnlock()
	return map[string]interface{}{
		"running":    fe.running,
		"interfaces": fe.interfaces,
		"fake_ips":   fe.fakeIPs,
		"changes":    fe.changes,
		"alerts":     fe.alerts,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
