package core

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

type FakeConnEngine struct {
	mu         sync.RWMutex
	running    bool
	stopCh     chan struct{}
	connections []fakeConnEntry
	files      []string
	injects    int64
	lastInject time.Time
}

type fakeConnEntry struct {
	proto     string
	localIP   string
	localPort int
	remoteIP  string
	remotePort int
	state     string
	inode     int
	uid       int
}

var GlobalFakeConn *FakeConnEngine

func InitFakeConnEngine() *FakeConnEngine {
	f := &FakeConnEngine{
		stopCh: make(chan struct{}),
	}
	GlobalFakeConn = f
	return f
}

func (fc *FakeConnEngine) Start() {
	fc.mu.Lock()
	defer fc.mu.Unlock()
	if fc.running {
		return
	}
	fc.running = true
	fc.generateEntries()
}

func (fc *FakeConnEngine) generateEntries() {
	entries := []fakeConnEntry{
		{proto: "tcp", localIP: "0.0.0.0", localPort: 22, remoteIP: "0.0.0.0", remotePort: 0, state: "LISTEN", inode: rand.Intn(90000) + 10000, uid: 0},
		{proto: "tcp", localIP: "127.0.0.1", localPort: 25, remoteIP: "0.0.0.0", remotePort: 0, state: "LISTEN", inode: rand.Intn(90000) + 10000, uid: 0},
		{proto: "tcp", localIP: "0.0.0.0", localPort: 80, remoteIP: "0.0.0.0", remotePort: 0, state: "LISTEN", inode: rand.Intn(90000) + 10000, uid: 0},
		{proto: "tcp", localIP: "0.0.0.0", localPort: 443, remoteIP: "0.0.0.0", remotePort: 0, state: "LISTEN", inode: rand.Intn(90000) + 10000, uid: 0},
		{proto: "tcp", localIP: "0.0.0.0", localPort: 53, remoteIP: "0.0.0.0", remotePort: 0, state: "LISTEN", inode: rand.Intn(90000) + 10000, uid: 0},
		{proto: "tcp6", localIP: "::", localPort: 22, remoteIP: "::", remotePort: 0, state: "LISTEN", inode: rand.Intn(90000) + 10000, uid: 0},
		{proto: "tcp6", localIP: "::1", localPort: 25, remoteIP: "::", remotePort: 0, state: "LISTEN", inode: rand.Intn(90000) + 10000, uid: 0},
		{proto: "udp", localIP: "0.0.0.0", localPort: 68, remoteIP: "0.0.0.0", remotePort: 0, state: "", inode: rand.Intn(90000) + 10000, uid: 0},
		{proto: "udp", localIP: "127.0.0.53", localPort: 53, remoteIP: "0.0.0.0", remotePort: 0, state: "", inode: rand.Intn(90000) + 10000, uid: 101},
		{proto: "udp6", localIP: "::1", localPort: 53, remoteIP: "::", remotePort: 0, state: "", inode: rand.Intn(90000) + 10000, uid: 101},
	}

	for i := 0; i < 5; i++ {
		entries = append(entries, fakeConnEntry{
			proto:      "tcp",
			localIP:    fmt.Sprintf("10.0.%d.%d", rand.Intn(255), 1+rand.Intn(254)),
			localPort:  rand.Intn(50000) + 10000,
			remoteIP:   fmt.Sprintf("%d.%d.%d.%d", 1+rand.Intn(223), rand.Intn(256), rand.Intn(256), 1+rand.Intn(254)),
			remotePort: 443,
			state:      "ESTABLISHED",
			inode:      rand.Intn(90000) + 10000,
			uid:        0,
		})
	}

	fc.connections = entries
}

func (fc *FakeConnEngine) WriteFakeTCP(path string) error {
	var lines []string
	for _, e := range fc.connections {
		if e.proto != "tcp" {
			continue
		}
		loc := fmt.Sprintf("%s:%04X", e.localIP, e.localPort)
		rem := fmt.Sprintf("%s:%04X", e.remoteIP, e.remotePort)
		stateHex := fmt.Sprintf("%02X", fc.stateToCode(e.state))
		line := fmt.Sprintf("  %d: %s %s %s 00000000:00000000 %02X:%s 00000000     0        0 %d %d %d %d",
			rand.Intn(99999), loc, rem, stateHex,
			0, "00000000",
			e.inode, 0, 0, 0,
		)
		lines = append(lines, line)
	}

	content := strings.Join(lines, "\n") + "\n"
	return os.WriteFile(path, []byte(content), 0644)
}

func (fc *FakeConnEngine) WriteFakeUDP(path string) error {
	var lines []string
	for _, e := range fc.connections {
		if e.proto != "udp" {
			continue
		}
		loc := fmt.Sprintf("%s:%04X", e.localIP, e.localPort)
		rem := fmt.Sprintf("%s:%04X", e.remoteIP, e.remotePort)
		line := fmt.Sprintf("  %d: %s %s %s 00000000:00000000 %02X:00000000 00000000     0        0 %d %d",
			rand.Intn(99999), loc, rem, "00000000",
			0,
			e.inode, 0,
		)
		lines = append(lines, line)
	}

	content := strings.Join(lines, "\n") + "\n"
	return os.WriteFile(path, []byte(content), 0644)
}

func (fc *FakeConnEngine) stateToCode(state string) int {
	switch state {
	case "ESTABLISHED":
		return 1
	case "SYN_SENT":
		return 2
	case "SYN_RECV":
		return 3
	case "FIN_WAIT1":
		return 4
	case "FIN_WAIT2":
		return 5
	case "TIME_WAIT":
		return 6
	case "CLOSE":
		return 7
	case "CLOSE_WAIT":
		return 8
	case "LAST_ACK":
		return 9
	case "LISTEN":
		return 10
	case "CLOSING":
		return 11
	default:
		return 1
	}
}

func (fc *FakeConnEngine) WriteAll() {
	tcpPath := "/proc/net/tcp"
	udpPath := "/proc/net/udp"
	tcp6Path := "/proc/net/tcp6"
	udp6Path := "/proc/net/udp6"

	fc.WriteFakeTCP(tcpPath)
	fc.WriteFakeUDP(udpPath)
	fc.WriteFakeTCP(tcp6Path)
	fc.WriteFakeUDP(udp6Path)

	fc.mu.Lock()
	fc.injects++
	fc.lastInject = time.Now()
	fc.mu.Unlock()
}

func (fc *FakeConnEngine) GetStats() map[string]interface{} {
	fc.mu.RLock()
	defer fc.mu.RUnlock()
	return map[string]interface{}{
		"running":     fc.running,
		"connections": len(fc.connections),
		"injects":     fc.injects,
		"last_inject": fc.lastInject,
	}
}
