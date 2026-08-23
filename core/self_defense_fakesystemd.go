package core

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

type FakeSystemdEngine struct {
	mu         sync.RWMutex
	running    bool
	stopCh     chan struct{}
	units      int
	services   int
	timers     int
	sockets    int
	lastCreate time.Time
}

var GlobalFakeSystemd *FakeSystemdEngine

func InitFakeSystemdEngine() *FakeSystemdEngine {
	f := &FakeSystemdEngine{stopCh: make(chan struct{})}
	GlobalFakeSystemd = f
	return f
}

func (fs *FakeSystemdEngine) Start() {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if fs.running {
		return
	}
	fs.running = true
}

func (fs *FakeSystemdEngine) Stop() {
	close(fs.stopCh)
	fs.mu.Lock()
	fs.running = false
	fs.mu.Unlock()
}

func (fs *FakeSystemdEngine) CreateService(name, execStart, description string) string {
	if description == "" {
		description = fmt.Sprintf("%s service", name)
	}
	if execStart == "" {
		execStart = fmt.Sprintf("/usr/lib/systemd/systemd-%s", name)
	}

	unit := fmt.Sprintf(`[Unit]
Description=%s
After=network.target

[Service]
Type=simple
ExecStart=%s
Restart=always
RestartSec=5s
LimitNOFILE=65535
LimitNPROC=65535
MemoryMax=512M
CPUQuota=50%%
Nice=10
IOSchedulingClass=best-effort
IOSchedulingPriority=7
ProtectSystem=full
ProtectHome=true
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
`, description, execStart)

	path := fmt.Sprintf("/etc/systemd/system/%s.service", name)
	os.WriteFile(path, []byte(unit), 0644)

	fs.mu.Lock()
	fs.services++
	fs.units++
	fs.lastCreate = time.Now()
	fs.mu.Unlock()

	return path
}

func (fs *FakeSystemdEngine) CreateTimer(name, onCalendar string, randomizedDelaySec int) string {
	if onCalendar == "" {
		onCalendar = fmt.Sprintf("*-*-* 0%d:%02d:00", rand.Intn(4)+2, rand.Intn(60))
	}

	unit := fmt.Sprintf(`[Unit]
Description=%s timer

[Timer]
OnCalendar=%s
RandomizedDelaySec=%d
Persistent=true

[Install]
WantedBy=timers.target
`, name, onCalendar, randomizedDelaySec)

	path := fmt.Sprintf("/etc/systemd/system/%s.timer", name)
	os.WriteFile(path, []byte(unit), 0644)

	fs.mu.Lock()
	fs.timers++
	fs.units++
	fs.lastCreate = time.Now()
	fs.mu.Unlock()

	return path
}

func (fs *FakeSystemdEngine) CreateSocket(name string, port int) string {
	unit := fmt.Sprintf(`[Unit]
Description=%s socket

[Socket]
ListenStream=%d
Accept=true
MaxConnections=64

[Install]
WantedBy=sockets.target
`, name, port)

	path := fmt.Sprintf("/etc/systemd/system/%s.socket", name)
	os.WriteFile(path, []byte(unit), 0644)

	fs.mu.Lock()
	fs.sockets++
	fs.units++
	fs.lastCreate = time.Now()
	fs.mu.Unlock()

	return path
}

func (fs *FakeSystemdEngine) CreatePathUnit(name, pathMonitored string) string {
	unit := fmt.Sprintf(`[Unit]
Description=%s path monitor

[Path]
PathExists=%s
Unit=%s.service

[Install]
WantedBy=multi-user.target
`, name, pathMonitored, name)

	path := fmt.Sprintf("/etc/systemd/system/%s.path", name)
	os.WriteFile(path, []byte(unit), 0644)

	fs.mu.Lock()
	fs.units++
	fs.lastCreate = time.Now()
	fs.mu.Unlock()

	return path
}

func (fs *FakeSystemdEngine) CreateMountUnit(name, what, where, fstype string) string {
	unit := fmt.Sprintf(`[Unit]
Description=%s mount

[Mount]
What=%s
Where=%s
Type=%s
Options=defaults

[Install]
WantedBy=multi-user.target
`, name, what, where, fstype)

	escapedWhere := strings.ReplaceAll(where, "/", "-")
	escapedWhere = strings.TrimPrefix(escapedWhere, "-")
	path := fmt.Sprintf("/etc/systemd/system/%s.mount", escapedWhere)
	os.WriteFile(path, []byte(unit), 0644)

	fs.mu.Lock()
	fs.units++
	fs.lastCreate = time.Now()
	fs.mu.Unlock()

	return path
}

func (fs *FakeSystemdEngine) CreateSystemSlice(name string) string {
	unit := fmt.Sprintf(`[Unit]
Description=%s system slice
Before=slices.target

[Slice]
CPUAccounting=true
MemoryAccounting=true
IOAccounting=true
CPUQuota=50%%
MemoryMax=1G
`, name)

	path := fmt.Sprintf("/usr/lib/systemd/system/%s.slice", name)
	os.WriteFile(path, []byte(unit), 0644)

	fs.mu.Lock()
	fs.units++
	fs.lastCreate = time.Now()
	fs.mu.Unlock()

	return path
}

func (fs *FakeSystemdEngine) CreateFakeJournal() {
	journalDir := "/var/log/journal"
	os.MkdirAll(journalDir, 0755)

	machineID := fmt.Sprintf("%08x%08x%08x%08x", rand.Uint32(), rand.Uint32(), rand.Uint32(), rand.Uint32())
	machineDir := journalDir + "/" + machineID
	os.MkdirAll(machineDir, 0755)

	fakeJournal := []byte("System Log")
	os.WriteFile(machineDir+"/system.journal", fakeJournal, 0644)
	os.WriteFile(machineDir+"/user-1000.journal", fakeJournal, 0644)
}

func (fs *FakeSystemdEngine) EnableUnit(name string) {
	os.Symlink("/etc/systemd/system/"+name,
		"/etc/systemd/system/multi-user.target.wants/"+name)
}

func (fs *FakeSystemdEngine) GetStats() map[string]interface{} {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	return map[string]interface{}{
		"running":     fs.running,
		"units":       fs.units,
		"services":    fs.services,
		"timers":      fs.timers,
		"sockets":     fs.sockets,
		"last_create": fs.lastCreate,
	}
}

var _ = fmt.Sprintf
