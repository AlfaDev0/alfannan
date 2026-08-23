package core

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

type UserMonEngine struct {
	mu            sync.RWMutex
	running       bool
	stopCh        chan struct{}
	lastWtmpSize  int64
	loginCount    int64
	logoutCount   int64
	alerts        int64
	lastAlert     time.Time
	activeUsers   []string
}

var GlobalUserMon *UserMonEngine

func InitUserMonEngine() *UserMonEngine {
	u := &UserMonEngine{stopCh: make(chan struct{})}
	GlobalUserMon = u
	return u
}

func (ue *UserMonEngine) Start() {
	ue.mu.Lock()
	defer ue.mu.Unlock()
	if ue.running {
		return
	}
	ue.running = true
	go ue.loop()
}

func (ue *UserMonEngine) loop() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ue.stopCh:
			return
		case <-ticker.C:
			ue.checkUsers()
			ue.checkWtmp()
		}
	}
}

func (ue *UserMonEngine) checkUsers() {
	data, err := os.ReadFile("/var/run/utmp")
	if err != nil {
		return
	}
	_ = data

	entries, err := os.ReadDir("/proc")
	if err != nil {
		return
	}

	var active []string
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}

		status, err := os.ReadFile(fmt.Sprintf("/proc/%s/status", entry.Name()))
		if err != nil {
			continue
		}

		for _, line := range strings.Split(string(status), "\n") {
			if strings.HasPrefix(line, "Uid:") {
				fields := strings.Fields(line)
				if len(fields) >= 2 && fields[1] != "0" {
					uid := fields[1]
					uids := uid
					for _, u := range active {
						if u == uids {
							continue
						}
					}
					if uids != "" && fields[1] != "0" {
						active = append(active, uids)
					}
				}
				break
			}
		}
	}

	ue.mu.Lock()
	ue.activeUsers = active
	ue.mu.Unlock()
}

func (ue *UserMonEngine) checkWtmp() {
	info, err := os.Stat("/var/log/wtmp")
	if err != nil {
		return
	}

	currentSize := info.Size()

	ue.mu.Lock()
	if ue.lastWtmpSize != 0 && currentSize != ue.lastWtmpSize {
		if currentSize > ue.lastWtmpSize {
			ue.loginCount++
		} else {
			ue.logoutCount++
		}
		ue.alerts++
		ue.lastAlert = time.Now()
	}
	ue.lastWtmpSize = currentSize
	ue.mu.Unlock()
}

func (ue *UserMonEngine) WriteFakeWtmp(path string) {
	os.WriteFile(path, []byte("Alfannan fake wtmp\n"), 0644)
}

func (ue *UserMonEngine) WriteFakeLastlog(path string, users int) {
	data := ""
	for i := 0; i < users; i++ {
		username := fmt.Sprintf("user-%d", rand.Intn(999))
		host := fmt.Sprintf("10.0.%d.%d", rand.Intn(255), 1+rand.Intn(254))
		ts := time.Now().Add(-time.Duration(rand.Intn(86400*30)) * time.Second).Format("Mon Jan _2 15:04:05 2006")
		data += fmt.Sprintf("%s\t%s\t%s\n", username, host, ts)
	}
	os.WriteFile(path, []byte(data), 0644)
}

func (ue *UserMonEngine) WriteFakeSSHLog(path string, count int) {
	data := ""
	for i := 0; i < count; i++ {
		ip := fmt.Sprintf("10.%d.%d.%d", rand.Intn(255), rand.Intn(255), 1+rand.Intn(254))
		user := fmt.Sprintf("user-%d", rand.Intn(100))
		action := "Accepted"
		if rand.Intn(3) == 0 {
			action = "Failed"
		}
		ts := time.Now().Add(-time.Duration(rand.Intn(3600)) * time.Second).Format("Jan  2 15:04:05")
		data += fmt.Sprintf("%s host-%d sshd[%d]: %s publickey for %s from %s port %d ssh2: RSA SHA256:abc123\n",
			ts, rand.Intn(99), 1000+rand.Intn(60000), action, user, ip, 10000+rand.Intn(55535))
	}
	os.WriteFile(path, []byte(data), 0644)
}

func (ue *UserMonEngine) GetStats() map[string]interface{} {
	ue.mu.RLock()
	defer ue.mu.RUnlock()
	return map[string]interface{}{
		"running":      ue.running,
		"login_count":  ue.loginCount,
		"logout_count": ue.logoutCount,
		"alerts":       ue.alerts,
		"last_alert":   ue.lastAlert,
		"active_users": len(ue.activeUsers),
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
