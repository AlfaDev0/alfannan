package core

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

type SyslogMonEngine struct {
	mu             sync.RWMutex
	running        bool
	stopCh         chan struct{}
	lastSize       int64
	daemonRunning  bool
	daemonPid      int
	alerts         int64
	rotations      int64
	lastRotation   time.Time
}

var GlobalSyslogMon *SyslogMonEngine

func InitSyslogMonEngine() *SyslogMonEngine {
	s := &SyslogMonEngine{stopCh: make(chan struct{})}
	GlobalSyslogMon = s
	return s
}

func (se *SyslogMonEngine) Start() {
	se.mu.Lock()
	defer se.mu.Unlock()
	if se.running {
		return
	}
	se.running = true
	se.detect()
	go se.loop()
}

func (se *SyslogMonEngine) loop() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-se.stopCh:
			return
		case <-ticker.C:
			se.detect()
			se.checkRotation()
		}
	}
}

func (se *SyslogMonEngine) detect() {
	_, err := os.Stat("/var/log/syslog")
	if err != nil {
		se.mu.Lock()
		se.daemonRunning = false
		se.mu.Unlock()
		return
	}

	data, err := os.ReadFile("/var/run/rsyslogd.pid")
	if err == nil {
		pid := 0
		fmt.Sscanf(strings.TrimSpace(string(data)), "%d", &pid)
		se.mu.Lock()
		se.daemonRunning = true
		se.daemonPid = pid
		se.mu.Unlock()
		return
	}

	data, err = os.ReadFile("/var/run/syslogd.pid")
	if err == nil {
		pid := 0
		fmt.Sscanf(strings.TrimSpace(string(data)), "%d", &pid)
		se.mu.Lock()
		se.daemonRunning = true
		se.daemonPid = pid
		se.mu.Unlock()
		return
	}

	procs, _ := os.ReadDir("/proc")
	for _, p := range procs {
		if !p.IsDir() {
			continue
		}
		cmd, _ := os.ReadFile(fmt.Sprintf("/proc/%s/cmdline", p.Name()))
		if strings.Contains(string(cmd), "syslog") || strings.Contains(string(cmd), "rsyslog") {
			pid := 0
			fmt.Sscanf(p.Name(), "%d", &pid)
			se.mu.Lock()
			se.daemonRunning = true
			se.daemonPid = pid
			se.mu.Unlock()
			return
		}
	}

	se.mu.Lock()
	se.daemonRunning = false
	se.daemonPid = 0
	se.mu.Unlock()
}

func (se *SyslogMonEngine) checkRotation() {
	for _, path := range []string{"/var/log/syslog", "/var/log/messages"} {
		info, err := os.Stat(path)
		if err != nil {
			continue
		}

		currentSize := info.Size()

		se.mu.Lock()
		if se.lastSize != 0 && currentSize < se.lastSize-1024 {
			se.rotations++
			se.alerts++
			se.lastRotation = time.Now()
		}
		se.lastSize = currentSize
		se.mu.Unlock()
	}
}

func (se *SyslogMonEngine) WriteFakeSyslogEntry(path string, count int) {
	for i := 0; i < count; i++ {
		ts := time.Now().Format("Jan  2 15:04:05")
		host := fmt.Sprintf("host-%d", rand.Intn(99))
		entry := fmt.Sprintf("%s %s alfannan[%d]: %s\n",
			ts, host, 1000+rand.Intn(60000), randomSyslogMsg())

		f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
		if err != nil {
			return
		}
		f.WriteString(entry)
		f.Close()
	}
}

func randomSyslogMsg() string {
	msgs := []string{
		"Connection from 10.0.0.1 port 22",
		"pam_unix(sshd:session): session opened for user root",
		"Failed password for admin from 192.168.1.100 port 53422 ssh2",
		"Accepted publickey for root from 10.0.0.1 port 22",
		"sudo: root : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/bin/bash",
		"CRON[1234]: (root) CMD (cd / && run-parts --report /etc/cron.hourly)",
		"systemd[1]: Started Session 123 of user root.",
		"kernel: [123456.789] e1000: eth0 NIC Link is Up 1000 Mbps",
		"NetworkManager[789]: <info> [123456.789] device (eth0): state change: disconnected -> prepare",
	}
	return msgs[rand.Intn(len(msgs))]
}

func (se *SyslogMonEngine) IsSyslogRunning() bool {
	se.mu.RLock()
	defer se.mu.RUnlock()
	return se.daemonRunning
}

func (se *SyslogMonEngine) GetStats() map[string]interface{} {
	se.mu.RLock()
	defer se.mu.RUnlock()
	return map[string]interface{}{
		"running":       se.running,
		"daemon_active": se.daemonRunning,
		"daemon_pid":    se.daemonPid,
		"alerts":        se.alerts,
		"rotations":     se.rotations,
		"last_rotation": se.lastRotation,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
