package core

import (
	"os"
	"os/exec"
	"sync"
	"time"
)

type JournalTruncEngine struct {
	mu          sync.RWMutex
	running     bool
	stopCh      chan struct{}
	truncations int64
	bytesFreed  int64
	lastTrunc   time.Time
}

var GlobalJournalTrunc *JournalTruncEngine

func InitJournalTruncEngine() *JournalTruncEngine {
	j := &JournalTruncEngine{stopCh: make(chan struct{})}
	GlobalJournalTrunc = j
	return j
}

func (jt *JournalTruncEngine) Start() {
	jt.mu.Lock()
	defer jt.mu.Unlock()
	if jt.running {
		return
	}
	jt.running = true
}

func (jt *JournalTruncEngine) Stop() {
	close(jt.stopCh)
	jt.mu.Lock()
	jt.running = false
	jt.mu.Unlock()
}

func (jt *JournalTruncEngine) TruncateJournal() error {
	cmd := exec.Command("journalctl", "--rotate")
	cmd.Run()

	cmd = exec.Command("journalctl", "--vacuum-time=1s")
	err := cmd.Run()

	if err != nil {
		jt.deleteJournalFiles()
	}

	jt.mu.Lock()
	jt.truncations++
	jt.lastTrunc = time.Now()
	jt.mu.Unlock()

	return nil
}

func (jt *JournalTruncEngine) TruncateWithSize(limit string) error {
	cmd := exec.Command("journalctl", "--vacuum-size="+limit)
	err := cmd.Run()

	jt.mu.Lock()
	jt.truncations++
	jt.lastTrunc = time.Now()
	jt.mu.Unlock()

	return err
}

func (jt *JournalTruncEngine) TruncateWithTime(duration string) error {
	cmd := exec.Command("journalctl", "--vacuum-time="+duration)
	err := cmd.Run()

	jt.mu.Lock()
	jt.truncations++
	jt.lastTrunc = time.Now()
	jt.mu.Unlock()

	return err
}

func (jt *JournalTruncEngine) deleteJournalFiles() {
	paths := []string{
		"/var/log/journal",
		"/run/log/journal",
	}

	for _, path := range paths {
		files, err := os.ReadDir(path)
		if err != nil {
			continue
		}

		for _, f := range files {
			fullPath := path + "/" + f.Name()
			if f.IsDir() {
				inner, _ := os.ReadDir(fullPath)
				for _, innerF := range inner {
					innerPath := fullPath + "/" + innerF.Name()
					if !innerF.IsDir() {
						jt.mu.Lock()
						jt.bytesFreed += 4096
						jt.mu.Unlock()
					}
					os.RemoveAll(innerPath)
				}
			}
			os.RemoveAll(fullPath)
		}
	}
}

func (jt *JournalTruncEngine) FlushRSyslog() {
	cmd := exec.Command("systemctl", "restart", "rsyslog")
	cmd.Run()

	cmd = exec.Command("systemctl", "restart", "systemd-journald")
	cmd.Run()

	jt.mu.Lock()
	jt.truncations++
	jt.lastTrunc = time.Now()
	jt.mu.Unlock()
}

func (jt *JournalTruncEngine) CleanAll() {
	jt.TruncateJournal()
	jt.FlushRSyslog()

	os.Remove("/var/log/syslog")
	os.Remove("/var/log/messages")
	os.Remove("/var/log/auth.log")
	os.Remove("/var/log/kern.log")
	os.Remove("/var/log/debug")
	os.Remove("/var/log/faillog")

	os.Remove("/var/log/syslog.1")
	os.Remove("/var/log/messages.1")
	os.Remove("/var/log/auth.log.1")
	os.Remove("/var/log/kern.log.1")

	jt.mu.Lock()
	jt.truncations++
	jt.lastTrunc = time.Now()
	jt.mu.Unlock()
}

func (jt *JournalTruncEngine) GetStats() map[string]interface{} {
	jt.mu.RLock()
	defer jt.mu.RUnlock()
	return map[string]interface{}{
		"running":      jt.running,
		"truncations":  jt.truncations,
		"bytes_freed":  jt.bytesFreed,
		"last_trunc":   jt.lastTrunc,
	}
}
