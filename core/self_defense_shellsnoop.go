package core

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

type ShellSnoopEngine struct {
	mu             sync.RWMutex
	running        bool
	stopCh         chan struct{}
	histFiles      map[string]int64
	changes        int64
	alerts         int64
	lastChange     time.Time
}

var GlobalShellSnoop *ShellSnoopEngine

var shellHistories = []string{
	"/root/.bash_history",
	"/root/.zsh_history",
	"/home/",
}

func InitShellSnoopEngine() *ShellSnoopEngine {
	s := &ShellSnoopEngine{
		stopCh:    make(chan struct{}),
		histFiles: make(map[string]int64),
	}
	GlobalShellSnoop = s
	return s
}

func (se *ShellSnoopEngine) Start() {
	se.mu.Lock()
	defer se.mu.Unlock()
	if se.running {
		return
	}
	se.running = true
	go se.loop()
}

func (se *ShellSnoopEngine) loop() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-se.stopCh:
			return
		case <-ticker.C:
			se.checkHistories()
		}
	}
}

func (se *ShellSnoopEngine) checkHistories() {
	paths := []string{"/root/.bash_history", "/root/.zsh_history"}

	entries, err := os.ReadDir("/home")
	if err == nil {
		for _, entry := range entries {
			if entry.IsDir() {
				paths = append(paths,
					fmt.Sprintf("/home/%s/.bash_history", entry.Name()),
					fmt.Sprintf("/home/%s/.zsh_history", entry.Name()),
				)
			}
		}
	}

	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			continue
		}

		se.mu.Lock()
		if oldSize, exists := se.histFiles[path]; exists && info.Size() != oldSize {
			se.changes++
			se.alerts++
			se.lastChange = time.Now()
		}
		se.histFiles[path] = info.Size()
		se.mu.Unlock()
	}
}

func (se *ShellSnoopEngine) AppendHistory(path string, commands []string) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	defer f.Close()

	for _, cmd := range commands {
		fmt.Fprintf(f, "%s\n", cmd)
	}
}

func (se *ShellSnoopEngine) WriteFakeBashHistory(path string) {
	cmds := []string{
		"ls -la",
		"cd /var/log",
		"cat syslog | head -20",
		"top -n1 -b",
		"systemctl status sshd",
		"apt update",
		"df -h",
		"free -m",
		"netstat -tulpn",
		"ps auxf",
		"ping -c 4 google.com",
		"nslookup example.com",
		"git pull",
		"docker ps",
		"journalctl -xe",
		"tail -f /var/log/auth.log",
		"sudo -i",
		"exit",
	}

	data := ""
	for _, cmd := range cmds {
		data += fmt.Sprintf("# %s\n%s\n", time.Now().Format(time.RFC3339), cmd)
	}
	os.WriteFile(path, []byte(data), 0600)
}

func (se *ShellSnoopEngine) WriteFakeZshHistory(path string) {
	cmds := []string{
		"vim /etc/nginx/nginx.conf",
		":wq",
		"sudo systemctl reload nginx",
		"cd /var/www",
		"ll",
		"chmod -R 755 .",
		"chown www-data:www-data .",
		"crontab -e",
		"systemctl status mariadb",
		"mysql -u root -p",
		"SELECT * FROM users;",
		"EXIT",
	}
	now := time.Now().Unix()
	before := time.Now().Add(-time.Hour).Unix()
	data := fmt.Sprintf(": %d:0;", now) + strings.Join(cmds, fmt.Sprintf("\n: %d:0;", before))
	os.WriteFile(path, []byte(data), 0600)
}

func (se *ShellSnoopEngine) ClearHistory(path string) {
	os.Truncate(path, 0)
	os.WriteFile(path, []byte("# History cleared by Alfannan\n"), 0600)
}

func (se *ShellSnoopEngine) GetStats() map[string]interface{} {
	se.mu.RLock()
	defer se.mu.RUnlock()
	return map[string]interface{}{
		"running":    se.running,
		"monitored":  len(se.histFiles),
		"changes":    se.changes,
		"alerts":     se.alerts,
		"last_change": se.lastChange,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
