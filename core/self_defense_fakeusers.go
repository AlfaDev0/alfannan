package core

import (
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

type FakeUsersEngine struct {
	mu         sync.RWMutex
	running    bool
	stopCh     chan struct{}
	injects    int64
	lastInject time.Time
}

var GlobalFakeUsers *FakeUsersEngine

var fakeUsers = []struct {
	user string
	uid  int
	home string
}{
	{"admin", 1000, "/home/admin"},
	{"developer", 1001, "/home/developer"},
	{"deploy", 1002, "/home/deploy"},
	{"git", 1003, "/home/git"},
	{"backup", 1004, "/var/backups"},
	{"monitoring", 1005, "/home/monitoring"},
}

var fakeShells = []string{"/bin/bash", "/bin/zsh", "/bin/sh", "/usr/sbin/nologin"}

func InitFakeUsersEngine() *FakeUsersEngine {
	f := &FakeUsersEngine{stopCh: make(chan struct{})}
	GlobalFakeUsers = f
	return f
}

func (fu *FakeUsersEngine) Start() {
	fu.mu.Lock()
	defer fu.mu.Unlock()
	if fu.running {
		return
	}
	fu.running = true
}

func (fu *FakeUsersEngine) Stop() {
	close(fu.stopCh)
	fu.mu.Lock()
	fu.running = false
	fu.mu.Unlock()
}

func (fu *FakeUsersEngine) WriteFakePasswd(path string) error {
	var lines []string
	for _, u := range fakeUsers {
		shell := fakeShells[rand.Intn(len(fakeShells))]
		line := fmt.Sprintf("%s:x:%d:%d:%s user:%s:%s",
			u.user, u.uid, u.uid, u.user, u.home, shell)
		lines = append(lines, line)
	}
	content := strings.Join(lines, "\n") + "\n"

	fu.logInject()
	return os.WriteFile(path, []byte(content), 0644)
}

func (fu *FakeUsersEngine) WriteFakeShadow(path string) error {
	var lines []string
	for _, u := range fakeUsers {
		hash := fmt.Sprintf("$6$%08x$%s", rand.Uint32(), strings.Repeat("x", 86))
		lastChange := rand.Intn(19000) + 1000
		line := fmt.Sprintf("%s:%s:%d:0:99999:7:::",
			u.user, hash, lastChange)
		lines = append(lines, line)
	}
	content := strings.Join(lines, "\n") + "\n"

	fu.logInject()
	return os.WriteFile(path, []byte(content), 0600)
}

func (fu *FakeUsersEngine) WriteFakeGroup(path string) error {
	var lines []string
	groups := []string{"sudo", "admin", "docker", "www-data", "ssh"}
	for _, u := range fakeUsers {
		g := groups[rand.Intn(len(groups))]
		line := fmt.Sprintf("%s:x:%d:%s", g, u.uid, u.user)
		lines = append(lines, line)
	}
	content := strings.Join(lines, "\n") + "\n"

	fu.logInject()
	return os.WriteFile(path, []byte(content), 0644)
}

func (fu *FakeUsersEngine) WriteFakeWtmp() error {
	entry, err := exec.Command("last").Output()
	if err != nil {
		return err
	}
	_ = entry

	for _, u := range fakeUsers {
		ip := fmt.Sprintf("10.0.%d.%d", rand.Intn(255), 1+rand.Intn(254))
		exec.Command("logger", "-t", "sshd", fmt.Sprintf(
			"Accepted publickey for %s from %s port %d ssh2: RSA SHA256:%08x",
			u.user, ip, 10000+rand.Intn(55535), rand.Int31())).Run()
	}

	fu.logInject()
	return nil
}

func (fu *FakeUsersEngine) WriteFakeAuthLog(path string) error {
	var lines []string
	now := time.Now()

	for i := 0; i < 20; i++ {
		t := now.Add(-time.Duration(i) * time.Hour)
		user := fakeUsers[rand.Intn(len(fakeUsers))]
		ip := fmt.Sprintf("%d.%d.%d.%d", 10+rand.Intn(200), rand.Intn(256), rand.Intn(256), rand.Intn(256))

		switch rand.Intn(3) {
		case 0:
			lines = append(lines, fmt.Sprintf("%s %s sshd[%d]: Accepted publickey for %s from %s port %d ssh2: RSA SHA256:%x",
				t.Format("Jan  2 15:04:05"), "server", rand.Intn(99999), user.user, ip, 10000+rand.Intn(55535), rand.Int31()))
		case 1:
			lines = append(lines, fmt.Sprintf("%s %s sshd[%d]: Failed password for invalid user %s from %s port %d ssh2",
				t.Format("Jan  2 15:04:05"), "server", rand.Intn(99999), user.user, ip, 10000+rand.Intn(55535)))
		default:
			lines = append(lines, fmt.Sprintf("%s %s sudo:  %s : TTY=pts/%d ; PWD=%s ; USER=root ; COMMAND=/bin/%s",
				t.Format("Jan  2 15:04:05"), "server", user.user, rand.Intn(10), user.home, "systemctl status sshd"))
		}
	}
	content := strings.Join(lines, "\n") + "\n"

	fu.logInject()
	return os.WriteFile(path, []byte(content), 0644)
}

func (fu *FakeUsersEngine) WriteFakeLastlog(path string) error {
	data := make([]byte, 4096)
	rand.Read(data)
	return os.WriteFile(path, data, 0644)
}

func (fu *FakeUsersEngine) logInject() {
	fu.mu.Lock()
	fu.injects++
	fu.lastInject = time.Now()
	fu.mu.Unlock()
}

func (fu *FakeUsersEngine) GetStats() map[string]interface{} {
	fu.mu.RLock()
	defer fu.mu.RUnlock()
	return map[string]interface{}{
		"running":     fu.running,
		"injects":     fu.injects,
		"last_inject": fu.lastInject,
	}
}
