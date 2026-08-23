package core

import (
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// ─── User Interaction Detection Engine ──────────────────────────
// يكشف إذا كان هناك مستخدم بشري حقيقي أمام الجهاز

type UserCheckEngine struct {
	mu              sync.RWMutex
	running         bool
	stopCh          chan struct{}
	humanPresent    bool
	lastActivityAt  time.Time
	checkInterval   time.Duration
	activityTimeout time.Duration
	totalChecks     int64
	positiveChecks  int64
}

var GlobalUserCheck *UserCheckEngine

func InitUserCheckEngine() *UserCheckEngine {
	u := &UserCheckEngine{
		stopCh:          make(chan struct{}),
		checkInterval:   10 * time.Second,
		activityTimeout: 5 * time.Minute,
	}
	GlobalUserCheck = u
	return u
}

func (u *UserCheckEngine) Start() {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.running {
		return
	}
	u.running = true

	go u.loop()
}

func (u *UserCheckEngine) loop() {
	ticker := time.NewTicker(u.checkInterval)
	defer ticker.Stop()

	for {
		select {
		case <-u.stopCh:
			return
		case <-ticker.C:
			u.checkUserActivity()
		}
	}
}

func (u *UserCheckEngine) Stop() {
	close(u.stopCh)
	u.mu.Lock()
	u.running = false
	u.mu.Unlock()
}

func (u *UserCheckEngine) checkUserActivity() {
	u.mu.Lock()
	u.totalChecks++
	wasPresent := u.humanPresent

	u.humanPresent = false

	if u.checkXSession() {
		u.humanPresent = true
	}
	if u.checkTTY() {
		u.humanPresent = true
	}
	if u.checkLastLog() {
		u.humanPresent = true
	}
	if u.checkActiveProcesses() {
		u.humanPresent = true
	}

	if u.humanPresent {
		u.positiveChecks++
		u.lastActivityAt = time.Now()
	}

	if wasPresent && !u.humanPresent {
		if time.Since(u.lastActivityAt) > u.activityTimeout {
		}
	}
	u.mu.Unlock()
}

func (u *UserCheckEngine) checkXSession() bool {
	users := u.listXUsers()
	return len(users) > 0
}

func (u *UserCheckEngine) listXUsers() []string {
	var users []string
	out, err := exec.Command("who").Output()
	if err != nil {
		return nil
	}
	lines := strings.Split(string(out), "\n")
	for _, line := range lines {
		if strings.Contains(line, ":") || strings.Contains(line, ".x") {
			parts := strings.Fields(line)
			if len(parts) > 0 {
				users = append(users, parts[0])
			}
		}
	}
	return users
}

func (u *UserCheckEngine) checkTTY() bool {
	sessions, err := os.ReadDir("/dev/pts")
	if err != nil {
		return false
	}
	for _, s := range sessions {
		if s.Name() != "ptmx" {
			return true
		}
	}
	return false
}

func (u *UserCheckEngine) checkLastLog() bool {
	out, err := exec.Command("last", "-5").Output()
	if err != nil {
		return false
	}
	lines := strings.Split(string(out), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.Contains(line, "reboot") || strings.Contains(line, "shutdown") {
			continue
		}
		if strings.HasPrefix(line, "wtmp") {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) >= 5 {
			return true
		}
	}
	return false
}

func (u *UserCheckEngine) checkActiveProcesses() bool {
	out, err := exec.Command("ps", "-eo", "stat,comm").Output()
	if err != nil {
		return false
	}

	lines := strings.Split(string(out), "\n")
	for _, line := range lines[1:] {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) < 2 {
			continue
		}

		stat := parts[0]
		if strings.Contains(stat, "s") || strings.Contains(stat, "S") {
			continue
		}
		if strings.Contains(stat, "Z") || strings.Contains(stat, "X") {
			continue
		}
		if strings.Contains(stat, "I") {
			continue
		}

		comm := parts[1]
		if u.isInteractiveProcess(comm) {
			return true
		}
	}
	return false
}

func (u *UserCheckEngine) isInteractiveProcess(name string) bool {
	interactive := []string{
		"bash", "zsh", "sh", "fish", "tcsh",
		"ssh", "sshd", "login", "getty", "agetty",
		"xterm", "gnome-terminal", "konsole", "urxvt",
		"tmux", "screen", "byobu",
		"vim", "nano", "emacs", "vi",
		"htop", "top", "less", "more",
		"Xorg", "X", "Xwayland",
		"gnome-session", "plasmashell", "kwin",
		"firefox", "chrome", "brave", "chromium",
	}
	for _, p := range interactive {
		if strings.Contains(name, p) {
			return true
		}
	}
	return false
}

func (u *UserCheckEngine) IsHumanPresent() bool {
	u.mu.RLock()
	defer u.mu.RUnlock()
	return u.humanPresent
}

func (u *UserCheckEngine) LastActivity() time.Time {
	u.mu.RLock()
	defer u.mu.RUnlock()
	return u.lastActivityAt
}

func (u *UserCheckEngine) GetStats() map[string]interface{} {
	u.mu.RLock()
	defer u.mu.RUnlock()
	return map[string]interface{}{
		"running":        u.running,
		"human_present":  u.humanPresent,
		"last_activity":  u.lastActivityAt,
		"total_checks":   u.totalChecks,
		"positive_checks": u.positiveChecks,
	}
}
