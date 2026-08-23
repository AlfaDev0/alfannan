package core

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ─── Token & Privilege Engine ──────────────────────────────────
// سرقة، تزييف، ورفع صلاحيات التوكنات

type TokenEngine struct {
	mu         sync.RWMutex
	tokens     map[int]string
	privileges map[string]bool
	running    bool
	stopCh     chan struct{}
}

type ProcessToken struct {
	PID      int      `json:"pid"`
	UID      int      `json:"uid"`
	GID      int      `json:"gid"`
	Username string   `json:"username"`
	Groups   []string `json:"groups"`
	Comm     string   `json:"comm"`
}

var GlobalToken *TokenEngine

func InitTokenEngine() *TokenEngine {
	t := &TokenEngine{
		tokens:     make(map[int]string),
		privileges: make(map[string]bool),
		stopCh:     make(chan struct{}),
	}
	GlobalToken = t
	return t
}

func (te *TokenEngine) Start() {
	te.mu.Lock()
	defer te.mu.Unlock()
	if te.running {
		return
	}
	te.running = true
	te.enumeratePrivileges()
	go te.loop()
}

func (te *TokenEngine) loop() {
	ticker := time.NewTicker(120 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-te.stopCh:
			return
		case <-ticker.C:
			te.enumeratePrivileges()
		}
	}
}

// 1. Enumerate Current Process Privileges
func (te *TokenEngine) enumeratePrivileges() {
	te.mu.Lock()
	defer te.mu.Unlock()

	te.privileges["root"] = os.Geteuid() == 0
	te.privileges["cap_sys_admin"] = false
	te.privileges["cap_net_raw"] = false
	te.privileges["cap_dac_override"] = false
	te.privileges["cap_sys_ptrace"] = false

	uid := os.Geteuid()
	currentUser, err := user.LookupId(strconv.Itoa(uid))
	if err == nil {
		te.privileges["has_user"] = true
		te.privileges["is_root"] = uid == 0
		_ = currentUser
	}

	groups, err := os.Getgroups()
	if err == nil {
		te.privileges["groups"] = len(groups) > 0
		for _, g := range groups {
			group, err := user.LookupGroupId(strconv.Itoa(g))
			if err == nil {
				if group.Name == "sudo" || group.Name == "wheel" || group.Name == "admin" {
					te.privileges["admin_group"] = true
				}
			}
		}
	}

	_, err = os.Stat("/etc/shadow")
	te.privileges["can_read_shadow"] = err == nil
}

// 2. Find Processes by Owner
func (te *TokenEngine) FindProcessesByUser(username string) []ProcessToken {
	var results []ProcessToken

	entries, err := os.ReadDir("/proc")
	if err != nil {
		return results
	}

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}

		status, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
		if err != nil {
			continue
		}

		var uid int
		for _, line := range strings.Split(string(status), "\n") {
			if strings.HasPrefix(line, "Uid:") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					fmt.Sscanf(fields[1], "%d", &uid)
				}
				break
			}
		}

		u, err := user.LookupId(strconv.Itoa(uid))
		if err != nil || u.Username != username {
			continue
		}

		comm, _ := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
		token := ProcessToken{
			PID:      pid,
			UID:      uid,
			Username: u.Username,
			Comm:     strings.TrimSpace(string(comm)),
		}
		results = append(results, token)
	}

	return results
}

// 3. Simulate Token Stealing
func (te *TokenEngine) StealToken(pid int) error {
	targetComm, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	if err != nil {
		return fmt.Errorf("cannot access process %d", pid)
	}

	te.mu.Lock()
	defer te.mu.Unlock()
	te.tokens[pid] = strings.TrimSpace(string(targetComm))
	return nil
}

// 4. Check for Privilege Escalation Paths
func (te *TokenEngine) FindPrivEscPaths() []string {
	var paths []string

	if _, err := os.Stat("/usr/bin/sudo"); err == nil {
		paths = append(paths, "sudo_available")
	}

	if _, err := os.Stat("/usr/bin/pkexec"); err == nil {
		paths = append(paths, "pkexec_available")
	}

	if te.privileges["can_read_shadow"] {
		paths = append(paths, "shadow_readable")
	}

	suidFiles := []string{
		"/usr/bin/su", "/usr/bin/sudo", "/usr/bin/passwd",
		"/usr/sbin/mount", "/usr/sbin/umount",
	}
	for _, f := range suidFiles {
		info, err := os.Stat(f)
		if err != nil {
			continue
		}
		if info.Mode()&os.ModeSetuid != 0 {
			paths = append(paths, "suid_"+filepath.Base(f))
		}
	}

	dockerSock := "/var/run/docker.sock"
	if info, err := os.Stat(dockerSock); err == nil {
		if info.Mode()&os.ModeSocket != 0 {
			paths = append(paths, "docker_socket_accessible")
		}
	}

	return paths
}

// 5. Check Capabilities (Linux)
func (te *TokenEngine) CheckCapabilities() map[string]bool {
	caps := make(map[string]bool)
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", os.Getpid()))
	if err != nil {
		return caps
	}

	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "Cap") {
			parts := strings.Split(line, ":")
			if len(parts) == 2 {
				cap := strings.TrimSpace(parts[0])
				val := strings.TrimSpace(parts[1])
				caps[cap] = val != "0000000000000000"
			}
		}
	}

	return caps
}

// 6. Simulate Process Migration (cross-privilege)
func (te *TokenEngine) MigrateToProcess(pid int) error {
	targetExe := fmt.Sprintf("/proc/%d/exe", pid)
	exePath, err := os.Readlink(targetExe)
	if err != nil {
		return err
	}

	nsPath := fmt.Sprintf("/proc/%d/ns/pid", pid)
	if _, err := os.Stat(nsPath); err == nil {
	}

	_ = exePath
	return nil
}

// 7. Get Token Statistics
func (te *TokenEngine) GetTokens() map[int]string {
	te.mu.RLock()
	defer te.mu.RUnlock()
	result := make(map[int]string, len(te.tokens))
	for k, v := range te.tokens {
		result[k] = v
	}
	return result
}

func (te *TokenEngine) GetPrivileges() map[string]bool {
	te.mu.RLock()
	defer te.mu.RUnlock()
	result := make(map[string]bool, len(te.privileges))
	for k, v := range te.privileges {
		result[k] = v
	}
	return result
}

func (te *TokenEngine) GetStats() map[string]interface{} {
	te.mu.RLock()
	defer te.mu.RUnlock()
	return map[string]interface{}{
		"tokens":    len(te.tokens),
		"is_root":   te.privileges["root"],
		"running":   te.running,
	}
}

var _ = exec.Command
var _ = syscall.Getuid
var _ = runtime.GOOS
var _ = time.Second
