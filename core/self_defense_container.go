package core

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// ─── Container Security Engine ─────────────────────────────────
// أمان الحاويات - اكتشاف، إخفاء، منع الهروب

type ContainerEngine struct {
	mu            sync.RWMutex
	running       bool
	stopCh        chan struct{}
	inContainer   bool
	containerID   string
	containerType string
	cgroupData    map[string]string
}

type ContainerInfo struct {
	InContainer  bool   `json:"in_container"`
	ContainerID  string `json:"container_id"`
	Type         string `json:"type"`
	Kubernetes   bool   `json:"kubernetes"`
	Sandboxed    bool   `json:"sandboxed"`
}

var GlobalContainerSec *ContainerEngine

func InitContainerEngine() *ContainerEngine {
	c := &ContainerEngine{
		stopCh:      make(chan struct{}),
		cgroupData:  make(map[string]string),
	}
	GlobalContainerSec = c
	return c
}

func (ce *ContainerEngine) Start() {
	ce.mu.Lock()
	defer ce.mu.Unlock()
	if ce.running {
		return
	}
	ce.running = true
	ce.detect()
	go ce.loop()
}

func (ce *ContainerEngine) loop() {
	ticker := time.NewTicker(3 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ce.stopCh:
			return
		case <-ticker.C:
			ce.detect()
		}
	}
}

func (ce *ContainerEngine) detect() {
	ce.detectDocker()
	ce.detectKubernetes()
	ce.detectCGroup()
	ce.checkCapabilities()
	ce.checkMounts()
}

// 1. Detect Docker/Podman Container
func (ce *ContainerEngine) detectDocker() {
	if _, err := os.Stat("/.dockerenv"); err == nil {
		ce.mu.Lock()
		ce.inContainer = true
		ce.containerType = "docker"
		ce.mu.Unlock()
		return
	}

	cgroup, err := os.ReadFile("/proc/1/cgroup")
	if err == nil {
		content := string(cgroup)
		if strings.Contains(content, "docker") {
			ce.mu.Lock()
			ce.inContainer = true
			ce.containerType = "docker"
			ce.extractContainerID(content)
			ce.mu.Unlock()
			return
		}
		if strings.Contains(content, "podman") {
			ce.mu.Lock()
			ce.inContainer = true
			ce.containerType = "podman"
			ce.mu.Unlock()
			return
		}
	}
}

func (ce *ContainerEngine) extractContainerID(cgroup string) {
	lines := strings.Split(cgroup, "\n")
	for _, line := range lines {
		if strings.Contains(line, "docker") {
			parts := strings.Split(line, "/")
			if len(parts) >= 3 {
				id := parts[len(parts)-1]
				if len(id) > 12 {
					ce.containerID = id[:12]
				}
			}
		}
	}
}

// 2. Detect Kubernetes
func (ce *ContainerEngine) detectKubernetes() {
	indicators := []string{
		"/var/run/secrets/kubernetes.io",
		"/etc/kubernetes",
		"KUBERNETES_SERVICE_HOST",
		"KUBERNETES_PORT",
	}

	for _, ind := range indicators {
		if strings.HasPrefix(ind, "KUBERNETES") {
			if os.Getenv(ind) != "" {
				ce.mu.Lock()
				ce.cgroupData["kubernetes"] = "true"
				ce.mu.Unlock()
				return
			}
		} else {
			if _, err := os.Stat(ind); err == nil {
				ce.mu.Lock()
				ce.cgroupData["kubernetes"] = "true"
				ce.mu.Unlock()
				return
			}
		}
	}
}

// 3. CGroup Analysis
func (ce *ContainerEngine) detectCGroup() {
	entries, err := os.ReadDir("/sys/fs/cgroup")
	if err != nil {
		return
	}

	ce.mu.Lock()
	for _, entry := range entries {
		ce.cgroupData[entry.Name()] = "present"
	}
	ce.mu.Unlock()
}

// 4. Check Dropped/Available Capabilities
func (ce *ContainerEngine) checkCapabilities() {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", os.Getpid()))
	if err != nil {
		return
	}

	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "CapBnd:") {
			ce.mu.Lock()
			ce.cgroupData["capabilities"] = strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
			ce.mu.Unlock()
			break
		}
	}
}

// 5. Check Mount Points
func (ce *ContainerEngine) checkMounts() {
	data, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return
	}

	ce.mu.Lock()
	ce.cgroupData["mount_count"] = fmt.Sprintf("%d", len(strings.Split(string(data), "\n")))
	ce.mu.Unlock()
}

// 6. Escape Detection
func (ce *ContainerEngine) DetectEscapeAttempts() []string {
	var findings []string

	if !ce.IsInContainer() {
		return findings
	}

	if _, err := os.Stat("/proc/1/ns/mnt"); err == nil {
		nsSelf, _ := os.Readlink("/proc/self/ns/mnt")
		nsInit, _ := os.Readlink("/proc/1/ns/mnt")
		if nsSelf != nsInit {
			findings = append(findings, "different_mount_ns_from_init")
		}
	}

	if devs, err := os.ReadDir("/dev"); err == nil {
		for _, d := range devs {
			if strings.HasPrefix(d.Name(), "sd") || strings.HasPrefix(d.Name(), "nvme") {
				findings = append(findings, "block_device_visible:"+d.Name())
			}
		}
	}

	if _, err := os.Stat("/var/run/docker.sock"); err == nil {
		findings = append(findings, "docker_socket_mounted")
	}

	procSelfMounts, _ := os.ReadFile("/proc/self/mountinfo")
	mountInfo := string(procSelfMounts)
	if strings.Contains(mountInfo, "/etc/hosts") || strings.Contains(mountInfo, "/etc/resolv.conf") {
	}

	return findings
}

// 7. Container Escape via /proc/1/root
func (ce *ContainerEngine) CheckProcOneRoot() bool {
	entries, err := os.ReadDir("/proc/1/root")
	if err != nil {
		return false
	}
	return len(entries) > 0
}

// 8. Detect if we can write to /sys
func (ce *ContainerEngine) CanWriteSysfs() bool {
	testPath := "/sys/test_write"
	if err := os.WriteFile(testPath, []byte("test"), 0644); err == nil {
		os.Remove(testPath)
		return true
	}
	return false
}

// 9. Container Escape Prevention
func (ce *ContainerEngine) EscapePrevention() {
	if !ce.IsInContainer() {
		return
	}

	protectPaths := []string{
		"/proc/1/root",
		"/proc/1/ns",
	}

	for _, p := range protectPaths {
		os.Chmod(p, 0500)
	}

	os.Unsetenv("DOCKER_HOST")
	os.Unsetenv("DOCKER_CERT_PATH")
}

// 10. Check if running under sandboxed container
func (ce *ContainerEngine) IsSandboxedContainer() bool {
	ce.mu.RLock()
	defer ce.mu.RUnlock()

	if !ce.inContainer {
		return false
	}

	if ce.cgroupData["capabilities"] == "0000000000000000" {
		return true
	}

	return ce.cgroupData["kubernetes"] == "true"
}

func (ce *ContainerEngine) IsInContainer() bool {
	ce.mu.RLock()
	defer ce.mu.RUnlock()
	return ce.inContainer
}

func (ce *ContainerEngine) GetInfo() ContainerInfo {
	ce.mu.RLock()
	defer ce.mu.RUnlock()
	return ContainerInfo{
		InContainer: ce.inContainer,
		ContainerID: ce.containerID,
		Type:        ce.containerType,
		Kubernetes:  ce.cgroupData["kubernetes"] == "true",
		Sandboxed:   ce.cgroupData["capabilities"] == "0000000000000000",
	}
}

func (ce *ContainerEngine) GetStats() map[string]interface{} {
	ce.mu.RLock()
	defer ce.mu.RUnlock()
	info := ce.GetInfo()
	return map[string]interface{}{
		"in_container":   info.InContainer,
		"container_id":   info.ContainerID,
		"type":           info.Type,
		"kubernetes":     info.Kubernetes,
		"sandboxed":      info.Sandboxed,
		"cgroup_entries": len(ce.cgroupData),
	}
}

var _ = bufio.NewReader
var _ = runtime.GOROOT
var _ = filepath.Walk
var _ = exec.Command
