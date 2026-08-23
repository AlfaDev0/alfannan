package core

import (
	"bufio"
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

type ContainerRTEngine struct {
	mu               sync.RWMutex
	running          bool
	stopCh           chan struct{}
	dockerPresent    bool
	containerdPresent bool
	crioPresent      bool
	runcPresent      bool
	podmanPresent    bool
	alerts           int64
}

var GlobalContainerRT *ContainerRTEngine

func InitContainerRTEngine() *ContainerRTEngine {
	c := &ContainerRTEngine{stopCh: make(chan struct{})}
	GlobalContainerRT = c
	return c
}

func (ce *ContainerRTEngine) Start() {
	ce.mu.Lock()
	defer ce.mu.Unlock()
	if ce.running {
		return
	}
	ce.running = true
	ce.detect()
	go ce.loop()
}

func (ce *ContainerRTEngine) loop() {
	ticker := time.NewTicker(30 * time.Second)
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

func (ce *ContainerRTEngine) detect() {
	ce.mu.Lock()
	defer ce.mu.Unlock()

	ce.dockerPresent = false
	ce.containerdPresent = false
	ce.crioPresent = false
	ce.runcPresent = false
	ce.podmanPresent = false

	sockets := []string{
		"/var/run/docker.sock",
		"/run/docker.sock",
		"/run/containerd/containerd.sock",
		"/var/run/crio/crio.sock",
		"/run/podman/podman.sock",
	}
	for _, sock := range sockets {
		info, err := os.Stat(sock)
		if err != nil {
			continue
		}
		if info.Mode()&os.ModeSocket != 0 {
			switch {
			case strings.Contains(sock, "docker"):
				ce.dockerPresent = true
			case strings.Contains(sock, "containerd"):
				ce.containerdPresent = true
			case strings.Contains(sock, "crio"):
				ce.crioPresent = true
			case strings.Contains(sock, "podman"):
				ce.podmanPresent = true
			}
		}
	}

	bins := []string{"docker", "containerd", "crio", "runc", "podman"}
	flags := []*bool{&ce.dockerPresent, &ce.containerdPresent, &ce.crioPresent, &ce.runcPresent, &ce.podmanPresent}
	for i, bin := range bins {
		if _, err := os.Stat("/usr/bin/" + bin); err == nil {
			*flags[i] = true
		}
		if _, err := os.Stat("/usr/sbin/" + bin); err == nil {
			*flags[i] = true
		}
	}
}

func (ce *ContainerRTEngine) WriteFakeContainerRuntime(dir string) {
	os.MkdirAll(dir+("/run"), 0755)

	if _, err := os.Stat(dir + "/run/docker.sock"); os.IsNotExist(err) {
		os.WriteFile(dir+("/run/docker.sock"), []byte(""), 0644)
	}
	if _, err := os.Stat(dir + "/run/containerd/containerd.sock"); os.IsNotExist(err) {
		os.MkdirAll(dir+("/run/containerd"), 0755)
		os.WriteFile(dir+("/run/containerd/containerd.sock"), []byte(""), 0644)
	}
}

func (ce *ContainerRTEngine) GetStats() map[string]interface{} {
	ce.mu.RLock()
	defer ce.mu.RUnlock()
	return map[string]interface{}{
		"running":         ce.running,
		"docker":          ce.dockerPresent,
		"containerd":      ce.containerdPresent,
		"crio":            ce.crioPresent,
		"runc":            ce.runcPresent,
		"podman":          ce.podmanPresent,
		"alerts":          ce.alerts,
	}
}

var _ = bufio.NewReader
var _ = fmt.Sprintf
var _ = rand.Int
