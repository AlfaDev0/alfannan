package core

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
)

type FakeContainerEngine struct {
	mu               sync.RWMutex
	running          bool
	stopCh           chan struct{}
	dockerEnv        bool
	containerEnv     bool
	containerID      string
	enabled          bool
}

var GlobalFakeContainer *FakeContainerEngine

var containerIndicators = []string{
	"DOCKER", "KUBERNETES", "CONTAINER", "NOMAD",
	"DCOS", "MESOS", "RKT", "LXC",
}

func InitFakeContainerEngine() *FakeContainerEngine {
	f := &FakeContainerEngine{stopCh: make(chan struct{})}
	GlobalFakeContainer = f
	return f
}

func (fe *FakeContainerEngine) Start() {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	if fe.running {
		return
	}
	fe.running = true
	fe.detect()
}

func (fe *FakeContainerEngine) detect() {
	env := os.Environ()
	for _, e := range env {
		upper := strings.ToUpper(e)
		for _, ind := range containerIndicators {
			if strings.Contains(upper, ind) {
				fe.mu.Lock()
				fe.containerEnv = true
				fe.mu.Unlock()
				return
			}
		}
	}

	if _, err := os.Stat("/.dockerenv"); err == nil {
		fe.mu.Lock()
		fe.dockerEnv = true
		fe.mu.Unlock()
		return
	}

	if _, err := os.Stat("/run/.containerenv"); err == nil {
		fe.mu.Lock()
		fe.containerEnv = true
		fe.mu.Unlock()
		return
	}
}

func (fe *FakeContainerEngine) Enable() {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	fe.enabled = true
	fe.containerID = fmt.Sprintf("%064x", rand.Uint64())
}

func (fe *FakeContainerEngine) Disable() {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	fe.enabled = false
	fe.containerID = ""
}

func (fe *FakeContainerEngine) WriteFakeContainerEnv(path string) {
	content := `KUBERNETES_SERVICE_HOST=10.0.0.1
DOCKER_HOST=unix:///var/run/docker.sock
container=oci
KUBERNETES_SERVICE_PORT=443
DOCKER_CONTAINER=true
KUBERNETES_PORT=tcp://10.0.0.1:443
`
	os.WriteFile(path, []byte(content), 0644)
}

func (fe *FakeContainerEngine) WriteFakeDockerEnv() {
	os.WriteFile("/.dockerenv", []byte(""), 0644)
}

func (fe *FakeContainerEngine) WriteFakeContainerEnvFile(path string) {
	content := fmt.Sprintf(`# Alfannan Container Environment
CONTAINER_ID=%s
CONTAINER_NAME=alfannan-%s
KUBERNETES_SERVICE_HOST=10.%d.%d.1
HOSTNAME=alfannan-pod-%d
NODE_NAME=worker-%d
`,
		fe.containerID,
		randomContainerName(),
		rand.Intn(255), rand.Intn(255),
		rand.Intn(999),
		rand.Intn(9))
	os.WriteFile(path, []byte(content), 0644)
}

func (fe *FakeContainerEngine) WriteFakePodSpec(path string) {
	content := fmt.Sprintf(`apiVersion: v1
kind: Pod
metadata:
  name: alfannan-%s
  namespace: security
spec:
  containers:
  - name: alfannan-engine
    image: registry.internal/alfannan:%d
    ports:
    - containerPort: 8443
`, randomContainerName(), 1000+rand.Intn(9999))
	os.WriteFile(path, []byte(content), 0644)
}

func randomContainerName() string {
	adjectives := []string{"stealth", "phantom", "shadow", "ghost", "silent", "dark", "cipher", "hidden"}
	nouns := []string{"runner", "agent", "engine", "process", "demon", "watcher", "sentinel", "observer"}
	return fmt.Sprintf("%s-%s-%d",
		adjectives[rand.Intn(len(adjectives))],
		nouns[rand.Intn(len(nouns))],
		rand.Intn(9999))
}

func (fe *FakeContainerEngine) IsContainerEnv() bool {
	fe.mu.RLock()
	defer fe.mu.RUnlock()
	return fe.dockerEnv || fe.containerEnv
}

func (fe *FakeContainerEngine) GetStats() map[string]interface{} {
	fe.mu.RLock()
	defer fe.mu.RUnlock()
	return map[string]interface{}{
		"running":        fe.running,
		"docker_env":     fe.dockerEnv,
		"container_env":  fe.containerEnv,
		"container_id":   fe.containerID,
		"faking":         fe.enabled,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
