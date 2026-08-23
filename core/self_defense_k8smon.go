package core

import (
	"fmt"
	"math/rand"
	"os"
	"sync"
	"time"
)

type K8SMonEngine struct {
	mu              sync.RWMutex
	running         bool
	stopCh          chan struct{}
	inK8S           bool
	podName         string
	namespace       string
	nodeName        string
	serviceAccount  string
	apiServer       string
	alerts          int64
}

var GlobalK8SMon *K8SMonEngine

func InitK8SMonEngine() *K8SMonEngine {
	k := &K8SMonEngine{stopCh: make(chan struct{})}
	GlobalK8SMon = k
	return k
}

func (ke *K8SMonEngine) Start() {
	ke.mu.Lock()
	defer ke.mu.Unlock()
	if ke.running {
		return
	}
	ke.running = true
	ke.detect()
	go ke.loop()
}

func (ke *K8SMonEngine) loop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ke.stopCh:
			return
		case <-ticker.C:
			ke.detect()
		}
	}
}

func (ke *K8SMonEngine) detect() {
	ke.mu.Lock()
	defer ke.mu.Unlock()

	if host, ok := os.LookupEnv("KUBERNETES_SERVICE_HOST"); ok {
		ke.inK8S = true
		ke.apiServer = fmt.Sprintf("https://%s:443", host)
	}

	if ns, ok := os.LookupEnv("KUBERNETES_NAMESPACE"); ok {
		ke.namespace = ns
	}
	if pod, ok := os.LookupEnv("POD_NAME"); ok {
		ke.podName = pod
	} else if host, _ := os.Hostname(); host != "" {
		ke.podName = host
	}
	if node, ok := os.LookupEnv("NODE_NAME"); ok {
		ke.nodeName = node
	}

	if sa, ok := os.LookupEnv("KUBERNETES_SERVICE_ACCOUNT"); ok {
		ke.serviceAccount = sa
	} else if _, err := os.Stat("/var/run/secrets/kubernetes.io/serviceaccount/token"); err == nil {
		ke.serviceAccount = "default"
		ke.inK8S = true
	}

	if _, err := os.Stat("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"); err == nil {
		ke.inK8S = true
	}
}

func (ke *K8SMonEngine) WriteFakeK8SEnv(dir string) {
	os.MkdirAll(dir+("/secrets/kubernetes.io/serviceaccount"), 0755)
	os.WriteFile(dir+("/secrets/kubernetes.io/serviceaccount/token"), []byte(fmt.Sprintf("eyJhbGciOiJSUzI1NiIsImtpZCI6IiJ9.%s.abc123\n",
		randString(40))), 0644)
	os.WriteFile(dir+("/secrets/kubernetes.io/serviceaccount/ca.crt"), []byte("-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA\n-----END CERTIFICATE-----\n"), 0644)
	os.WriteFile(dir+("/secrets/kubernetes.io/serviceaccount/namespace"), []byte("alfannan-system\n"), 0644)

	os.WriteFile(dir+"/KUBERNETES_SERVICE_HOST", []byte("10.96.0.1\n"), 0644)
	os.WriteFile(dir+("/KUBERNETES_SERVICE_PORT"), []byte("443\n"), 0644)
	os.WriteFile(dir+("/KUBERNETES_SERVICE_PORT_443_TCP"), []byte("tcp://10.96.0.1:443\n"), 0644)
	os.WriteFile(dir+("/KUBERNETES_SERVICE_PORT_443_TCP_PROTO"), []byte("tcp\n"), 0644)
	os.WriteFile(dir+("/KUBERNETES_SERVICE_PORT_443_TCP_PORT"), []byte("443\n"), 0644)
	os.WriteFile(dir+("/KUBERNETES_SERVICE_PORT_443_TCP_ADDR"), []byte("10.96.0.1\n"), 0644)
}

func (ke *K8SMonEngine) WriteFakePodMetadata(dir string) {
	os.MkdirAll(dir, 0755)
	ns := fmt.Sprintf("alfannan-system-%d", rand.Intn(999))
	podName := fmt.Sprintf("alfannan-engine-%d-%s", rand.Intn(999), randString(5))
	_ = fmt.Sprintf("worker-%d", rand.Intn(9))
	uid := fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		rand.Uint32(), rand.Intn(0xFFFF), rand.Intn(0xFFFF),
		rand.Intn(0xFFFF), rand.Intn(0xFFFFFFF))

	os.WriteFile(dir+"/name", []byte(podName+"\n"), 0644)
	os.WriteFile(dir+("/namespace"), []byte(ns+"\n"), 0644)
	os.WriteFile(dir+("/uid"), []byte(uid+"\n"), 0644)
	os.WriteFile(dir+("/hostname"), []byte(podName+"\n"), 0644)
	os.WriteFile(dir+("/labels"), []byte(fmt.Sprintf("app=alfannan\ncomponent=engine\ntier=security\ninstance=%s\n", randString(8))), 0644)
	os.WriteFile(dir+("/annotations"), []byte("kubernetes.io/limit-ranger: 'LimitRanger plugin set: cpu request for container'\n"), 0644)
}

func (ke *K8SMonEngine) IsInK8S() bool {
	ke.mu.RLock()
	defer ke.mu.RUnlock()
	return ke.inK8S
}

func (ke *K8SMonEngine) GetStats() map[string]interface{} {
	ke.mu.RLock()
	defer ke.mu.RUnlock()
	return map[string]interface{}{
		"running":         ke.running,
		"in_k8s":          ke.inK8S,
		"pod_name":        ke.podName,
		"namespace":       ke.namespace,
		"node_name":       ke.nodeName,
		"service_account": ke.serviceAccount,
		"api_server":      ke.apiServer,
		"alerts":          ke.alerts,
	}
}

var _ = rand.Int
