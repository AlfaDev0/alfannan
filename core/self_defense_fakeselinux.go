package core

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
)

type FakeSELinuxEngine struct {
	mu            sync.RWMutex
	running       bool
	stopCh        chan struct{}
	enforceMode   string
	policyType    string
	currentCtx    string
	enabled       bool
}

var GlobalFakeSELinux *FakeSELinuxEngine

func InitFakeSELinuxEngine() *FakeSELinuxEngine {
	f := &FakeSELinuxEngine{stopCh: make(chan struct{})}
	GlobalFakeSELinux = f
	return f
}

func (fe *FakeSELinuxEngine) Start() {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	if fe.running {
		return
	}
	fe.running = true
	fe.detect()
}

func (fe *FakeSELinuxEngine) detect() {
	data, err := os.ReadFile("/sys/fs/selinux/enforce")
	if err == nil {
		fe.mu.Lock()
		fe.enabled = true
		switch strings.TrimSpace(string(data)) {
		case "1":
			fe.enforceMode = "Enforcing"
		case "0":
			fe.enforceMode = "Permissive"
		}
		fe.mu.Unlock()
	}

	data, err = os.ReadFile("/sys/fs/selinux/policytype")
	if err == nil {
		fe.mu.Lock()
		fe.policyType = strings.TrimSpace(string(data))
		fe.mu.Unlock()
	}

	data, err = os.ReadFile("/proc/self/attr/current")
	if err == nil {
		fe.mu.Lock()
		fe.currentCtx = strings.TrimSpace(string(data))
		fe.mu.Unlock()
	}
}

func (fe *FakeSELinuxEngine) SetEnforce(mode string) {
	if !fe.enabled {
		return
	}
	val := "0"
	if strings.EqualFold(mode, "enforcing") {
		val = "1"
	}
	os.WriteFile("/sys/fs/selinux/enforce", []byte(val+"\n"), 0644)
	fe.mu.Lock()
	fe.enforceMode = mode
	fe.mu.Unlock()
}

func (fe *FakeSELinuxEngine) SetPermissive() {
	fe.SetEnforce("Permissive")
}

func (fe *FakeSELinuxEngine) WriteFakeSELinuxFS(dir string) {
	os.MkdirAll(dir, 0755)
	os.WriteFile(dir+"/enforce", []byte("1\n"), 0644)
	os.WriteFile(dir+("/policytype"), []byte("targeted\n"), 0644)

	booldir := dir + "/booleans"
	os.MkdirAll(booldir, 0755)
	os.WriteFile(booldir+("/virt_use_nfs"), []byte("1 1\n"), 0644)
	os.WriteFile(booldir+("/virt_use_usb"), []byte("1 1\n"), 0644)
	os.WriteFile(booldir+("/httpd_can_network_connect"), []byte("0 0\n"), 0644)

	contextsDir := dir + "/contexts/files"
	os.MkdirAll(contextsDir, 0755)
	os.WriteFile(contextsDir+("/file_contexts"), []byte(
		"/.* system_u:object_r:default_t:s0\n"+
			"/usr(/.*)? system_u:object_r:usr_t:s0\n"+
			"/etc(/.*)? system_u:object_r:etc_t:s0\n"+
			"/var(/.*)? system_u:object_r:var_t:s0\n"+
			"/tmp(/.*)? system_u:object_r:tmp_t:s0\n"), 0644)
}

func (fe *FakeSELinuxEngine) WriteFakeContext(path, context string) {
	os.WriteFile(path, []byte(context+"\n"), 0644)
}

func (fe *FakeSELinuxEngine) WriteFakeAttr(pid int, path string) {
	context := fmt.Sprintf("system_u:system_r:alfannan_t:s0:c%d.c%d",
		rand.Intn(1024), rand.Intn(1024))
	os.WriteFile(path, []byte(context+"\n"), 0644)
}

func (fe *FakeSELinuxEngine) GetStats() map[string]interface{} {
	fe.mu.RLock()
	defer fe.mu.RUnlock()
	return map[string]interface{}{
		"running":      fe.running,
		"enabled":      fe.enabled,
		"enforce_mode": fe.enforceMode,
		"policy_type":  fe.policyType,
		"current_ctx":  fe.currentCtx,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
