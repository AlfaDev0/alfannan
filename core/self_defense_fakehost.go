package core

import (
	"fmt"
	"math/rand"
	"os"
	"sync"
)

type FakeHostEngine struct {
	mu              sync.RWMutex
	running         bool
	stopCh          chan struct{}
	hostname        string
	machineID       string
	productUUID     string
	fakeHostname    string
	fakeMachineID   string
	fakeProductUUID string
}

var GlobalFakeHost *FakeHostEngine

func InitFakeHostEngine() *FakeHostEngine {
	f := &FakeHostEngine{stopCh: make(chan struct{})}
	GlobalFakeHost = f
	return f
}

func (fe *FakeHostEngine) Start() {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	if fe.running {
		return
	}
	fe.running = true
	fe.readOriginals()
}

func (fe *FakeHostEngine) readOriginals() {
	hostname, _ := os.ReadFile("/proc/sys/kernel/hostname")
	fe.hostname = string(hostname)

	machineID, _ := os.ReadFile("/etc/machine-id")
	fe.machineID = string(machineID)

	productUUID, _ := os.ReadFile("/sys/class/dmi/id/product_uuid")
	fe.productUUID = string(productUUID)
}

func (fe *FakeHostEngine) ApplyFake() {
	fe.mu.Lock()
	defer fe.mu.Unlock()

	fe.fakeHostname = fmt.Sprintf("server-%04x-%04x", rand.Intn(0xFFFF), rand.Intn(0xFFFF))
	fe.fakeMachineID = fmt.Sprintf("%08x%08x%08x%08x", rand.Uint32(), rand.Uint32(), rand.Uint32(), rand.Uint32())
	fe.fakeProductUUID = fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		rand.Uint32(), rand.Intn(0xFFFF), rand.Intn(0xFFFF),
		rand.Intn(0xFFFF), rand.Uint32()&0xFFFFFFF)
}

func (fe *FakeHostEngine) WriteFakeHostname(path string) {
	fe.mu.RLock()
	defer fe.mu.RUnlock()
	host := fe.fakeHostname
	if host == "" {
		host = fmt.Sprintf("localhost-%d", rand.Intn(9999))
	}
	os.WriteFile(path, []byte(host+"\n"), 0644)
}

func (fe *FakeHostEngine) WriteFakeMachineID(path string) {
	fe.mu.RLock()
	defer fe.mu.RUnlock()
	id := fe.fakeMachineID
	if id == "" {
		id = fmt.Sprintf("%08x%08x%08x%08x", rand.Uint32(), rand.Uint32(), rand.Uint32(), rand.Uint32())
	}
	os.WriteFile(path, []byte(id+"\n"), 0644)
}

func (fe *FakeHostEngine) WriteFakeProductUUID(path string) {
	fe.mu.RLock()
	defer fe.mu.RUnlock()
	uuid := fe.fakeProductUUID
	if uuid == "" {
	uuid = fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		rand.Uint32(), rand.Intn(0xFFFF), rand.Intn(0xFFFF),
		rand.Intn(0xFFFF), rand.Uint32()&0xFFFFFFF)
	}
	os.WriteFile(path, []byte(uuid+"\n"), 0644)
}

func (fe *FakeHostEngine) WriteFakeDMIData(dir string) {
	os.MkdirAll(dir, 0755)
	fe.WriteFakeProductUUID(dir + "/product_uuid")
	os.WriteFile(dir+"/product_name", []byte("VMware Virtual Platform\n"), 0644)
	os.WriteFile(dir+"/product_serial", []byte(fmt.Sprintf("VMware-%08x-%08x-%08x-%08x",
		rand.Uint32(), rand.Uint32(), rand.Uint32(), rand.Uint32())+"\n"), 0644)
	os.WriteFile(dir+"/sys_vendor", []byte("VMware, Inc.\n"), 0644)
	os.WriteFile(dir+"/bios_version", []byte("6.00\n"), 0644)
	os.WriteFile(dir+"/chassis_asset_tag", []byte("No Asset Tag\n"), 0644)
}

func (fe *FakeHostEngine) GetStats() map[string]interface{} {
	fe.mu.RLock()
	defer fe.mu.RUnlock()
	return map[string]interface{}{
		"running":       fe.running,
		"hostname":      fe.hostname,
		"machine_id":    fe.machineID,
		"fake_hostname": fe.fakeHostname,
		"fake_machine":  fe.fakeMachineID != "",
		"fake_uuid":     fe.fakeProductUUID != "",
	}
}

var _ = rand.Int
