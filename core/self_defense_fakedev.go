package core

import (
	"fmt"
	"math/rand"
	"os"
	"sync"
)

type FakeDevEngine struct {
	mu         sync.RWMutex
	running    bool
	stopCh     chan struct{}
	devCount   int
	fakeCount  int
}

var GlobalFakeDev *FakeDevEngine

func InitFakeDevEngine() *FakeDevEngine {
	f := &FakeDevEngine{stopCh: make(chan struct{})}
	GlobalFakeDev = f
	return f
}

func (fe *FakeDevEngine) Start() {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	if fe.running {
		return
	}
	fe.running = true
}

func (fe *FakeDevEngine) WriteFakeDevice(dir, name string, major, minor int) {
	os.MkdirAll(dir, 0755)
	devPath := fmt.Sprintf("%s/%s", dir, name)
	os.WriteFile(devPath, []byte{}, 0644)
	fe.mu.Lock()
	fe.fakeCount++
	fe.mu.Unlock()
}

func (fe *FakeDevEngine) WriteFakeDevDirectory(dir string) {
	devices := []struct {
		name   string
		major  int
		minor  int
		file   bool
		content string
	}{
		{"sda", 8, 0, false, ""},
		{"sda1", 8, 1, false, ""},
		{"sda2", 8, 2, false, ""},
		{"sdb", 8, 16, false, ""},
		{"sdb1", 8, 17, false, ""},
		{"nvme0n1", 259, 0, false, ""},
		{"nvme0n1p1", 259, 1, false, ""},
		{"tty0", 4, 0, false, ""},
		{"tty1", 4, 1, false, ""},
		{"ttyS0", 4, 64, false, ""},
		{"ttyS1", 4, 65, false, ""},
		{"loop0", 7, 0, false, ""},
		{"loop1", 7, 1, false, ""},
		{"null", 1, 3, false, ""},
		{"zero", 1, 5, false, ""},
		{"random", 1, 8, false, ""},
		{"urandom", 1, 9, false, ""},
		{"mem", 1, 1, false, ""},
		{"kmem", 1, 2, false, ""},
		{"port", 1, 4, false, ""},
		{"ptmx", 5, 2, false, ""},
		{"kvm", 10, 232, false, ""},
		{"fuse", 10, 229, false, ""},
	}

	os.MkdirAll(dir, 0755)
	os.MkdirAll(dir+"/pts", 0755)
	os.MkdirAll(dir+"/shm", 0755)
	os.MkdirAll(dir+("/mapper"), 0755)

	for _, d := range devices {
		path := fmt.Sprintf("%s/%s", dir, d.name)
		os.WriteFile(path, []byte(d.content), 0644)
		fe.mu.Lock()
		fe.fakeCount++
		fe.mu.Unlock()
	}

	os.Symlink("/dev/pts/ptmx", dir+"/ptmx")
	os.Symlink("/proc/self/fd", dir+("/fd"))
	os.Symlink("/proc/self/fd/0", dir+("/stdin"))
	os.Symlink("/proc/self/fd/1", dir+("/stdout"))
	os.Symlink("/proc/self/fd/2", dir+("/stderr"))

	os.WriteFile(dir+("/mapper/control"), []byte{}, 0644)

	byPathDir := dir + ("/disk/by-path")
	os.MkdirAll(byPathDir, 0755)
	os.Symlink("../sda", byPathDir+"/pci-0000:00:1f.2-ata-1")
	os.Symlink("../sdb", byPathDir+("/pci-0000:00:1f.2-ata-2"))
}

func (fe *FakeDevEngine) WriteFakeDiskByID(dir string) {
	os.MkdirAll(dir, 0755)
	ids := []struct {
		link   string
		target string
	}{
		{"ata-WDC_WD1003FBYX-01Y7B0_WD-WCAW12345678", "../sda"},
		{"ata-WDC_WD1003FBYX-01Y7B1_WD-WCAW87654321", "../sdb"},
		{"wwn-0x50014ee2b1234567", "../sda"},
		{"wwn-0x50014ee2b7654321", "../sdb"},
	}

	for _, id := range ids {
		os.Symlink(id.target, fmt.Sprintf("%s/%s", dir, id.link))
	}
}

func (fe *FakeDevEngine) GetStats() map[string]interface{} {
	fe.mu.RLock()
	defer fe.mu.RUnlock()
	return map[string]interface{}{
		"running":    fe.running,
		"fake_count": fe.fakeCount,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
