package core

import (
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type TMPWatchEngine struct {
	mu            sync.RWMutex
	running       bool
	stopCh        chan struct{}
	files         map[string]time.Time
	newFiles      int64
	alerts        int64
	lastAlert     time.Time
	watchDirs     []string
}

var GlobalTMPWatch *TMPWatchEngine

var forensicPatterns = []string{
	".avml", ".lime", ".mem", ".dump", ".core",
	"volatility", "rekall", "procdump", "proc_",
	"memdump", "mem_", "fmem", "dd_", "image_",
	"forensic", "evidence", "acquire", "export",
	"screenshot", "capture", "usbrip", "bulk",
}

var maxAlertRate = 5 * time.Minute

func InitTMPWatchEngine() *TMPWatchEngine {
	t := &TMPWatchEngine{
		stopCh:    make(chan struct{}),
		files:     make(map[string]time.Time),
		watchDirs: []string{"/tmp", "/var/tmp", "/dev/shm"},
	}
	GlobalTMPWatch = t
	return t
}

func (te *TMPWatchEngine) Start() {
	te.mu.Lock()
	defer te.mu.Unlock()
	if te.running {
		return
	}
	te.running = true
	go te.loop()
}

func (te *TMPWatchEngine) loop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-te.stopCh:
			return
		case <-ticker.C:
			te.scan()
		}
	}
}

func (te *TMPWatchEngine) scan() {
	for _, dir := range te.watchDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}

		for _, entry := range entries {
			path := filepath.Join(dir, entry.Name())
			info, err := entry.Info()
			if err != nil {
				continue
			}

			createTime := info.ModTime()

			te.mu.RLock()
			_, exists := te.files[path]
			te.mu.RUnlock()

			if !exists {
				te.mu.Lock()
				te.files[path] = createTime
				te.newFiles++
				te.mu.Unlock()

				te.checkForensic(path, entry.Name())
			}
		}
	}
}

func (te *TMPWatchEngine) checkForensic(path, name string) {
	nameLower := strings.ToLower(name)

	for _, pattern := range forensicPatterns {
		if strings.Contains(nameLower, pattern) {
			te.mu.Lock()
			if time.Since(te.lastAlert) > maxAlertRate {
				te.alerts++
				te.lastAlert = time.Now()
			}
			te.mu.Unlock()
			return
		}
	}

	if strings.HasSuffix(nameLower, ".elf") || strings.HasSuffix(nameLower, ".bin") {
		te.mu.Lock()
		if time.Since(te.lastAlert) > maxAlertRate {
			te.alerts++
			te.lastAlert = time.Now()
		}
		te.mu.Unlock()
	}
}

func (te *TMPWatchEngine) WriteDecoyFile(dir, name string) {
	content := fmt.Sprintf("FAKE DATA - Not a real dump - %08x\n", rand.Uint32())
	os.WriteFile(filepath.Join(dir, name), []byte(content), 0644)
}

func (te *TMPWatchEngine) FloodDir(dir string, count int) {
	os.MkdirAll(dir, 0755)
	for i := 0; i < count; i++ {
		name := fmt.Sprintf(".tmp_%08x_%04x", rand.Uint32(), rand.Intn(0xFFFF))
		content := make([]byte, 100+rand.Intn(1000))
		for j := range content {
			content[j] = byte(rand.Intn(256))
		}
		os.WriteFile(filepath.Join(dir, name), content, 0644)
	}
}

func (te *TMPWatchEngine) GetStats() map[string]interface{} {
	te.mu.RLock()
	defer te.mu.RUnlock()
	return map[string]interface{}{
		"running":    te.running,
		"new_files":  te.newFiles,
		"alerts":     te.alerts,
		"last_alert": te.lastAlert,
		"tracked":    len(te.files),
		"dirs":       te.watchDirs,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
