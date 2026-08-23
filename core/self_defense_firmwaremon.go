package core

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

type FirmwareMonEngine struct {
	mu            sync.RWMutex
	running       bool
	stopCh        chan struct{}
	fwDir         string
	filesChecked  int64
	modifications int64
	alerts        int64
	fileHashes    map[string]string
	lastAlert     time.Time
}

var GlobalFirmwareMon *FirmwareMonEngine

func InitFirmwareMonEngine() *FirmwareMonEngine {
	f := &FirmwareMonEngine{
		stopCh:     make(chan struct{}),
		fwDir:      "/lib/firmware",
		fileHashes: make(map[string]string),
	}
	GlobalFirmwareMon = f
	return f
}

func (fe *FirmwareMonEngine) Start() {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	if fe.running {
		return
	}
	fe.running = true
	fe.detect()
	go fe.loop()
}

func (fe *FirmwareMonEngine) loop() {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-fe.stopCh:
			return
		case <-ticker.C:
			fe.detect()
		}
	}
}

func (fe *FirmwareMonEngine) detect() {
	fe.mu.Lock()
	defer fe.mu.Unlock()

	fe.walkDir(fe.fwDir)
}

func (fe *FirmwareMonEngine) walkDir(dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}

	for _, entry := range entries {
		path := dir + "/" + entry.Name()
		if entry.IsDir() {
			fe.walkDir(path)
			continue
		}

		fe.filesChecked++

		data, err := os.ReadFile(path)
		if err != nil || len(data) == 0 {
			continue
		}

		hash := fmt.Sprintf("%x", data[:minInt(len(data), 32)])
		if prev, ok := fe.fileHashes[path]; ok && prev != hash {
			fe.modifications++
			fe.alerts++
			fe.lastAlert = time.Now()
		}
		fe.fileHashes[path] = hash
	}
}

func (fe *FirmwareMonEngine) GetStats() map[string]interface{} {
	fe.mu.RLock()
	defer fe.mu.RUnlock()
	return map[string]interface{}{
		"running":        fe.running,
		"files_checked":  fe.filesChecked,
		"modifications":  fe.modifications,
		"firmware_dir":   fe.fwDir,
		"alerts":         fe.alerts,
		"last_alert":     fe.lastAlert,
	}
}

var _ = strings.Split
var _ = fmt.Sprintf
var _ = rand.Int
