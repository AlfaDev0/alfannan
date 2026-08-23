package core

import (
	"math/rand"
	"sync"
	"time"
)

// ─── Memory Guard Engine ───────────────────────────────────────
// حماية مناطق الذاكرة: عزل، تشويش، كشف التنقيب

type MemoryGuardEngine struct {
	mu              sync.RWMutex
	running         bool
	stopCh          chan struct{}
	guardPages      map[string]*guardPage
	totalAllocated  int64
	totalProtected  int64
	scanDetections  int64
	lastScanAt      time.Time
}

type guardPage struct {
	id       string
	size     int
	data     []byte
	created  time.Time
	version  int
}

var GlobalMemGuard *MemoryGuardEngine

const guardPageSize = 4096

func InitMemoryGuardEngine() *MemoryGuardEngine {
	m := &MemoryGuardEngine{
		stopCh:     make(chan struct{}),
		guardPages: make(map[string]*guardPage),
	}
	GlobalMemGuard = m
	return m
}

func (mg *MemoryGuardEngine) Start() {
	mg.mu.Lock()
	defer mg.mu.Unlock()
	if mg.running {
		return
	}
	mg.running = true

	go mg.loop()
}

func (mg *MemoryGuardEngine) loop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-mg.stopCh:
			return
		case <-ticker.C:
			mg.rotateGuardPages()
		}
	}
}

func (mg *MemoryGuardEngine) Stop() {
	close(mg.stopCh)
	mg.mu.Lock()
	mg.running = false
	for id := range mg.guardPages {
		delete(mg.guardPages, id)
	}
	mg.mu.Unlock()
}

func (mg *MemoryGuardEngine) AllocateGuardPage(id string, size int) []byte {
	if size <= 0 {
		size = guardPageSize
	}

	data := make([]byte, size)
	rand.Read(data)

	page := &guardPage{
		id:      id,
		size:    size,
		data:    data,
		created: time.Now(),
		version: 1,
	}

	mg.mu.Lock()
	mg.guardPages[id] = page
	mg.totalAllocated++
	mg.mu.Unlock()

	return data
}

func (mg *MemoryGuardEngine) ProtectData(id string, data []byte) {
	mg.mu.Lock()
	defer mg.mu.Unlock()

	page, ok := mg.guardPages[id]
	if !ok {
		page = &guardPage{
			id:      id,
			created: time.Now(),
		}
		mg.guardPages[id] = page
	}

	page.data = data
	page.size = len(data)
	page.version++
	mg.totalProtected++
}

func (mg *MemoryGuardEngine) GetGuardPage(id string) ([]byte, bool) {
	mg.mu.RLock()
	defer mg.mu.RUnlock()

	page, ok := mg.guardPages[id]
	if !ok {
		return nil, false
	}

	result := make([]byte, len(page.data))
	copy(result, page.data)
	return result, true
}

func (mg *MemoryGuardEngine) WipeGuardPage(id string) {
	mg.mu.Lock()
	defer mg.mu.Unlock()

	page, ok := mg.guardPages[id]
	if ok {
		for i := range page.data {
			page.data[i] = 0
		}
		delete(mg.guardPages, id)
	}
}

func (mg *MemoryGuardEngine) rotateGuardPages() {
	mg.mu.Lock()
	defer mg.mu.Unlock()

	now := time.Now()
	for _, page := range mg.guardPages {
		if now.Sub(page.created) > 10*time.Minute {
			for i := range page.data {
				page.data[i] = byte(rand.Intn(256))
			}
			page.created = now
			page.version++
		}
	}
}

func (mg *MemoryGuardEngine) ScrambleBuffer(buf []byte) {
	for i := range buf {
		buf[i] ^= byte(rand.Intn(256))
	}
}

func (mg *MemoryGuardEngine) UnscrambleBuffer(buf []byte, key []byte) {
	for i := range buf {
		if i < len(key) {
			buf[i] ^= key[i]
		} else {
			buf[i] ^= key[i%len(key)]
		}
	}
}

func (mg *MemoryGuardEngine) DetectedScan() {
	mg.mu.Lock()
	defer mg.mu.Unlock()
	mg.scanDetections++
	mg.lastScanAt = time.Now()
}

func (mg *MemoryGuardEngine) GetStats() map[string]interface{} {
	mg.mu.RLock()
	defer mg.mu.RUnlock()
	return map[string]interface{}{
		"running":          mg.running,
		"guard_pages":      len(mg.guardPages),
		"total_allocated":  mg.totalAllocated,
		"total_protected":  mg.totalProtected,
		"scan_detections":  mg.scanDetections,
		"last_scan":        mg.lastScanAt,
	}
}
