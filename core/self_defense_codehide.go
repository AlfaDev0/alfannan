package core

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"os"
	"sync"
	"time"
)

// ─── Code Hiding Engine ────────────────────────────────────────
// إخفاء الكود والبيانات في أقسام ELF وذاكرة العملية

type CodeHideEngine struct {
	mu            sync.RWMutex
	running       bool
	stopCh        chan struct{}
	hiddenSections map[string]*hiddenBlock
	encryptedRegions []string
	totalHidden    int64
	lastHideAt     time.Time
}

type hiddenBlock struct {
	id       string
	data     []byte
	offset   int64
	size     int
	hiddenAt time.Time
	key      []byte
}

var GlobalCodeHide *CodeHideEngine

func InitCodeHideEngine() *CodeHideEngine {
	c := &CodeHideEngine{
		stopCh:         make(chan struct{}),
		hiddenSections: make(map[string]*hiddenBlock),
	}
	GlobalCodeHide = c
	return c
}

func (ch *CodeHideEngine) Start() {
	ch.mu.Lock()
	defer ch.mu.Unlock()
	if ch.running {
		return
	}
	ch.running = true
}

func (ch *CodeHideEngine) Stop() {
	close(ch.stopCh)
	ch.mu.Lock()
	ch.running = false
	for id := range ch.hiddenSections {
		delete(ch.hiddenSections, id)
	}
	ch.mu.Unlock()
}

func (ch *CodeHideEngine) HideInMemory(id string, data []byte) {
	key := make([]byte, 16)
	rand.Read(key)

	scrambled := make([]byte, len(data))
	for i := range data {
		scrambled[i] = data[i] ^ key[i%len(key)]
	}

	block := &hiddenBlock{
		id:       id,
		data:     scrambled,
		size:     len(data),
		hiddenAt: time.Now(),
		key:      key,
	}

	ch.mu.Lock()
	ch.hiddenSections[id] = block
	ch.totalHidden++
	ch.lastHideAt = time.Now()
	ch.mu.Unlock()
}

func (ch *CodeHideEngine) RevealFromMemory(id string) ([]byte, bool) {
	ch.mu.RLock()
	block, ok := ch.hiddenSections[id]
	ch.mu.RUnlock()

	if !ok {
		return nil, false
	}

	result := make([]byte, block.size)
	for i := range block.data {
		result[i] = block.data[i] ^ block.key[i%len(block.key)]
	}

	return result, true
}

func (ch *CodeHideEngine) HideInSection(id string, data []byte) error {
	sectionName := fmt.Sprintf(".hidden_%s", id)
	_ = sectionName

	ch.HideInMemory(id, data)

	return nil
}

func (ch *CodeHideEngine) AppendToFile(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	defer f.Close()

	key := make([]byte, 8)
	rand.Read(key)

	scrambled := make([]byte, len(data))
	for i := range data {
		scrambled[i] = data[i] ^ key[i%len(key)]
	}

	binary.Write(f, binary.LittleEndian, int32(len(scrambled)))
	f.Write(key)
	f.Write(scrambled)

	return nil
}

func (ch *CodeHideEngine) ScatterStore(id string, data []byte) error {
	chunkSize := 64
	numChunks := (len(data) + chunkSize - 1) / chunkSize

	for i := 0; i < numChunks; i++ {
		start := i * chunkSize
		end := start + chunkSize
		if end > len(data) {
			end = len(data)
		}

		chunkID := fmt.Sprintf("%s_%d", id, i)
		chunk := data[start:end]

		ch.HideInMemory(chunkID, chunk)
	}

	return nil
}

func (ch *CodeHideEngine) ScatterCollect(id string) ([]byte, bool) {
	var result []byte

	for i := 0; ; i++ {
		chunkID := fmt.Sprintf("%s_%d", id, i)
		chunk, ok := ch.RevealFromMemory(chunkID)
		if !ok {
			break
		}
		result = append(result, chunk...)
	}

	if len(result) == 0 {
		return nil, false
	}

	return result, true
}

func (ch *CodeHideEngine) GetStats() map[string]interface{} {
	ch.mu.RLock()
	defer ch.mu.RUnlock()
	return map[string]interface{}{
		"running":        ch.running,
		"hidden_blocks":  len(ch.hiddenSections),
		"total_hidden":   ch.totalHidden,
		"last_hide":      ch.lastHideAt,
		"encrypted_regions": len(ch.encryptedRegions),
	}
}
