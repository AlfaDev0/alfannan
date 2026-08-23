package core

import (
	"crypto/rand"
	"os"
	"sync"
	"time"
)

// ─── Entropy Harvester Engine ──────────────────────────────────
// حصاد الأنتروبيا من النظام لتوليد بذور عشوائية قوية

type EntropyHarvesterEngine struct {
	mu              sync.RWMutex
	running         bool
	stopCh          chan struct{}
	entropyPool     [][]byte
	harvestSources  []string
	totalBytes      int64
	lastHarvestAt   time.Time
	harvestCount    int64
}

var GlobalEntropyHarvester *EntropyHarvesterEngine

func InitEntropyHarvesterEngine() *EntropyHarvesterEngine {
	e := &EntropyHarvesterEngine{
		stopCh: make(chan struct{}),
		harvestSources: []string{
			"/proc/stat",
			"/proc/loadavg",
			"/proc/net/dev",
			"/proc/diskstats",
			"/proc/meminfo",
			"/proc/timer_list",
			"/proc/interrupts",
			"/proc/schedstat",
			"/proc/softirqs",
			"/proc/vmstat",
			"/sys/class/thermal/thermal_zone0/temp",
		},
	}
	GlobalEntropyHarvester = e
	return e
}

func (eh *EntropyHarvesterEngine) Start() {
	eh.mu.Lock()
	defer eh.mu.Unlock()
	if eh.running {
		return
	}
	eh.running = true

	go eh.loop()
}

func (eh *EntropyHarvesterEngine) loop() {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-eh.stopCh:
			return
		case <-ticker.C:
			eh.harvest()
		}
	}
}

func (eh *EntropyHarvesterEngine) Stop() {
	close(eh.stopCh)
	eh.mu.Lock()
	eh.running = false
	eh.entropyPool = nil
	eh.mu.Unlock()
}

func (eh *EntropyHarvesterEngine) harvest() {
	var harvestData []byte

	for _, src := range eh.harvestSources {
		data, err := os.ReadFile(src)
		if err != nil {
			continue
		}
		harvestData = append(harvestData, data...)
	}

	cryptoEntropy := make([]byte, 64)
	rand.Read(cryptoEntropy)
	harvestData = append(harvestData, cryptoEntropy...)

	timestamp := time.Now().UnixNano()
	for i := 0; i < 8; i++ {
		harvestData = append(harvestData, byte(timestamp>>(i*8)))
	}

	eh.mu.Lock()
	eh.entropyPool = append(eh.entropyPool, harvestData)
	if len(eh.entropyPool) > 100 {
		eh.entropyPool = eh.entropyPool[len(eh.entropyPool)-100:]
	}
	eh.totalBytes += int64(len(harvestData))
	eh.harvestCount++
	eh.lastHarvestAt = time.Now()
	eh.mu.Unlock()
}

func (eh *EntropyHarvesterEngine) GetEntropyBytes(n int) []byte {
	eh.mu.Lock()
	defer eh.mu.Unlock()

	if len(eh.entropyPool) == 0 {
		result := make([]byte, n)
		rand.Read(result)
		return result
	}

	poolData := eh.collectPoolLocked()

	seed := make([]byte, n)
	for i := 0; i < n && i < len(poolData); i++ {
		seed[i] = poolData[i]
	}

	if n > len(poolData) {
		extra := make([]byte, n-len(poolData))
		rand.Read(extra)
		seed = append(poolData, extra...)
	}

	return seed[:n]
}

func (eh *EntropyHarvesterEngine) collectPoolLocked() []byte {
	var combined []byte
	for _, chunk := range eh.entropyPool {
		combined = append(combined, chunk...)
	}
	return combined
}

func (eh *EntropyHarvesterEngine) GetEntropyInt(max int) int {
	buf := eh.GetEntropyBytes(4)
	val := int(buf[0]) | int(buf[1])<<8 | int(buf[2])<<16 | int(buf[3])<<24
	if val < 0 {
		val = -val
	}
	return val % max
}

func (eh *EntropyHarvesterEngine) GetHarvestedBytes() int64 {
	eh.mu.RLock()
	defer eh.mu.RUnlock()
	return eh.totalBytes
}

func (eh *EntropyHarvesterEngine) GetStats() map[string]interface{} {
	eh.mu.RLock()
	defer eh.mu.RUnlock()
	return map[string]interface{}{
		"running":        eh.running,
		"sources":        len(eh.harvestSources),
		"pool_chunks":    len(eh.entropyPool),
		"total_bytes":    eh.totalBytes,
		"harvest_count":  eh.harvestCount,
		"last_harvest":   eh.lastHarvestAt,
	}
}
