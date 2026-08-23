package core

import (
	"fmt"
	"math/rand"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type HugePagesEngine struct {
	mu              sync.RWMutex
	running         bool
	stopCh          chan struct{}
	totalHuge       int64
	freeHuge        int64
	pageSizeKb      int64
	alerts          int64
	changes         int64
}

var GlobalHugePages *HugePagesEngine

func InitHugePagesEngine() *HugePagesEngine {
	h := &HugePagesEngine{stopCh: make(chan struct{})}
	GlobalHugePages = h
	return h
}

func (he *HugePagesEngine) Start() {
	he.mu.Lock()
	defer he.mu.Unlock()
	if he.running {
		return
	}
	he.running = true
	go he.loop()
}

func (he *HugePagesEngine) loop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-he.stopCh:
			return
		case <-ticker.C:
			he.readHugePages()
		}
	}
}

func (he *HugePagesEngine) readHugePages() {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return
	}

	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}

		switch fields[0] {
		case "HugePages_Total:":
			total, _ := strconv.ParseInt(fields[1], 10, 64)
			he.mu.Lock()
			he.totalHuge = total
			he.mu.Unlock()
		case "HugePages_Free:":
			free, _ := strconv.ParseInt(fields[1], 10, 64)
			he.mu.Lock()
			he.freeHuge = free
			he.mu.Unlock()
		case "Hugepagesize:":
			size, _ := strconv.ParseInt(fields[1], 10, 64)
			he.mu.Lock()
			he.pageSizeKb = size
			he.mu.Unlock()
		}
	}
}

func (he *HugePagesEngine) ReserveHugePages(count int) {
	path := "/proc/sys/vm/nr_hugepages"
	data := fmt.Sprintf("%d\n", count)
	os.WriteFile(path, []byte(data), 0644)
}

func (he *HugePagesEngine) ReleaseHugePages() {
	os.WriteFile("/proc/sys/vm/nr_hugepages", []byte("0\n"), 0644)
}

func (he *HugePagesEngine) WriteFakeHugePages(path string) {
	data := fmt.Sprintf("HugePages_Total:   %d\nHugePages_Free:    %d\nHugePages_Rsvd:    %d\nHugepagesize:       2048 kB\n",
		100+rand.Intn(500), rand.Intn(100), rand.Intn(50))
	os.WriteFile(path, []byte(data), 0644)
}

func (he *HugePagesEngine) AllocateHugePageFile(path string, pages int) {
	size := pages * 2048 * 1024
	data := make([]byte, size)
	for i := range data {
		data[i] = byte(rand.Intn(256))
	}
	os.WriteFile(path, data, 0600)
	os.WriteFile(path+".note", []byte("HugePage allocation for Alfannan secure memory\n"), 0644)
}

func (he *HugePagesEngine) GetTotalHugePages() int64 {
	he.mu.RLock()
	defer he.mu.RUnlock()
	return he.totalHuge
}

func (he *HugePagesEngine) GetStats() map[string]interface{} {
	he.mu.RLock()
	defer he.mu.RUnlock()
	return map[string]interface{}{
		"running":    he.running,
		"total":      he.totalHuge,
		"free":       he.freeHuge,
		"page_size":  he.pageSizeKb,
		"alerts":     he.alerts,
		"changes":    he.changes,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
