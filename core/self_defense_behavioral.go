package core

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"time"
)

// ─── Behavioral Normalization Engine ──────────────────────────
// محاكاة سلوك المستخدم الطبيعي والنشاط النظامي العادي

type BehavioralEngine struct {
	mu          sync.RWMutex
	running     bool
	stopCh      chan struct{}
	profile     string
	activityLvl float64
	lastAction  time.Time
	actionCount int
	patterns    []string
	rng         *cryptoRandSource
}

type UserActivity struct {
	Timestamp   time.Time `json:"ts"`
	Action      string    `json:"action"`
	Duration    int       `json:"duration_ms"`
	ProcessName string    `json:"proc"`
	PID         int       `json:"pid"`
}

type cryptoRandSource struct{}

func (c *cryptoRandSource) Int63() int64 {
	b := make([]byte, 8)
	rand.Read(b)
	return int64(binary.BigEndian.Uint64(b) & math.MaxInt64)
}

func (c *cryptoRandSource) Seed(seed int64) {}

var GlobalBehavioral *BehavioralEngine

var normalActivities = []string{
	"file_read", "file_write", "network_dns", "network_http",
	"process_list", "keyboard_input", "mouse_move", "screenshot",
	"clipboard_read", "registry_query", "cpu_calc", "memory_read",
}

var weekdayPatterns = map[string][]int{
	"morning":   {8, 9, 10, 11},
	"afternoon": {12, 13, 14, 15, 16},
	"evening":   {17, 18, 19, 20},
	"night":     {21, 22, 23},
}

func InitBehavioralEngine() *BehavioralEngine {
	e := &BehavioralEngine{
		stopCh:      make(chan struct{}),
		activityLvl: 0.5,
		patterns:    normalActivities,
		rng:         &cryptoRandSource{},
	}
	GlobalBehavioral = e
	return e
}

func (be *BehavioralEngine) Start() {
	be.mu.Lock()
	defer be.mu.Unlock()
	if be.running {
		return
	}
	be.running = true
	be.calibrateActivityLevel()
	go be.loop()
}

func (be *BehavioralEngine) calibrateActivityLevel() {
	hour := time.Now().Hour()
	switch {
	case hour >= 8 && hour < 12:
		be.activityLvl = 0.7
	case hour >= 12 && hour < 14:
		be.activityLvl = 0.4
	case hour >= 14 && hour < 18:
		be.activityLvl = 0.8
	default:
		be.activityLvl = 0.3
	}
}

func (be *BehavioralEngine) loop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-be.stopCh:
			return
		case <-ticker.C:
			be.performNormalActivity()
		}
	}
}

func (be *BehavioralEngine) performNormalActivity() {
	if !be.shouldAct() {
		return
	}

	activity := be.selectActivity()
	be.executeActivity(activity)
}

func (be *BehavioralEngine) shouldAct() bool {
	be.mu.Lock()
	defer be.mu.Unlock()

	be.calibrateActivityLevel()
	prob := be.activityLvl

	b := make([]byte, 1)
	rand.Read(b)
	return float64(b[0])/255.0 < prob
}

func (be *BehavioralEngine) selectActivity() string {
	b := make([]byte, 4)
	rand.Read(b)
	idx := int(binary.BigEndian.Uint32(b)) % len(be.patterns)
	return be.patterns[idx]
}

func (be *BehavioralEngine) executeActivity(activity string) {
	be.mu.Lock()
	be.actionCount++
	be.lastAction = time.Now()
	be.mu.Unlock()

	switch activity {
	case "file_read":
		be.fakeFileRead()
	case "file_write":
		be.fakeFileWrite()
	case "network_dns":
		be.fakeDNSQuery()
	case "process_list":
		be.fakeProcessList()
	case "cpu_calc":
		be.fakeCPULoad()
	case "memory_read":
		be.fakeMemoryAccess()
	}
}

// 1. Fake File System Activity
func (be *BehavioralEngine) fakeFileRead() {
	paths := []string{
		"/etc/passwd", "/etc/hostname", "/etc/resolv.conf",
		"/proc/uptime", "/proc/loadavg", "/proc/stat",
		"/proc/meminfo", "/proc/cpuinfo",
	}
	b := make([]byte, 4)
	rand.Read(b)
	path := paths[int(binary.BigEndian.Uint32(b))%len(paths)]
	os.ReadFile(path)
}

func (be *BehavioralEngine) fakeFileWrite() {
	tmpDir := os.TempDir()
	b := make([]byte, 8)
	rand.Read(b)
	fakePath := filepath.Join(tmpDir, fmt.Sprintf(".cache_%x", b))
	data := make([]byte, 32+int(b[0])%256)
	rand.Read(data)
	os.WriteFile(fakePath, data, 0644)
	go func() {
		time.Sleep(5 * time.Second)
		os.Remove(fakePath)
	}()
}

// 2. Fake DNS Queries (normal system lookups)
func (be *BehavioralEngine) fakeDNSQuery() {
	domains := []string{
		"google.com", "github.com", "debian.org",
		"ubuntu.com", "docker.com", "golang.org",
	}
	b := make([]byte, 4)
	rand.Read(b)
	domain := domains[int(binary.BigEndian.Uint32(b))%len(domains)]
	exec.Command("nslookup", domain).Start()
}

// 3. Fake Process List
func (be *BehavioralEngine) fakeProcessList() {
	exec.Command("ps", "aux").Start()
	exec.Command("top", "-bn1").Start()
}

// 4. Fake CPU Load (legitimate calculation)
func (be *BehavioralEngine) fakeCPULoad() {
	start := time.Now()
	result := 0.0
	for i := 0; i < 1000000; i++ {
		result += math.Sin(float64(i)) * math.Cos(float64(i))
	}
	runtime.KeepAlive(result)
	_ = time.Since(start)
}

// 5. Fake Memory Access
func (be *BehavioralEngine) fakeMemoryAccess() {
	size := 1024 * 1024
	data := make([]byte, size)
	rand.Read(data)
	for i := 0; i < len(data); i += 4096 {
		data[i] ^= 0xFF
	}
	runtime.KeepAlive(data)
}

// 6. Generate Normal /proc Activity
func (be *BehavioralEngine) emitProcNoise() {
	pid := os.Getpid()
	procPaths := []string{
		fmt.Sprintf("/proc/%d/status", pid),
		fmt.Sprintf("/proc/%d/stat", pid),
		fmt.Sprintf("/proc/%d/maps", pid),
	}
	for _, path := range procPaths {
		os.ReadFile(path)
	}
}

// 7. Simulate User Working Hours Pattern
func (be *BehavioralEngine) IsWorkingHours() bool {
	hour := time.Now().Hour()
	return hour >= 8 && hour <= 18
}

func (be *BehavioralEngine) IsLunchTime() bool {
	hour := time.Now().Hour()
	return hour >= 12 && hour <= 13
}

func (be *BehavioralEngine) GetStats() map[string]interface{} {
	be.mu.RLock()
	defer be.mu.RUnlock()
	return map[string]interface{}{
		"activity_lvl": be.activityLvl,
		"actions":     be.actionCount,
		"profile":     be.profile,
		"last_action": be.lastAction,
	}
}

var _ = time.Since
