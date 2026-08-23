package core

import (
	"encoding/binary"
	"fmt"
	"math"
	"os"
	"runtime"
	"sync"
	"time"
)

// ─── Anomaly Detection Engine ─────────────────────────────────
// كشف الشذوذ الإحصائي - تحليل سلوك البيئة لاكتشاف التحليل

type AnomalyEngine struct {
	mu           sync.RWMutex
	running      bool
	stopCh       chan struct{}
	baseline     SystemBaseline
	current      SystemSnapshot
	anomalies    []AnomalyEvent
	threshold    float64
	sensitivity  float64
}

type SystemBaseline struct {
	cpuSamples    []float64
	memSamples    []float64
	uptimeSamples []float64
	procSamples   []int
	startTime     time.Time
	sampleCount   int
}

type SystemSnapshot struct {
	cpuPercent  float64
	memBytes    uint64
	uptimeSec   float64
	procCount   int
	goroutines  int
	timestamp   time.Time
}

type AnomalyEvent struct {
	Metric    string  `json:"metric"`
	Value     float64 `json:"value"`
	Expected  float64 `json:"expected"`
	Deviation float64 `json:"deviation"`
	Severity  string  `json:"severity"`
	Time      time.Time `json:"time"`
}

var GlobalAnomaly *AnomalyEngine

func InitAnomalyEngine() *AnomalyEngine {
	a := &AnomalyEngine{
		stopCh:      make(chan struct{}),
		threshold:   2.5,
		sensitivity: 1.0,
		baseline: SystemBaseline{
			startTime: time.Now(),
		},
	}
	GlobalAnomaly = a
	return a
}

func (ae *AnomalyEngine) Start() {
	ae.mu.Lock()
	defer ae.mu.Unlock()
	if ae.running {
		return
	}
	ae.running = true
	go ae.collectBaseline()
	go ae.loop()
}

func (ae *AnomalyEngine) loop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ae.stopCh:
			return
		case <-ticker.C:
			ae.snapshot()
			ae.detectAnomalies()
		}
	}
}

// 1. Collect Baseline (first 5 minutes)
func (ae *AnomalyEngine) collectBaseline() {
	for i := 0; i < 10; i++ {
		ae.snapshot()
		ae.addToBaseline()
		time.Sleep(30 * time.Second)
	}
}

func (ae *AnomalyEngine) addToBaseline() {
	ae.mu.Lock()
	defer ae.mu.Unlock()

	snap := ae.current
	ae.baseline.cpuSamples = append(ae.baseline.cpuSamples, snap.cpuPercent)
	ae.baseline.memSamples = append(ae.baseline.memSamples, float64(snap.memBytes))
	ae.baseline.uptimeSamples = append(ae.baseline.uptimeSamples, snap.uptimeSec)
	ae.baseline.procSamples = append(ae.baseline.procSamples, snap.procCount)
	ae.baseline.sampleCount++
}

// 2. Take System Snapshot
func (ae *AnomalyEngine) snapshot() {
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)

	uptimeData, err := os.ReadFile("/proc/uptime")
	uptimeSec := 0.0
	if err == nil {
		fmt.Sscanf(string(uptimeData), "%f", &uptimeSec)
	}

	procCount := 0
	entries, _ := os.ReadDir("/proc")
	for _, e := range entries {
		if e.IsDir() && isNumeric(e.Name()) {
			procCount++
		}
	}

	ae.mu.Lock()
	ae.current = SystemSnapshot{
		cpuPercent: getCPUSample(),
		memBytes:   mem.Alloc,
		uptimeSec:  uptimeSec,
		procCount:  procCount,
		goroutines: runtime.NumGoroutine(),
		timestamp:  time.Now(),
	}
	ae.mu.Unlock()
}

func getCPUSample() float64 {
	before := readCPUTime()
	time.Sleep(100 * time.Millisecond)
	after := readCPUTime()

	if after <= before {
		return 0
	}

	elapsed := after - before
	percent := elapsed * 100 / float64(time.Millisecond*100)
	if percent > 100 {
		return 100
	}
	return percent
}

func readCPUTime() float64 {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0
	}
	var user, nice, system, idle, iowait, irq, softirq, steal float64
	fmt.Sscanf(string(data), "cpu %f %f %f %f %f %f %f %f",
		&user, &nice, &system, &idle, &iowait, &irq, &softirq, &steal)
	return user + nice + system + idle + iowait + irq + softirq + steal
}

// 3. Detect Anomalies
func (ae *AnomalyEngine) detectAnomalies() {
	ae.mu.Lock()
	defer ae.mu.Unlock()

	if ae.baseline.sampleCount < 3 {
		return
	}

	checks := []struct {
		name   string
		value  float64
		mean   float64
		stddev float64
	}{
		{"cpu", ae.current.cpuPercent,
			mean(ae.baseline.cpuSamples), stddev(ae.baseline.cpuSamples)},
		{"memory", float64(ae.current.memBytes),
			mean(ae.baseline.memSamples), stddev(ae.baseline.memSamples)},
		{"uptime", ae.current.uptimeSec,
			mean(ae.baseline.uptimeSamples), stddev(ae.baseline.uptimeSamples)},
		{"processes", float64(ae.current.procCount),
			meanF64(ae.baseline.procSamples), stddevF64(ae.baseline.procSamples)},
	}

	for _, check := range checks {
		if check.stddev == 0 {
			continue
		}
		zScore := math.Abs(check.value - check.mean) / check.stddev

		if zScore > ae.threshold*ae.sensitivity {
			severity := "low"
			if zScore > ae.threshold*2 {
				severity = "medium"
			}
			if zScore > ae.threshold*3 {
				severity = "high"
			}

			ae.anomalies = append(ae.anomalies, AnomalyEvent{
				Metric:    check.name,
				Value:     check.value,
				Expected:  check.mean,
				Deviation: zScore,
				Severity:  severity,
				Time:      time.Now(),
			})

			if len(ae.anomalies) > 100 {
				ae.anomalies = ae.anomalies[len(ae.anomalies)-100:]
			}
		}
	}
}

// 4. Risk Assessment
func (ae *AnomalyEngine) AssessRisk() float64 {
	ae.mu.RLock()
	defer ae.mu.RUnlock()

	if len(ae.anomalies) == 0 {
		return 0
	}

	recent := 0
	highSev := 0
	cutoff := time.Now().Add(-5 * time.Minute)

	for _, a := range ae.anomalies {
		if a.Time.After(cutoff) {
			recent++
			if a.Severity == "high" {
				highSev++
			}
		}
	}

	risk := float64(recent) * 0.1
	if highSev > 0 {
		risk += float64(highSev) * 0.3
	}

	if risk > 1.0 {
		risk = 1.0
	}
	return risk
}

// 5. Analysis Environment Detection
func (ae *AnomalyEngine) IsAnalysisEnvironment() bool {
	risk := ae.AssessRisk()
	anomalies := ae.GetRecentAnomalies(2 * time.Minute)

	highCount := 0
	for _, a := range anomalies {
		if a.Severity == "high" {
			highCount++
		}
	}

	return risk > 0.5 || highCount >= 3
}

func (ae *AnomalyEngine) GetRecentAnomalies(duration time.Duration) []AnomalyEvent {
	ae.mu.RLock()
	defer ae.mu.RUnlock()

	cutoff := time.Now().Add(-duration)
	var recent []AnomalyEvent
	for _, a := range ae.anomalies {
		if a.Time.After(cutoff) {
			recent = append(recent, a)
		}
	}
	return recent
}

func (ae *AnomalyEngine) GetStats() map[string]interface{} {
	ae.mu.RLock()
	defer ae.mu.RUnlock()
	return map[string]interface{}{
		"samples":     ae.baseline.sampleCount,
		"anomalies":   len(ae.anomalies),
		"risk":        ae.AssessRisk(),
		"goroutines":  ae.current.goroutines,
		"threshold":   ae.threshold,
	}
}

// ─── Statistics ───────────────────────────────────────────────

func mean(samples []float64) float64 {
	if len(samples) == 0 {
		return 0
	}
	sum := 0.0
	for _, s := range samples {
		sum += s
	}
	return sum / float64(len(samples))
}

func meanF64(samples []int) float64 {
	if len(samples) == 0 {
		return 0
	}
	sum := 0.0
	for _, s := range samples {
		sum += float64(s)
	}
	return sum / float64(len(samples))
}

func stddev(samples []float64) float64 {
	if len(samples) < 2 {
		return 0
	}
	m := mean(samples)
	var sumSq float64
	for _, s := range samples {
		diff := s - m
		sumSq += diff * diff
	}
	return math.Sqrt(sumSq / float64(len(samples)-1))
}

func stddevF64(samples []int) float64 {
	if len(samples) < 2 {
		return 0
	}
	m := meanF64(samples)
	var sumSq float64
	for _, s := range samples {
		diff := float64(s) - m
		sumSq += diff * diff
	}
	return math.Sqrt(sumSq / float64(len(samples)-1))
}

var _ = binary.BigEndian
var _ = math.Pi
