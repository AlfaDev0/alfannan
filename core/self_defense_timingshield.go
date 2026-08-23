package core

import (
	"fmt"
	"math/rand"
	"sync"
	"time"
)

// ─── Timing Shield Engine ──────────────────────────────────────
// كشف هجمات التوقيت والتحليل الزمني، تشويش التوقيت

type TimingShieldEngine struct {
	mu              sync.RWMutex
	running         bool
	stopCh          chan struct{}
	jitterMin       time.Duration
	jitterMax       time.Duration
	speedChecks     int64
	anomalies       int64
	lastCheck       time.Time
	baseSpeed       time.Duration
	lastSpeedCheck  time.Time
}

var GlobalTimingShield *TimingShieldEngine

func InitTimingShieldEngine() *TimingShieldEngine {
	t := &TimingShieldEngine{
		stopCh:    make(chan struct{}),
		jitterMin: 10 * time.Millisecond,
		jitterMax: 500 * time.Millisecond,
	}
	GlobalTimingShield = t
	return t
}

func (ts *TimingShieldEngine) Start() {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if ts.running {
		return
	}
	ts.running = true

	go ts.loop()
}

func (ts *TimingShieldEngine) loop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ts.stopCh:
			return
		case <-ticker.C:
			ts.measureSpeed()
		}
	}
}

func (ts *TimingShieldEngine) Stop() {
	close(ts.stopCh)
	ts.mu.Lock()
	ts.running = false
	ts.mu.Unlock()
}

func (ts *TimingShieldEngine) measureSpeed() {
	start := time.Now()

	for i := 0; i < 1000; i++ {
		time.Now().UnixNano()
	}

	elapsed := time.Since(start)

	ts.mu.Lock()
	ts.speedChecks++

	if ts.baseSpeed == 0 {
		ts.baseSpeed = elapsed
		ts.lastSpeedCheck = time.Now()
		ts.mu.Unlock()
		return
	}

	ratio := float64(elapsed) / float64(ts.baseSpeed)
	if ratio > 5.0 || ratio < 0.2 {
		ts.anomalies++
	}

	ts.baseSpeed = (ts.baseSpeed + elapsed) / 2
	ts.lastSpeedCheck = time.Now()
	ts.mu.Unlock()
}

func (ts *TimingShieldEngine) Jitter() {
	ts.mu.RLock()
	min := ts.jitterMin
	max := ts.jitterMax
	ts.mu.RUnlock()

	jitter := time.Duration(rand.Int63n(int64(max - min)))
	time.Sleep(min + jitter)
}

func (ts *TimingShieldEngine) JitterRange(min, max time.Duration) {
	jitter := time.Duration(rand.Int63n(int64(max - min)))
	time.Sleep(min + jitter)
}

func (ts *TimingShieldEngine) RandomDelay() {
	delay := time.Duration(50+rand.Intn(950)) * time.Millisecond
	time.Sleep(delay)
}

func (ts *TimingShieldEngine) ShieldOperation(fn func()) {
	ts.Jitter()
	fn()
	ts.Jitter()
}

func (ts *TimingShieldEngine) DetectSpeedChange() bool {
	ts.mu.RLock()
	anomalies := ts.anomalies
	ts.mu.RUnlock()
	return anomalies > 3
}

func (ts *TimingShieldEngine) WasTestedRecently() bool {
	ts.mu.RLock()
	defer ts.mu.RUnlock()
	return time.Since(ts.lastSpeedCheck) < 30*time.Second
}

func (ts *TimingShieldEngine) GetStats() map[string]interface{} {
	ts.mu.RLock()
	defer ts.mu.RUnlock()
	return map[string]interface{}{
		"running":       ts.running,
		"speed_checks":  ts.speedChecks,
		"anomalies":     ts.anomalies,
		"base_speed":    ts.baseSpeed.String(),
		"jitter_range":  fmt.Sprintf("%s-%s", ts.jitterMin, ts.jitterMax),
	}
}
