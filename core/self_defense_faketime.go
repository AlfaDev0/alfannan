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

type FakeTimeEngine struct {
	mu              sync.RWMutex
	running         bool
	stopCh          chan struct{}
	drift           time.Duration
	originalRtcTime int64
	adjustments     int64
	alerts          int64
	lastAlert       time.Time
}

var GlobalFakeTime *FakeTimeEngine

func InitFakeTimeEngine() *FakeTimeEngine {
	f := &FakeTimeEngine{stopCh: make(chan struct{})}
	GlobalFakeTime = f
	return f
}

func (fe *FakeTimeEngine) Start() {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	if fe.running {
		return
	}
	fe.running = true
	fe.readRTC()
	go fe.loop()
}

func (fe *FakeTimeEngine) loop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-fe.stopCh:
			return
		case <-ticker.C:
			fe.checkRTC()
		}
	}
}

func (fe *FakeTimeEngine) readRTC() {
	data, err := os.ReadFile("/sys/class/rtc/rtc0/since_epoch")
	if err != nil {
		return
	}
	secs, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return
	}
	fe.originalRtcTime = secs
}

func (fe *FakeTimeEngine) checkRTC() {
	data, err := os.ReadFile("/sys/class/rtc/rtc0/since_epoch")
	if err != nil {
		return
	}
	current, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
	if err != nil {
		return
	}

	fe.mu.Lock()
	defer fe.mu.Unlock()

	if fe.originalRtcTime != 0 && current-fe.originalRtcTime > 60 {
		fe.alerts++
		fe.lastAlert = time.Now()
		fe.adjustments++
	}
}

func (fe *FakeTimeEngine) SetDrift(d time.Duration) {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	fe.drift = d
}

func (fe *FakeTimeEngine) Now() time.Time {
	fe.mu.RLock()
	defer fe.mu.RUnlock()
	return time.Now().Add(fe.drift)
}

func (fe *FakeTimeEngine) WriteFakeRTC(path string) {
	fakeTime := time.Now().Add(-24 * time.Duration(rand.Intn(365)) * time.Hour)
	os.WriteFile(path, []byte(fmt.Sprintf("%d\n", fakeTime.Unix())), 0644)
}

func (fe *FakeTimeEngine) WriteFakeTimezone(path string) {
	zones := []string{
		"UTC0",
		"EST5EDT",
		"PST8PDT",
		"CET-1CEST",
		"JST-9",
	}
	zone := zones[rand.Intn(len(zones))]
	os.WriteFile(path, []byte(zone+"\n"), 0644)
}

func (fe *FakeTimeEngine) SetSystemTime(t time.Time) error {
	os.WriteFile("/sys/class/rtc/rtc0/since_epoch", []byte(fmt.Sprintf("%d\n", t.Unix())), 0644)
	os.Chtimes("/etc/adjtime", t, t)
	return nil
}

func (fe *FakeTimeEngine) GetStats() map[string]interface{} {
	fe.mu.RLock()
	defer fe.mu.RUnlock()
	return map[string]interface{}{
		"running":         fe.running,
		"drift_seconds":   fe.drift.Seconds(),
		"adjustments":     fe.adjustments,
		"alerts":          fe.alerts,
		"last_alert":      fe.lastAlert,
		"original_rtc":    fe.originalRtcTime,
	}
}

var _ = fmt.Sprintf
