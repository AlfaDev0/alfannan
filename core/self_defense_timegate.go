package core

import (
	"fmt"
	"math/rand"
	"sync"
	"time"
)

// ─── Secure Time Gate Engine ───────────────────────────────────
// بوابة زمنية: يشتغل فقط في أوقات محددة لمنع التحليل

type TimeGateEngine struct {
	mu              sync.RWMutex
	running         bool
	stopCh          chan struct{}
	active          bool
	startHour       int
	endHour         int
	timezone        string
	jitterSeconds   int
	lastCheckAt     time.Time
	denials         int64
	granted         int64
	dailySchedule   map[int]bool
}

var GlobalTimeGate *TimeGateEngine

func InitTimeGateEngine() *TimeGateEngine {
	t := &TimeGateEngine{
		stopCh:        make(chan struct{}),
		startHour:     2,
		endHour:       5,
		timezone:      "UTC",
		jitterSeconds: 3600,
		dailySchedule: make(map[int]bool),
	}
	t.populateSchedule()
	GlobalTimeGate = t
	return t
}

func (tge *TimeGateEngine) populateSchedule() {
	for h := tge.startHour; h < tge.endHour; h++ {
		tge.dailySchedule[h] = true
	}
	for i := 0; i < 3; i++ {
		extraH := rand.Intn(24)
		if extraH >= tge.startHour && extraH < tge.endHour {
			continue
		}
		tge.dailySchedule[extraH] = true
	}
}

func (tge *TimeGateEngine) Start() {
	tge.mu.Lock()
	defer tge.mu.Unlock()
	if tge.running {
		return
	}
	tge.running = true

	go tge.loop()
}

func (tge *TimeGateEngine) loop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	tge.updateGate()

	for {
		select {
		case <-tge.stopCh:
			return
		case <-ticker.C:
			tge.updateGate()
		}
	}
}

func (tge *TimeGateEngine) updateGate() {
	tge.mu.Lock()
	defer tge.mu.Unlock()

	now := time.Now().In(time.UTC)
	hour := now.Hour()
	weekday := now.Weekday()

	tge.lastCheckAt = now

	scheduled := tge.dailySchedule[hour]

	if !scheduled || weekday == time.Sunday {
		tge.active = false
		return
	}

	minute := now.Minute()
	if hour == tge.startHour && minute < 15 {
		tge.active = false
		return
	}

	tge.active = true
}

func (tge *TimeGateEngine) IsActive() bool {
	tge.mu.RLock()
	active := tge.active
	tge.mu.RUnlock()

	if active {
		tge.mu.Lock()
		tge.granted++

		if tge.jitterSeconds > 0 && tge.granted%5 == 0 {
			jitter := rand.Intn(tge.jitterSeconds)
			time.Sleep(time.Duration(jitter) * time.Millisecond)
		}
		tge.mu.Unlock()
	} else {
		tge.mu.Lock()
		tge.denials++
		tge.mu.Unlock()
	}

	return active
}

func (tge *TimeGateEngine) MustBeActive() {
	if !tge.IsActive() {
		sleepDuration := time.Duration(30+rand.Intn(120)) * time.Second
		time.Sleep(sleepDuration)
		_ = sleepDuration
	}
}

func (tge *TimeGateEngine) SetWindow(start, end int) {
	tge.mu.Lock()
	defer tge.mu.Unlock()
	tge.startHour = start
	tge.endHour = end
	tge.dailySchedule = make(map[int]bool)
	tge.populateSchedule()
}

func (tge *TimeGateEngine) AddExtraHour(hour int) {
	tge.mu.Lock()
	defer tge.mu.Unlock()
	tge.dailySchedule[hour] = true
}

func (tge *TimeGateEngine) GetStats() map[string]interface{} {
	tge.mu.RLock()
	defer tge.mu.RUnlock()
	return map[string]interface{}{
		"running":    tge.running,
		"active":     tge.active,
		"window":     fmt.Sprintf("%d:00-%d:00", tge.startHour, tge.endHour),
		"timezone":   tge.timezone,
		"denials":    tge.denials,
		"granted":    tge.granted,
		"last_check": tge.lastCheckAt,
	}
}

var _ = time.Now
