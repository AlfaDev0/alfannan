package core

import (
	"math"
	"math/rand"
	"sync"
	"time"
)

type ThrottleState string

const (
	ThrottleNormal   ThrottleState = "normal"
	ThrottleAlert    ThrottleState = "alert"
	ThrottleBackoff  ThrottleState = "backoff"
	ThrottleCooldown ThrottleState = "cooldown"
)

type AdaptiveThrottle struct {
	mu sync.Mutex

	minDelay  time.Duration
	maxDelay  time.Duration
	baseDelay time.Duration
	current   time.Duration

	latencyWindow []time.Duration
	latencyIdx    int
	windowSize    int

	rateLimitHits    int
	serverErrHits    int
	consecutiveDrops int
	totalRequests    int64

	lastAdjustment time.Time
	state          ThrottleState

	rng *rand.Rand
}

func NewAdaptiveThrottle(baseDelayMS int) *AdaptiveThrottle {
	if baseDelayMS < 50 {
		baseDelayMS = 50
	}
	base := time.Duration(baseDelayMS) * time.Millisecond
	return &AdaptiveThrottle{
		minDelay:       base / 2,
		maxDelay:       base * 16,
		baseDelay:      base,
		current:        base,
		latencyWindow:  make([]time.Duration, 10),
		windowSize:     10,
		lastAdjustment: time.Now(),
		state:          ThrottleNormal,
		rng:            rand.New(rand.NewSource(time.Now().UnixNano())),
	}
}

func (at *AdaptiveThrottle) RecordRequest(elapsed time.Duration, statusCode int) {
	at.mu.Lock()
	defer at.mu.Unlock()

	at.totalRequests++
	at.latencyWindow[at.latencyIdx%at.windowSize] = elapsed
	at.latencyIdx++

	switch {
	case statusCode == 429:
		at.rateLimitHits++
		at.consecutiveDrops++
	case statusCode >= 500:
		at.serverErrHits++
		at.consecutiveDrops++
	case statusCode == 0 || statusCode == -1:
		at.consecutiveDrops++
	default:
		at.consecutiveDrops = 0
	}

	if time.Since(at.lastAdjustment) > time.Duration(at.windowSize)*at.current {
		at.adjust()
		at.lastAdjustment = time.Now()
	}
}

func (at *AdaptiveThrottle) WaitDelay() time.Duration {
	at.mu.Lock()
	defer at.mu.Unlock()

	delay := at.current
	jitter := time.Duration(at.rng.Int63n(int64(delay) / 4))
	delay += jitter

	return delay
}

func (at *AdaptiveThrottle) Sleep() {
	delay := at.WaitDelay()
	time.Sleep(delay)
}

func (at *AdaptiveThrottle) State() ThrottleState {
	at.mu.Lock()
	defer at.mu.Unlock()
	return at.state
}

func (at *AdaptiveThrottle) Stats() map[string]interface{} {
	at.mu.Lock()
	defer at.mu.Unlock()

	avgLatency := time.Duration(0)
	count := 0
	for _, l := range at.latencyWindow {
		if l > 0 {
			avgLatency += l
			count++
		}
	}
	if count > 0 {
		avgLatency /= time.Duration(count)
	}

	return map[string]interface{}{
		"state":             string(at.state),
		"current_delay_ms":  at.current.Milliseconds(),
		"min_delay_ms":      at.minDelay.Milliseconds(),
		"max_delay_ms":      at.maxDelay.Milliseconds(),
		"avg_latency_ms":    avgLatency.Milliseconds(),
		"rate_limit_hits":   at.rateLimitHits,
		"server_errors":     at.serverErrHits,
		"total_requests":    at.totalRequests,
		"consecutive_drops": at.consecutiveDrops,
	}
}

func (at *AdaptiveThrottle) adjust() {
	avgLatency := at.averageLatency()
	latencyRatio := float64(avgLatency) / float64(at.baseDelay)

	rateLimitPressure := at.rateLimitHits > 0 && int64(at.rateLimitHits) > at.totalRequests/20
	serverErrPressure := at.serverErrHits > 0 && int64(at.serverErrHits) > at.totalRequests/20

	switch {
	case at.rateLimitHits > 0 && at.consecutiveDrops > 2:
		at.state = ThrottleBackoff
		at.current = time.Duration(math.Min(
			float64(at.current)*2.5,
			float64(at.maxDelay),
		))
		at.rateLimitHits = 0

	case at.consecutiveDrops > 5:
		at.state = ThrottleBackoff
		at.current = time.Duration(math.Min(
			float64(at.current)*2,
			float64(at.maxDelay),
		))

	case latencyRatio > 3.0 && at.totalRequests > 10:
		at.state = ThrottleAlert
		at.current = time.Duration(math.Min(
			float64(at.current)*1.5,
			float64(at.maxDelay),
		))

	case latencyRatio > 2.0 && at.totalRequests > 5:
		at.state = ThrottleAlert
		at.current = time.Duration(math.Min(
			float64(at.current)*1.2,
			float64(at.maxDelay),
		))

	case rateLimitPressure || serverErrPressure:
		at.state = ThrottleCooldown
		at.current = time.Duration(math.Min(
			float64(at.current)*2,
			float64(at.maxDelay),
		))

	case latencyRatio < 0.5 && at.current > at.minDelay && at.consecutiveDrops == 0:
		at.state = ThrottleNormal
		at.current = time.Duration(math.Max(
			float64(at.current)*0.85,
			float64(at.minDelay),
		))

	case latencyRatio < 0.8 && at.current > at.minDelay:
		at.state = ThrottleNormal
		at.current = time.Duration(math.Max(
			float64(at.current)*0.95,
			float64(at.minDelay),
		))

	default:
		if at.current > at.baseDelay && at.consecutiveDrops == 0 {
			at.current = time.Duration(math.Max(
				float64(at.current)*0.98,
				float64(at.baseDelay),
			))
		}
	}
}

func (at *AdaptiveThrottle) averageLatency() time.Duration {
	var total time.Duration
	var count int
	for _, l := range at.latencyWindow {
		if l > 0 {
			total += l
			count++
		}
	}
	if count == 0 {
		return at.baseDelay
	}
	return total / time.Duration(count)
}
