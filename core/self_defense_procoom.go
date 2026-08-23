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

type ProcOOMEngine struct {
	mu          sync.RWMutex
	running     bool
	stopCh      chan struct{}
	oomScores   map[int]int
	alerts      int64
	highScore   int
}

var GlobalProcOOM *ProcOOMEngine

func InitProcOOMEngine() *ProcOOMEngine {
	p := &ProcOOMEngine{
		stopCh:    make(chan struct{}),
		oomScores: make(map[int]int),
	}
	GlobalProcOOM = p
	return p
}

func (pe *ProcOOMEngine) Start() {
	pe.mu.Lock()
	defer pe.mu.Unlock()
	if pe.running {
		return
	}
	pe.running = true
	go pe.loop()
}

func (pe *ProcOOMEngine) loop() {
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-pe.stopCh:
			return
		case <-ticker.C:
			pe.checkScores()
		}
	}
}

func (pe *ProcOOMEngine) checkScores() {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return
	}

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}

		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid == 0 {
			continue
		}

		data, err := os.ReadFile(fmt.Sprintf("/proc/%d/oom_score", pid))
		if err != nil {
			continue
		}

		score, err := strconv.Atoi(strings.TrimSpace(string(data)))
		if err != nil {
			continue
		}

		pe.mu.Lock()
		pe.oomScores[pid] = score
		if score > pe.highScore {
			pe.highScore = score
		}
		if score > 500 {
			pe.alerts++
		}
		pe.mu.Unlock()
	}
}

func (pe *ProcOOMEngine) GetScore(pid int) int {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	return pe.oomScores[pid]
}

func (pe *ProcOOMEngine) SetScore(pid, score int) {
	path := fmt.Sprintf("/proc/%d/oom_score_adj", pid)
	os.WriteFile(path, []byte(fmt.Sprintf("%d\n", score)), 0644)
	pe.mu.Lock()
	pe.oomScores[pid] = score
	pe.mu.Unlock()
}

func (pe *ProcOOMEngine) Protect(pid int) {
	pe.SetScore(pid, -1000)
}

func (pe *ProcOOMEngine) Sacrifice(pid int) {
	pe.SetScore(pid, 1000)
}

func (pe *ProcOOMEngine) HighScorePIDs() []int {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	var pids []int
	for pid, score := range pe.oomScores {
		if score > 500 {
			pids = append(pids, pid)
		}
	}
	return pids
}

func (pe *ProcOOMEngine) GetStats() map[string]interface{} {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	return map[string]interface{}{
		"running":    pe.running,
		"tracked":    len(pe.oomScores),
		"alerts":     pe.alerts,
		"high_score": pe.highScore,
	}
}

var _ = fmt.Sprintf
var _ = rand.Int
