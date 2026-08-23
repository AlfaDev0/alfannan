package core

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type ClusterRole string

const (
	RoleLeader   ClusterRole = "leader"
	RoleFollower ClusterRole = "follower"
	RoleCandidate ClusterRole = "candidate"
)

type RaftState struct {
	CurrentTerm int         `json:"current_term"`
	VotedFor    string      `json:"voted_for"`
	CommitIndex int         `json:"commit_index"`
	LastApplied int         `json:"last_applied"`
	State       ClusterRole `json:"state"`
	LeaderID    string      `json:"leader_id"`
}

type RaftLogEntry struct {
	Index     int                    `json:"index"`
	Term      int                    `json:"term"`
	Command   string                 `json:"command"`
	Data      map[string]interface{} `json:"data"`
	Timestamp time.Time              `json:"timestamp"`
}

type HighAvailability struct {
	mu          sync.RWMutex
	nodeID      string
	peers       map[string]string // peerID -> address
	state       *RaftState
	log         []RaftLogEntry
	commitCh    chan struct{}
	heartbeatCh chan struct{}
	stopCh      chan struct{}
	dataDir     string
	ready       bool
}

var GlobalHA *HighAvailability

func init() {
	homeDir, _ := os.UserHomeDir()
	dataDir := filepath.Join(homeDir, ".alfannan", "ha")
	os.MkdirAll(dataDir, 0700)
	GlobalHA = NewHA(dataDir)
}

func NewHA(dataDir string) *HighAvailability {
	ha := &HighAvailability{
		nodeID:      generateID()[:8],
		peers:       make(map[string]string),
		state:       &RaftState{State: RoleFollower},
		log:         make([]RaftLogEntry, 0),
		commitCh:    make(chan struct{}, 100),
		heartbeatCh: make(chan struct{}, 100),
		stopCh:      make(chan struct{}),
		dataDir:     dataDir,
	}
	ha.loadState()
	return ha
}

func (ha *HighAvailability) AddPeer(id, addr string) {
	ha.mu.Lock()
	ha.peers[id] = addr
	ha.mu.Unlock()
	fmt.Printf("  %sHA peer added: %s @ %s%s\n", Cyan, id, addr, Reset)
}

func (ha *HighAvailability) RemovePeer(id string) {
	ha.mu.Lock()
	delete(ha.peers, id)
	ha.mu.Unlock()
}

func (ha *HighAvailability) StartElection() {
	ha.mu.Lock()
	ha.state.CurrentTerm++
	ha.state.State = RoleCandidate
	ha.state.VotedFor = ha.nodeID
	ha.mu.Unlock()

	votes := 1
	peers := ha.GetPeers()
	for _, addr := range peers {
		if ha.requestVote(addr) {
			votes++
		}
	}

	ha.mu.Lock()
	if votes > len(peers)/2 {
		ha.state.State = RoleLeader
		ha.state.LeaderID = ha.nodeID
		fmt.Printf("  %sElected leader (term %d, %d votes)%s\n", Green, ha.state.CurrentTerm, votes, Reset)
		go ha.startHeartbeat()
	} else {
		ha.state.State = RoleFollower
		fmt.Printf("  %sElection lost (term %d, %d votes)%s\n", Yellow, ha.state.CurrentTerm, votes, Reset)
	}
	ha.mu.Unlock()
	ha.saveState()
}

func (ha *HighAvailability) requestVote(addr string) bool {
	client := &http.Client{Timeout: 5 * time.Second}
	payload := map[string]interface{}{
		"term":         ha.state.CurrentTerm,
		"candidate_id": ha.nodeID,
	}
	data, _ := json.Marshal(payload)
	resp, err := client.Post("http://"+addr+"/api/v1/ha/vote", "application/json", strings.NewReader(string(data)))
	if err != nil {
		return false
	}
	defer resp.Body.Close()

	var result struct {
		VoteGranted bool `json:"vote_granted"`
	}
	json.NewDecoder(resp.Body).Decode(&result)
	return result.VoteGranted
}

func (ha *HighAvailability) startHeartbeat() {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			ha.mu.RLock()
			if ha.state.State != RoleLeader {
				ha.mu.RUnlock()
				return
			}
			peers := make(map[string]string)
			for id, addr := range ha.peers {
				peers[id] = addr
			}
			ha.mu.RUnlock()

			for id, addr := range peers {
				ha.sendHeartbeat(id, addr)
			}
		case <-ha.stopCh:
			return
		}
	}
}

func (ha *HighAvailability) sendHeartbeat(peerID, addr string) {
	client := &http.Client{Timeout: 3 * time.Second}
	payload := map[string]interface{}{
		"leader_id": ha.nodeID,
		"term":      ha.state.CurrentTerm,
		"commit":    ha.state.CommitIndex,
	}
	data, _ := json.Marshal(payload)
	resp, err := client.Post("http://"+addr+"/api/v1/ha/heartbeat", "application/json", strings.NewReader(string(data)))
	if err == nil {
		resp.Body.Close()
	}
	_ = peerID
}

func (ha *HighAvailability) AppendEntry(command string, data map[string]interface{}) {
	ha.mu.Lock()
	entry := RaftLogEntry{
		Index:     len(ha.log) + 1,
		Term:      ha.state.CurrentTerm,
		Command:   command,
		Data:      data,
		Timestamp: time.Now(),
	}
	ha.log = append(ha.log, entry)
	ha.state.CommitIndex = entry.Index
	ha.state.LastApplied = entry.Index
	ha.mu.Unlock()
	ha.saveState()

	ha.replicateToPeers(entry)
}

func (ha *HighAvailability) replicateToPeers(entry RaftLogEntry) {
	peers := ha.GetPeers()
	for _, addr := range peers {
		client := &http.Client{Timeout: 5 * time.Second}
		data, _ := json.Marshal(entry)
		resp, err := client.Post("http://"+addr+"/api/v1/ha/append", "application/json", strings.NewReader(string(data)))
		if err == nil {
			resp.Body.Close()
		}
	}
}

func (ha *HighAvailability) IsLeader() bool {
	ha.mu.RLock()
	defer ha.mu.RUnlock()
	return ha.state.State == RoleLeader
}

func (ha *HighAvailability) GetLeader() string {
	ha.mu.RLock()
	defer ha.mu.RUnlock()
	return ha.state.LeaderID
}

func (ha *HighAvailability) GetPeers() map[string]string {
	ha.mu.RLock()
	defer ha.mu.RUnlock()
	peers := make(map[string]string)
	for id, addr := range ha.peers {
		peers[id] = addr
	}
	return peers
}

func (ha *HighAvailability) GetState() *RaftState {
	ha.mu.RLock()
	defer ha.mu.RUnlock()
	return ha.state
}

func (ha *HighAvailability) IsReady() bool {
	ha.mu.RLock()
	defer ha.mu.RUnlock()
	return ha.ready
}

func (ha *HighAvailability) MarkReady() {
	ha.mu.Lock()
	ha.ready = true
	ha.mu.Unlock()
}

func (ha *HighAvailability) saveState() {
	statePath := filepath.Join(ha.dataDir, "raft_state.json")
	data, _ := json.Marshal(ha.state)
	os.WriteFile(statePath, data, 0600)

	logPath := filepath.Join(ha.dataDir, "raft_log.json")
	logData, _ := json.Marshal(ha.log)
	os.WriteFile(logPath, logData, 0600)
}

func (ha *HighAvailability) loadState() {
	statePath := filepath.Join(ha.dataDir, "raft_state.json")
	if data, err := os.ReadFile(statePath); err == nil {
		json.Unmarshal(data, ha.state)
	}

	logPath := filepath.Join(ha.dataDir, "raft_log.json")
	if data, err := os.ReadFile(logPath); err == nil {
		json.Unmarshal(data, &ha.log)
	}
}

func StartHAController(addr string, port int) {
	ha := GlobalHA
	mux := http.NewServeMux()

	mux.HandleFunc("/api/v1/ha/vote", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Term        int    `json:"term"`
			CandidateID string `json:"candidate_id"`
		}
		json.NewDecoder(r.Body).Decode(&req)

		ha.mu.Lock()
		granted := false
		if req.Term > ha.state.CurrentTerm {
			ha.state.CurrentTerm = req.Term
			ha.state.VotedFor = req.CandidateID
			ha.state.State = RoleFollower
			granted = true
		}
		ha.saveState()
		ha.mu.Unlock()

		json.NewEncoder(w).Encode(map[string]bool{"vote_granted": granted})
	})

	mux.HandleFunc("/api/v1/ha/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		var hb struct {
			LeaderID string `json:"leader_id"`
			Term     int    `json:"term"`
			Commit   int    `json:"commit"`
		}
		json.NewDecoder(r.Body).Decode(&hb)

		ha.mu.Lock()
		if hb.Term >= ha.state.CurrentTerm {
			ha.state.LeaderID = hb.LeaderID
			ha.state.CurrentTerm = hb.Term
			if ha.state.State != RoleFollower {
				ha.state.State = RoleFollower
			}
		}
		ha.mu.Unlock()

		json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	})

	mux.HandleFunc("/api/v1/ha/append", func(w http.ResponseWriter, r *http.Request) {
		var entry RaftLogEntry
		json.NewDecoder(r.Body).Decode(&entry)

		ha.mu.Lock()
		ha.log = append(ha.log, entry)
		ha.state.CommitIndex = entry.Index
		ha.state.LastApplied = entry.Index
		ha.saveState()
		ha.mu.Unlock()

		json.NewEncoder(w).Encode(map[string]string{"status": "appended"})
	})

	mux.HandleFunc("/api/v1/ha/status", func(w http.ResponseWriter, r *http.Request) {
		ha.mu.RLock()
		status := map[string]interface{}{
			"node_id": ha.nodeID,
			"state":   ha.state.State,
			"term":    ha.state.CurrentTerm,
			"leader":  ha.state.LeaderID,
			"peers":   len(ha.peers),
			"log":     len(ha.log),
			"ready":   ha.ready,
		}
		ha.mu.RUnlock()
		json.NewEncoder(w).Encode(status)
	})

	addrStr := fmt.Sprintf("%s:%d", addr, port)
	fmt.Printf("  %sHA Controller listening on %s%s\n", Green, addrStr, Reset)
	http.ListenAndServe(addrStr, mux)
}

func PrintHAStatus() {
	state := GlobalHA.GetState()
	peers := GlobalHA.GetPeers()

	fmt.Printf("\n  %sHigh Availability Cluster%s\n", Bold+Cyan, Reset)
	fmt.Printf("  %s\n", strings.Repeat("═", 50))
	fmt.Printf("  Node ID:  %s\n", GlobalHA.nodeID)
	fmt.Printf("  State:    ")
	switch state.State {
	case RoleLeader:
		fmt.Printf("%s%s%s\n", Green, state.State, Reset)
	case RoleFollower:
		fmt.Printf("%s%s%s\n", Cyan, state.State, Reset)
	default:
		fmt.Printf("%s%s%s\n", Yellow, state.State, Reset)
	}
	fmt.Printf("  Term:     %d\n", state.CurrentTerm)
	fmt.Printf("  Leader:   %s\n", state.LeaderID)
	fmt.Printf("  Peers:    %d\n", len(peers))
	fmt.Printf("  Log:      %d entries\n", len(GlobalHA.log))
	fmt.Printf("  Ready:    %v\n", GlobalHA.IsReady())
	if len(peers) > 0 {
		fmt.Println()
		fmt.Printf("  %sPeers:%s\n", Bold, Reset)
		for id, addr := range peers {
			fmt.Printf("    %s -> %s\n", Cyan+id+Reset, addr)
		}
	}
	fmt.Println()
}
