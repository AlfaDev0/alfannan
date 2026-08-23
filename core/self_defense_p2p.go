package core

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"
)

// ─── P2P Distributed Network ───────────────────────────────────
// شبكة ند-لند لا مركزية - بدون C2 مركزي

type PeerState int

const (
	PeerDisconnected PeerState = iota
	PeerConnecting
	PeerConnected
	PeerBanned
)

type PeerInfo struct {
	ID         string    `json:"id"`
	Addr       string    `json:"addr"`
	PublicKey  string    `json:"public_key"`
	Version    string    `json:"version"`
	LastSeen   time.Time `json:"last_seen"`
	State      PeerState `json:"state"`
	FailCount  int       `json:"fail_count"`
	latencyMs  int
}

type P2PNetwork struct {
	mu          sync.RWMutex
	nodeID      string
	listenAddr  string
	peers       map[string]*PeerInfo
	bootstrap   []string
	maxPeers    int
	running     bool
	stopCh      chan struct{}
	messages    chan P2PMessage
	listener    net.Listener
	secretKey   []byte
	msgCount    int64
}

type P2PMessage struct {
	From      string `json:"from"`
	To        string `json:"to"`
	Type      string `json:"type"`
	Payload   string `json:"payload"`
	Timestamp int64  `json:"timestamp"`
	Nonce     string `json:"nonce"`
	Signature string `json:"signature"`
}

type P2PCommand struct {
	Action string          `json:"action"`
	Params json.RawMessage `json:"params"`
}

var GlobalP2P *P2PNetwork

func InitP2PNetwork(listenAddr string, bootstrap []string) *P2PNetwork {
	nodeIDBytes := make([]byte, 16)
	rand.Read(nodeIDBytes)
	nodeID := hex.EncodeToString(nodeIDBytes)

	key := make([]byte, 32)
	rand.Read(key)

	n := &P2PNetwork{
		nodeID:     nodeID,
		listenAddr: listenAddr,
		peers:      make(map[string]*PeerInfo),
		bootstrap:  bootstrap,
		maxPeers:   20,
		stopCh:     make(chan struct{}),
		messages:   make(chan P2PMessage, 100),
		secretKey:  key,
	}
	GlobalP2P = n
	return n
}

func (pn *P2PNetwork) Start() error {
	pn.mu.Lock()
	defer pn.mu.Unlock()
	if pn.running {
		return nil
	}

	listener, err := net.Listen("tcp", pn.listenAddr)
	if err != nil {
		return fmt.Errorf("p2p listen: %w", err)
	}
	pn.listener = listener
	pn.running = true

	go pn.acceptLoop()
	go pn.connectToBootstrap()
	go pn.heartbeatLoop()

	return nil
}

func (pn *P2PNetwork) Stop() {
	pn.mu.Lock()
	defer pn.mu.Unlock()
	if !pn.running {
		return
	}
	pn.running = false
	close(pn.stopCh)
	if pn.listener != nil {
		pn.listener.Close()
	}
}

func (pn *P2PNetwork) acceptLoop() {
	for {
		conn, err := pn.listener.Accept()
		if err != nil {
			select {
			case <-pn.stopCh:
				return
			default:
				continue
			}
		}
		go pn.handleConnection(conn)
	}
}

func (pn *P2PNetwork) handleConnection(conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(30 * time.Second))

	var msg P2PMessage
	if err := json.NewDecoder(conn).Decode(&msg); err != nil {
		return
	}

	switch msg.Type {
	case "handshake":
		pn.handleHandshake(conn, &msg)
	case "heartbeat":
		pn.handleHeartbeat(conn, &msg)
	case "command":
		pn.handleCommand(conn, &msg)
	case "relay":
		pn.handleRelay(conn, &msg)
	}
}

func (pn *P2PNetwork) handleHandshake(conn net.Conn, msg *P2PMessage) {
	peer := &PeerInfo{
		ID:        msg.From,
		Addr:      conn.RemoteAddr().String(),
		PublicKey: msg.Payload,
		LastSeen:  time.Now(),
		State:     PeerConnected,
	}

	pn.mu.Lock()
	pn.peers[msg.From] = peer
	pn.mu.Unlock()

	response := P2PMessage{
		From:      pn.nodeID,
		To:        msg.From,
		Type:      "handshake_ack",
		Payload:   pn.nodeID,
		Timestamp: time.Now().UnixNano(),
	}
	json.NewEncoder(conn).Encode(response)
}

func (pn *P2PNetwork) handleHeartbeat(conn net.Conn, msg *P2PMessage) {
	pn.mu.Lock()
	if peer, ok := pn.peers[msg.From]; ok {
		peer.LastSeen = time.Now()
		peer.State = PeerConnected
	}
	pn.mu.Unlock()

	response := P2PMessage{
		From:      pn.nodeID,
		To:        msg.From,
		Type:      "heartbeat_ack",
		Timestamp: time.Now().UnixNano(),
	}
	json.NewEncoder(conn).Encode(response)
}

func (pn *P2PNetwork) handleCommand(conn net.Conn, msg *P2PMessage) {
	var cmd P2PCommand
	if err := json.Unmarshal([]byte(msg.Payload), &cmd); err != nil {
		return
	}

	result := pn.executeCommand(&cmd)

	response := P2PMessage{
		From:      pn.nodeID,
		To:        msg.From,
		Type:      "command_result",
		Payload:   result,
		Timestamp: time.Now().UnixNano(),
	}
	json.NewEncoder(conn).Encode(response)
}

func (pn *P2PNetwork) handleRelay(conn net.Conn, msg *P2PMessage) {
	forwardTo := msg.To
	pn.RelayMessage(forwardTo, msg)
}

func (pn *P2PNetwork) executeCommand(cmd *P2PCommand) string {
	switch cmd.Action {
	case "ping":
		return "pong"
	case "peer_list":
		pn.mu.RLock()
		var peers []string
		for id := range pn.peers {
			peers = append(peers, id)
		}
		pn.mu.RUnlock()
		data, _ := json.Marshal(peers)
		return string(data)
	case "broadcast":
		return "ok"
	default:
		return "unknown_command"
	}
}

func (pn *P2PNetwork) connectToBootstrap() {
	for _, addr := range pn.bootstrap {
		conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
		if err != nil {
			continue
		}
		pn.sendHandshake(conn)
		conn.Close()
	}
}

func (pn *P2PNetwork) sendHandshake(conn net.Conn) {
	msg := P2PMessage{
		From:      pn.nodeID,
		To:        "bootstrap",
		Type:      "handshake",
		Payload:   base64.StdEncoding.EncodeToString(pn.secretKey),
		Timestamp: time.Now().UnixNano(),
	}
	nonce := make([]byte, 8)
	rand.Read(nonce)
	msg.Nonce = hex.EncodeToString(nonce)

	json.NewEncoder(conn).Encode(msg)
}

func (pn *P2PNetwork) heartbeatLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-pn.stopCh:
			return
		case <-ticker.C:
			pn.broadcastHeartbeat()
			pn.pruneDeadPeers()
		}
	}
}

func (pn *P2PNetwork) broadcastHeartbeat() {
	pn.mu.RLock()
	peers := make([]*PeerInfo, 0, len(pn.peers))
	for _, p := range pn.peers {
		if p.State == PeerConnected {
			peers = append(peers, p)
		}
	}
	pn.mu.RUnlock()

	msg := P2PMessage{
		From:      pn.nodeID,
		Type:      "heartbeat",
		Timestamp: time.Now().UnixNano(),
	}

	for _, peer := range peers {
		go func(addr string) {
			conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
			if err != nil {
				return
			}
			defer conn.Close()
			json.NewEncoder(conn).Encode(msg)
		}(peer.Addr)
	}
}

func (pn *P2PNetwork) pruneDeadPeers() {
	pn.mu.Lock()
	defer pn.mu.Unlock()

	threshold := 90 * time.Second
	now := time.Now()

	for id, peer := range pn.peers {
		if now.Sub(peer.LastSeen) > threshold {
			peer.State = PeerDisconnected
			if now.Sub(peer.LastSeen) > 5*time.Minute {
				delete(pn.peers, id)
			}
		}
	}
}

func (pn *P2PNetwork) RelayMessage(targetID string, msg *P2PMessage) error {
	pn.mu.RLock()
	peer, ok := pn.peers[targetID]
	pn.mu.RUnlock()

	if !ok {
		return fmt.Errorf("peer not found: %s", targetID)
	}

	conn, err := net.DialTimeout("tcp", peer.Addr, 10*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()

	msg.To = targetID
	return json.NewEncoder(conn).Encode(msg)
}

func (pn *P2PNetwork) BroadcastCommand(action string, params interface{}) {
	paramsData, _ := json.Marshal(params)
	cmd := P2PCommand{Action: action, Params: paramsData}

	pn.mu.RLock()
	peers := make([]*PeerInfo, 0, len(pn.peers))
	for _, p := range pn.peers {
		if p.State == PeerConnected {
			peers = append(peers, p)
		}
	}
	pn.mu.RUnlock()

	msg := P2PMessage{
		From:      pn.nodeID,
		Type:      "command",
		Payload:   string(paramsData),
		Timestamp: time.Now().UnixNano(),
	}

	for _, peer := range peers {
		go func(addr string) {
			conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
			if err != nil {
				return
			}
			defer conn.Close()
			json.NewEncoder(conn).Encode(msg)
			pn.msgCount++
		}(peer.Addr)
	}

	_ = cmd
}

func (pn *P2PNetwork) GetPeers() []*PeerInfo {
	pn.mu.RLock()
	defer pn.mu.RUnlock()
	peers := make([]*PeerInfo, 0, len(pn.peers))
	for _, p := range pn.peers {
		peers = append(peers, p)
	}
	return peers
}

func (pn *P2PNetwork) GetNodeID() string {
	return pn.nodeID
}

func (pn *P2PNetwork) GetStats() map[string]interface{} {
	pn.mu.RLock()
	defer pn.mu.RUnlock()
	return map[string]interface{}{
		"node_id":     pn.nodeID,
		"listen":      pn.listenAddr,
		"peers":       len(pn.peers),
		"max_peers":   pn.maxPeers,
		"messages":    pn.msgCount,
		"running":     pn.running,
	}
}

// ─── Distributed Command Execution ─────────────────────────────

type DistributedExecutor struct {
	mu       sync.Mutex
	network  *P2PNetwork
	jobID    int
	results  map[string]map[string]string
}

func NewDistributedExecutor(network *P2PNetwork) *DistributedExecutor {
	return &DistributedExecutor{
		network: network,
		results: make(map[string]map[string]string),
	}
}

func (de *DistributedExecutor) ExecuteOnAllPeers(command string) map[string]string {
	de.mu.Lock()
	de.jobID++
	jobID := fmt.Sprintf("job_%d_%d", de.jobID, time.Now().UnixNano())
	de.results[jobID] = make(map[string]string)
	de.mu.Unlock()

	de.network.BroadcastCommand("exec", map[string]string{
		"job":     jobID,
		"command": command,
	})

	time.Sleep(5 * time.Second)

	de.mu.Lock()
	results := de.results[jobID]
	delete(de.results, jobID)
	de.mu.Unlock()

	return results
}

// ─── Utility ───────────────────────────────────────────────────

func p2pHash(data []byte) []byte {
	h := sha256.Sum256(data)
	return h[:]
}

var _ = bytes.Equal
var _ = io.Discard
var _ = binary.BigEndian
var _ = strings.Join
var _ = fmt.Sprintf
