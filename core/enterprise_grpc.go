package core

import (
	"fmt"
	"sync"
	"time"
)

type GRPCService struct {
	mu         sync.RWMutex
	nodeID     string
	nodeRole   string
	listenAddr string
	running    bool
	peers      map[string]GRPCPeer
}

type GRPCPeer struct {
	ID        string
	Role      string
	Address   string
	LastSeen  time.Time
	Connected bool
}

var GlobalGRPC *GRPCService

func init() {
	GlobalGRPC = NewGRPCService("node-1", "controller", ":9001")
}

func NewGRPCService(nodeID, nodeRole, listenAddr string) *GRPCService {
	return &GRPCService{
		nodeID:     nodeID,
		nodeRole:   nodeRole,
		listenAddr: listenAddr,
		peers:      make(map[string]GRPCPeer),
	}
}

func (g *GRPCService) Start() error {
	g.mu.Lock()
	defer g.mu.Unlock()

	if g.running {
		return fmt.Errorf("gRPC service already running on %s", g.listenAddr)
	}

	g.running = true
	fmt.Printf("  %s└─ gRPC Node [%s/%s] listening on %s%s\n",
		BrightBlack, g.nodeRole, g.nodeID, g.listenAddr, Reset)
	return nil
}

func (g *GRPCService) Stop() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.running = false
	return nil
}

func (g *GRPCService) RegisterPeer(id, role, address string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.peers[id] = GRPCPeer{
		ID:        id,
		Role:      role,
		Address:   address,
		LastSeen:  time.Now(),
		Connected: true,
	}
}

func (g *GRPCService) RemovePeer(id string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.peers, id)
}

func (g *GRPCService) GetPeers() []GRPCPeer {
	g.mu.RLock()
	defer g.mu.RUnlock()
	result := make([]GRPCPeer, 0, len(g.peers))
	for _, p := range g.peers {
		result = append(result, p)
	}
	return result
}

func (g *GRPCService) GetPeersByRole(role string) []GRPCPeer {
	g.mu.RLock()
	defer g.mu.RUnlock()
	result := make([]GRPCPeer, 0)
	for _, p := range g.peers {
		if p.Role == role {
			result = append(result, p)
		}
	}
	return result
}

func (g *GRPCService) HeartbeatFromPeer(id string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if p, ok := g.peers[id]; ok {
		p.LastSeen = time.Now()
		g.peers[id] = p
	}
}

func (g *GRPCService) IsRunning() bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.running
}

func (g *GRPCService) Stats() map[string]interface{} {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return map[string]interface{}{
		"node_id":   g.nodeID,
		"node_role": g.nodeRole,
		"address":   g.listenAddr,
		"running":   g.running,
		"peers":     len(g.peers),
	}
}
