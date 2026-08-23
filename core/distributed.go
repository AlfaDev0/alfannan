package core

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type NodeRole string

const (
	NodeController NodeRole = "controller"
	NodeScanner    NodeRole = "scanner"
	NodeEdge       NodeRole = "edge"
	NodeRecon      NodeRole = "recon"
)

type NodeState string

const (
	NodeOnline  NodeState = "online"
	NodeOffline NodeState = "offline"
	NodeBusy    NodeState = "busy"
	NodeError   NodeState = "error"
)

type ClusterNode struct {
	ID             string            `json:"id"`
	Name           string            `json:"name"`
	Role           NodeRole          `json:"role"`
	Address        string            `json:"address"`
	Port           int               `json:"port"`
	State          NodeState         `json:"state"`
	LastHeartbeat  time.Time         `json:"last_heartbeat"`
	Load           float64           `json:"load"`
	MaxConcurrent  int               `json:"max_concurrent"`
	CurrentScans   int               `json:"current_scans"`
	TotalScans     int64             `json:"total_scans"`
	Capabilities   []string          `json:"capabilities"`
	Tags           map[string]string `json:"tags"`
	Version        string            `json:"version"`
}

type DistributedTask struct {
	ID           string                 `json:"id"`
	Type         string                 `json:"type"`
	Target       string                 `json:"target"`
	Params       map[string]interface{} `json:"params"`
	AssignedTo   string                 `json:"assigned_to"`
	Status       string                 `json:"status"`
	CreatedAt    time.Time              `json:"created_at"`
	StartedAt    time.Time              `json:"started_at"`
	CompletedAt  time.Time              `json:"completed_at"`
	Result       string                 `json:"result"`
	Error        string                 `json:"error"`
	Priority     int                    `json:"priority"`
	RetryCount   int                    `json:"retry_count"`
}

type DistributedScanner struct {
	mu           sync.RWMutex
	nodeID       string
	role         NodeRole
	controllerAddr string
	nodes        map[string]*ClusterNode
	tasks        map[string]*DistributedTask
	pendingTasks []*DistributedTask
	heartbeatCh  chan struct{}
	stopCh       chan struct{}
	dataDir      string
}

var GlobalDistributed *DistributedScanner

func init() {
	homeDir, _ := os.UserHomeDir()
	dataDir := filepath.Join(homeDir, ".alfannan", "cluster")
	os.MkdirAll(dataDir, 0700)

	GlobalDistributed = &DistributedScanner{
		nodeID:  generateID()[:12],
		role:    NodeController,
		nodes:   make(map[string]*ClusterNode),
		tasks:   make(map[string]*DistributedTask),
		heartbeatCh: make(chan struct{}, 100),
		stopCh:  make(chan struct{}),
		dataDir: dataDir,
	}
}

func RegisterNode(name string, role NodeRole, addr string, port int, capabilities []string) *ClusterNode {
	node := &ClusterNode{
		ID:            generateID()[:12],
		Name:          name,
		Role:          role,
		Address:       addr,
		Port:          port,
		State:         NodeOnline,
		LastHeartbeat: time.Now(),
		MaxConcurrent: 10,
		Capabilities:  capabilities,
		Tags:          make(map[string]string),
		Version:       Version,
	}

	GlobalDistributed.mu.Lock()
	GlobalDistributed.nodes[node.ID] = node
	GlobalDistributed.mu.Unlock()

	AuditLogEvent("cluster_join", fmt.Sprintf("Node %s (%s) joined as %s", name, role, addr), "info")

	return node
}

func RemoveNode(nodeID string) {
	GlobalDistributed.mu.Lock()
	if node, ok := GlobalDistributed.nodes[nodeID]; ok {
		node.State = NodeOffline
		AuditLogEvent("cluster_leave", fmt.Sprintf("Node %s left cluster", node.Name), "medium")
	}
	delete(GlobalDistributed.nodes, nodeID)
	GlobalDistributed.mu.Unlock()
}

func DistributeScan(target string, taskType string, params map[string]interface{}) *DistributedTask {
	task := &DistributedTask{
		ID:        generateID(),
		Type:      taskType,
		Target:    target,
		Params:    params,
		Status:    "pending",
		CreatedAt: time.Now(),
		Priority:  5,
	}

	GlobalDistributed.mu.Lock()
	GlobalDistributed.tasks[task.ID] = task
	GlobalDistributed.pendingTasks = append(GlobalDistributed.pendingTasks, task)
	GlobalDistributed.mu.Unlock()

	go assignTask(task)
	return task
}

func assignTask(task *DistributedTask) {
	GlobalDistributed.mu.RLock()
	defer GlobalDistributed.mu.RUnlock()

	bestNode := findBestNode(task)
	if bestNode == nil {
		task.Status = "failed"
		task.Error = "no available nodes"
		return
	}

	task.AssignedTo = bestNode.ID
	task.Status = "assigned"
	task.StartedAt = time.Now()
	bestNode.CurrentScans++
	bestNode.State = NodeBusy

	AuditLogEvent("task_assigned", fmt.Sprintf("Task %s -> %s", task.Type, bestNode.Name), "info")
}

func findBestNode(task *DistributedTask) *ClusterNode {
	var best *ClusterNode
	for _, node := range GlobalDistributed.nodes {
		if node.State != NodeOnline && node.State != NodeBusy {
			continue
		}
		if node.CurrentScans >= node.MaxConcurrent {
			continue
		}
		hasCap := false
		for _, cap := range node.Capabilities {
			if cap == task.Type || cap == "all" {
				hasCap = true
				break
			}
		}
		if !hasCap && len(node.Capabilities) > 0 {
			continue
		}
		if best == nil || node.Load < best.Load {
			best = node
		}
	}
	return best
}

func (ds *DistributedScanner) StartHeartbeat(interval time.Duration) {
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		for {
			select {
			case <-ticker.C:
				ds.mu.RLock()
				for id, node := range ds.nodes {
					if time.Since(node.LastHeartbeat) > interval*3 {
						ds.mu.RUnlock()
						ds.mu.Lock()
						if n, ok := ds.nodes[id]; ok {
							n.State = NodeOffline
						}
						ds.mu.Unlock()
						ds.mu.RLock()
						break
					}
				}
				ds.mu.RUnlock()
			case <-ds.stopCh:
				return
			}
		}
	}()
}

func (ds *DistributedScanner) Stop() {
	close(ds.stopCh)
}

func (ds *DistributedScanner) GetNode(id string) *ClusterNode {
	ds.mu.RLock()
	defer ds.mu.RUnlock()
	return ds.nodes[id]
}

func (ds *DistributedScanner) ListNodes() []*ClusterNode {
	ds.mu.RLock()
	defer ds.mu.RUnlock()
	var list []*ClusterNode
	for _, n := range ds.nodes {
		list = append(list, n)
	}
	return list
}

func (ds *DistributedScanner) GetTask(id string) *DistributedTask {
	ds.mu.RLock()
	defer ds.mu.RUnlock()
	return ds.tasks[id]
}

func (ds *DistributedScanner) ListTasks() []*DistributedTask {
	ds.mu.RLock()
	defer ds.mu.RUnlock()
	var list []*DistributedTask
	for _, t := range ds.tasks {
		list = append(list, t)
	}
	return list
}

func (ds *DistributedScanner) PendingTasks() []*DistributedTask {
	ds.mu.RLock()
	defer ds.mu.RUnlock()
	return ds.pendingTasks
}

func (ds *DistributedScanner) CompleteTask(taskID, result string, err error) {
	ds.mu.Lock()
	defer ds.mu.Unlock()

	task, ok := ds.tasks[taskID]
	if !ok {
		return
	}

	task.Status = "completed"
	task.CompletedAt = time.Now()
	task.Result = result
	if err != nil {
		task.Status = "failed"
		task.Error = err.Error()
	}

	if task.AssignedTo != "" {
		if node, ok := ds.nodes[task.AssignedTo]; ok {
			node.CurrentScans--
			if node.CurrentScans < 0 {
				node.CurrentScans = 0
			}
			node.TotalScans++
			if node.CurrentScans == 0 {
				node.State = NodeOnline
			}
		}
	}

	// Remove from pending
	for i, t := range ds.pendingTasks {
		if t.ID == taskID {
			ds.pendingTasks = append(ds.pendingTasks[:i], ds.pendingTasks[i+1:]...)
			break
		}
	}

	AuditLogEvent("task_complete", fmt.Sprintf("Task %s completed: %s", task.Type, task.Target), "info")
}

func StartDistributedController(addr string, port int) error {
	mux := http.NewServeMux()

	mux.HandleFunc("/api/v1/cluster/register", func(w http.ResponseWriter, r *http.Request) {
		var node ClusterNode
		json.NewDecoder(r.Body).Decode(&node)
		node.ID = generateID()[:12]
		node.LastHeartbeat = time.Now()
		node.State = NodeOnline

		GlobalDistributed.mu.Lock()
		GlobalDistributed.nodes[node.ID] = &node
		GlobalDistributed.mu.Unlock()

		json.NewEncoder(w).Encode(map[string]string{"node_id": node.ID, "status": "registered"})
	})

	mux.HandleFunc("/api/v1/cluster/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		var hb struct {
			NodeID string `json:"node_id"`
			Load   float64 `json:"load"`
		}
		json.NewDecoder(r.Body).Decode(&hb)

		GlobalDistributed.mu.Lock()
		if node, ok := GlobalDistributed.nodes[hb.NodeID]; ok {
			node.LastHeartbeat = time.Now()
			node.Load = hb.Load
			if node.State == NodeOffline {
				node.State = NodeOnline
			}
		}
		GlobalDistributed.mu.Unlock()

		json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
	})

	mux.HandleFunc("/api/v1/cluster/tasks", func(w http.ResponseWriter, r *http.Request) {
		tasks := GlobalDistributed.PendingTasks()
		if r.Method == "POST" {
			var taskReq struct {
				Target string                 `json:"target"`
				Type   string                 `json:"type"`
				Params map[string]interface{} `json:"params"`
			}
			json.NewDecoder(r.Body).Decode(&taskReq)
			task := DistributeScan(taskReq.Target, taskReq.Type, taskReq.Params)
			json.NewEncoder(w).Encode(task)
			return
		}
		json.NewEncoder(w).Encode(tasks)
	})

	mux.HandleFunc("/api/v1/cluster/tasks/", func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/api/v1/cluster/tasks/")
		task := GlobalDistributed.GetTask(id)
		if task == nil {
			http.NotFound(w, r)
			return
		}

		if r.Method == "PUT" {
			var update struct {
				Result string `json:"result"`
				Error  string `json:"error"`
			}
			json.NewDecoder(r.Body).Decode(&update)
			GlobalDistributed.CompleteTask(id, update.Result, nil)
			if update.Error != "" {
				GlobalDistributed.CompleteTask(id, "", errors.New(update.Error))
			}
			json.NewEncoder(w).Encode(map[string]string{"status": "updated"})
			return
		}

		json.NewEncoder(w).Encode(task)
	})

	mux.HandleFunc("/api/v1/cluster/nodes", func(w http.ResponseWriter, r *http.Request) {
		nodes := GlobalDistributed.ListNodes()
		json.NewEncoder(w).Encode(nodes)
	})

	addrStr := fmt.Sprintf("%s:%d", addr, port)
	fmt.Printf("  %sDistributed Controller listening on %s%s\n", Green, addrStr, Reset)
	return http.ListenAndServe(addrStr, mux)
}

func StartDistributedControllerTLS(addr string, port int, certFile, keyFile string) error {
	config := &tls.Config{
		MinVersion: tls.VersionTLS13,
	}
	addrStr := fmt.Sprintf("%s:%d", addr, port)
	fmt.Printf("  %sDistributed Controller (TLS) on %s%s\n", Green, addrStr, Reset)
	listener, err := tls.Listen("tcp", addrStr, config)
	if err != nil {
		return err
	}
	return http.Serve(listener, nil)
}

func PrintClusterStatus() {
	nodes := GlobalDistributed.ListNodes()
	tasks := GlobalDistributed.ListTasks()

	fmt.Printf("\n  %sDistributed Cluster Status%s\n", Bold+Cyan, Reset)
	fmt.Printf("  %s\n", strings.Repeat("═", 55))
	fmt.Printf("  Nodes: %d\n", len(nodes))
	fmt.Printf("  Tasks: %d (pending: %d)\n", len(tasks), len(GlobalDistributed.PendingTasks()))
	fmt.Println()

	for _, n := range nodes {
		stateColor := Green
		switch n.State {
		case NodeOffline:
			stateColor = Red
		case NodeBusy:
			stateColor = Yellow
		case NodeError:
			stateColor = Red
		}
		fmt.Print("  " + BrightBlack + "[" + stateColor + "]" + string(n.State) + Reset + " ")
		fmt.Printf("%s%-20s%s ", Cyan, n.Name, Reset)
		fmt.Printf("%s%s%s ", stateColor, n.State, Reset)
		fmt.Printf("%d/%d scans ", n.CurrentScans, n.MaxConcurrent)
		fmt.Printf("%s%d", Yellow, int(n.Load*100))
		fmt.Print("%" + Reset + " load\n")
	}

	if len(tasks) > 0 {
		fmt.Println()
		fmt.Printf("  %sRecent Tasks:%s\n", Bold, Reset)
		for _, t := range tasks[len(tasks)-5:] {
			statusColor := Green
			switch t.Status {
			case "pending":
				statusColor = Yellow
			case "failed":
				statusColor = Red
			case "assigned":
				statusColor = Cyan
			}
			fmt.Printf("  %s[%s]%s %s %s\n",
				BrightBlack, statusColor, t.Status, Reset,
				t.Target)
		}
	}
	fmt.Println()
}
