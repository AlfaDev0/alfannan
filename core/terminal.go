package core

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/websocket"
)

type TerminalServer struct {
	clients        map[string]net.Conn
	commands       []string
	mu             sync.RWMutex
	sessionHistory []string
}

func NewTerminalServer() *TerminalServer {
	return &TerminalServer{
		clients:  make(map[string]net.Conn),
		commands: []string{"ls", "whoami", "id", "pwd", "cat", "ps", "ifconfig", "netstat", "uname", "df", "history", "help", "clear"},
	}
}

type wsRequest struct {
	Cmd  string `json:"cmd"`
	Args string `json:"args,omitempty"`
}

type wsResponse struct {
	Type string      `json:"type"`
	Data interface{} `json:"data"`
}

func (ts *TerminalServer) HandleWS(ws *websocket.Conn) {
	clientID := fmt.Sprintf("%s-%d", ws.RemoteAddr().String(), time.Now().UnixNano())

	ts.mu.Lock()
	ts.clients[clientID] = ws
	ts.sessionHistory = append(ts.sessionHistory, fmt.Sprintf("[%s] Client connected: %s", time.Now().Format(time.RFC3339), clientID))
	ts.mu.Unlock()

	defer func() {
		ts.mu.Lock()
		delete(ts.clients, clientID)
		ts.sessionHistory = append(ts.sessionHistory, fmt.Sprintf("[%s] Client disconnected: %s", time.Now().Format(time.RFC3339), clientID))
		ts.mu.Unlock()
		ws.Close()
	}()

	ts.sendJSON(ws, wsResponse{Type: "output", Data: "Terminal connected. Type 'help' for commands.\n"})

	for {
		var msg string
		if err := websocket.Message.Receive(ws, &msg); err != nil {
			if err != io.EOF {
				ts.sendJSON(ws, wsResponse{Type: "error", Data: fmt.Sprintf("Read error: %s", err.Error())})
			}
			break
		}

		var req wsRequest
		if err := json.Unmarshal([]byte(msg), &req); err != nil {
			ts.sendJSON(ws, wsResponse{Type: "error", Data: fmt.Sprintf("Invalid JSON: %s", err.Error())})
			continue
		}

		ts.handleCommand(ws, &req)
	}
}

func (ts *TerminalServer) handleCommand(ws *websocket.Conn, req *wsRequest) {
	switch strings.ToLower(req.Cmd) {
	case "exec":
		ts.execCommand(ws, req.Args)
	case "sessions":
		ts.listSessions(ws)
	case "help":
		ts.showHelp(ws)
	default:
		ts.sendJSON(ws, wsResponse{Type: "error", Data: fmt.Sprintf("Unknown command: %s", req.Cmd)})
	}
}

func (ts *TerminalServer) execCommand(ws *websocket.Conn, args string) {
	if strings.TrimSpace(args) == "" {
		ts.sendJSON(ws, wsResponse{Type: "error", Data: "No command specified"})
		return
	}

	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.Command("cmd", "/c", args)
	} else {
		cmd = exec.Command("sh", "-c", args)
	}

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()

	output := stdout.String()
	if stderr.Len() > 0 {
		if output != "" {
			output += "\n"
		}
		output += stderr.String()
	}

	if err != nil && output == "" {
		ts.sendJSON(ws, wsResponse{Type: "error", Data: fmt.Sprintf("Error: %s", err.Error())})
		return
	}

	ts.sendJSON(ws, wsResponse{Type: "output", Data: output})
}

func (ts *TerminalServer) listSessions(ws *websocket.Conn) {
	ts.mu.RLock()
	defer ts.mu.RUnlock()

	sessions := make([]string, 0, len(ts.clients))
	for id := range ts.clients {
		sessions = append(sessions, id)
	}

	ts.sendJSON(ws, wsResponse{Type: "sessions", Data: sessions})
}

func (ts *TerminalServer) showHelp(ws *websocket.Conn) {
	help := "Available commands:\n"
	for _, c := range ts.commands {
		help += fmt.Sprintf("  %s\n", c)
	}
	help += "\nWebSocket commands:\n"
	help += "  {\"cmd\": \"exec\", \"args\": \"<command>\"}  - Execute a command\n"
	help += "  {\"cmd\": \"sessions\"}                      - List active sessions\n"
	help += "  {\"cmd\": \"help\"}                          - Show this help\n"
	ts.sendJSON(ws, wsResponse{Type: "output", Data: help})
}

func (ts *TerminalServer) sendJSON(ws *websocket.Conn, resp wsResponse) {
	data, err := json.Marshal(resp)
	if err != nil {
		return
	}
	websocket.Message.Send(ws, string(data))
}
