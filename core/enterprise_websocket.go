package core

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"golang.org/x/net/websocket"
)

type WebSocketHub struct {
	mu      sync.RWMutex
	clients map[string]*WebSocketClient
}

type WebSocketClient struct {
	ID       string
	Conn     *websocket.Conn
	Send     chan []byte
	TenantID string
	UserID   string
	Role     string
}

type WSMessage struct {
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload"`
	Time    time.Time       `json:"time"`
}

var GlobalWSHub = NewWebSocketHub()

func NewWebSocketHub() *WebSocketHub {
	return &WebSocketHub{
		clients: make(map[string]*WebSocketClient),
	}
}

func (hub *WebSocketHub) HandleWS(conn *websocket.Conn) {
	client := &WebSocketClient{
		ID:   "ws_" + generateID()[:8],
		Conn: conn,
		Send: make(chan []byte, 256),
	}

	hub.mu.Lock()
	hub.clients[client.ID] = client
	hub.mu.Unlock()

	go client.writePump()
	go client.readPump(hub)
}

func (c *WebSocketClient) readPump(hub *WebSocketHub) {
	defer func() {
		hub.mu.Lock()
		delete(hub.clients, c.ID)
		hub.mu.Unlock()
		c.Conn.Close()
	}()

	for {
		var msg WSMessage
		if err := websocket.JSON.Receive(c.Conn, &msg); err != nil {
			break
		}

		switch msg.Type {
		case "auth":
			var auth struct {
				Token    string `json:"token"`
				TenantID string `json:"tenant_id"`
			}
			json.Unmarshal(msg.Payload, &auth)
			if GlobalAuth != nil {
				claims, err := GlobalAuth.ValidateJWT(auth.Token)
				if err == nil && claims != nil {
					c.TenantID = auth.TenantID
					c.UserID = claims.UserID
					c.Role = claims.Role.String()
				}
			}
		case "subscribe":
			var sub struct {
				Channel string `json:"channel"`
			}
			json.Unmarshal(msg.Payload, &sub)
			hub.Broadcast(WSMessage{
				Type:    "subscribed",
				Payload: []byte(`{"channel":"` + sub.Channel + `"}`),
				Time:    time.Now(),
			}, c.Role)
		case "ping":
			c.Send <- []byte(`{"type":"pong","time":"` + time.Now().Format(time.RFC3339Nano) + `"}`)
		}
	}
}

func (c *WebSocketClient) writePump() {
	ticker := time.NewTicker(30 * time.Second)
	defer func() {
		ticker.Stop()
		c.Conn.Close()
	}()

	for {
		select {
		case message, ok := <-c.Send:
			if !ok {
				return
			}
			websocket.Message.Send(c.Conn, string(message))
		case <-ticker.C:
			websocket.Message.Send(c.Conn, `{"type":"keepalive"}`)
		}
	}
}

func (hub *WebSocketHub) Broadcast(msg WSMessage, roles ...string) {
	data, _ := json.Marshal(msg)

	hub.mu.RLock()
	defer hub.mu.RUnlock()

	for _, client := range hub.clients {
		if len(roles) > 0 {
			allowed := false
			for _, role := range roles {
				if client.Role == role {
					allowed = true
					break
				}
			}
			if !allowed {
				continue
			}
		}
		select {
		case client.Send <- data:
		default:
			close(client.Send)
			delete(hub.clients, client.ID)
		}
	}
}

func (hub *WebSocketHub) BroadcastToTenant(tenantID string, msg WSMessage) {
	data, _ := json.Marshal(msg)

	hub.mu.RLock()
	defer hub.mu.RUnlock()

	for _, client := range hub.clients {
		if client.TenantID != tenantID {
			continue
		}
		select {
		case client.Send <- data:
		default:
			close(client.Send)
			delete(hub.clients, client.ID)
		}
	}
}

func (hub *WebSocketHub) Stats() map[string]int {
	hub.mu.RLock()
	defer hub.mu.RUnlock()

	stats := map[string]int{
		"total": len(hub.clients),
	}
	for _, c := range hub.clients {
		stats["tenant_"+c.TenantID]++
	}
	return stats
}

func SetupWebSocket(mux *http.ServeMux) {
	mux.Handle("/ws/dashboard", websocket.Handler(func(conn *websocket.Conn) {
		GlobalWSHub.HandleWS(conn)
	}))

	mux.HandleFunc("/api/v1/ws/stats", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			http.Error(w, "Method not allowed", 405)
			return
		}
		writeJSON(w, map[string]interface{}{
			"clients": GlobalWSHub.Stats(),
		})
	})

	fmt.Printf("  %sWebSocket:   ws://<host>/ws/dashboard%s\n", BrightBlack, Reset)
}

type DashboardUpdate struct {
	Type    string      `json:"type"`
	Payload interface{} `json:"payload"`
	Time    time.Time   `json:"time"`
}

func SendDashboardUpdate(update DashboardUpdate) {
	msg := WSMessage{
		Type:    update.Type,
		Time:    time.Now(),
	}
	data, _ := json.Marshal(update.Payload)
	msg.Payload = data
	GlobalWSHub.Broadcast(msg)
}


