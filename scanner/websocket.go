package scanner

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

type WSResult struct {
	URL      string `json:"url"`
	Endpoint string `json:"endpoint"`
	Protocol string `json:"protocol"`
	Reachable bool  `json:"reachable"`
}

var wsEndpoints = []string{
	"/ws", "/wss", "/websocket", "/socket", "/sockjs", "/socket.io",
	"/ws/chat", "/ws/notifications", "/ws/live", "/ws/realtime",
	"/api/ws", "/api/v1/ws", "/v1/ws", "/v2/ws",
	"/realtime", "/live", "/stream", "/events", "/event",
	"/notification", "/notifications", "/push", "/pubsub",
	"/mqtt", "/stomp", "/amqp", "/nats",
}

func DiscoverWebSockets(host string, timeout int) []WSResult {
	var results []WSResult

	dialer := &net.Dialer{Timeout: time.Duration(timeout) * time.Second}

	detectWSEndpoint := func(endpoint string) bool {
		conn, err := dialer.Dial("tcp", fmt.Sprintf("%s:443", host))
		if err != nil {
			return false
		}

		req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n", endpoint, host)
		conn.SetDeadline(time.Now().Add(time.Duration(timeout) * time.Second))
		conn.Write([]byte(req))

		buf := make([]byte, 1024)
		n, err := conn.Read(buf)
		conn.Close()

		if err != nil {
			return false
		}

		response := string(buf[:n])
		return strings.Contains(response, "101 Switching Protocols") ||
			strings.Contains(response, "426 Upgrade Required")
	}

	for _, ep := range wsEndpoints {
		if detectWSEndpoint(ep) {
			results = append(results, WSResult{
				URL:       fmt.Sprintf("wss://%s%s", host, ep),
				Endpoint:  ep,
				Protocol:  "wss",
				Reachable: true,
			})
		}
	}

	if len(results) == 0 {
		client := &http.Client{
			Timeout: time.Duration(timeout) * time.Second,
		}

		for _, ep := range wsEndpoints {
			url := fmt.Sprintf("https://%s%s", host, ep)
			req, _ := http.NewRequest("GET", url, nil)
			req.Header.Set("User-Agent", "Mozilla/5.0")
			req.Header.Set("Upgrade", "websocket")
			req.Header.Set("Connection", "Upgrade")
			req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
			req.Header.Set("Sec-WebSocket-Version", "13")

			resp, err := client.Do(req)
			if err != nil {
				continue
			}
			resp.Body.Close()

			if resp.StatusCode == 101 || resp.StatusCode == 426 ||
				strings.Contains(resp.Header.Get("Upgrade"), "websocket") ||
				strings.Contains(resp.Header.Get("Sec-WebSocket-Accept"), "") {
				results = append(results, WSResult{
					URL:       url,
					Endpoint:  ep,
					Protocol:  "wss",
					Reachable: true,
				})
			}
		}
	}

	return results
}
