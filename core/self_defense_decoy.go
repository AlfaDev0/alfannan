package core

import (
	"fmt"
	"net"
	"sync"
	"time"
)

// ─── Decoy Network Services Engine ─────────────────────────────
// خدمات شبكة وهمية للتضليل وجذب المحللين

type DecoyService struct {
	Port     int
	Protocol string
	Banner   string
	Handler  func(net.Conn)
}

type DecoyEngine struct {
	mu        sync.RWMutex
	running   bool
	stopCh    chan struct{}
	services  []DecoyService
	listeners []net.Listener
	hitCount  int64
	lastHitAt time.Time
}

var GlobalDecoy *DecoyEngine

func InitDecoyEngine() *DecoyEngine {
	d := &DecoyEngine{
		stopCh:   make(chan struct{}),
		services: defaultDecoyServices(),
	}
	GlobalDecoy = d
	return d
}

func defaultDecoyServices() []DecoyService {
	return []DecoyService{
		{
			Port:     22,
			Protocol: "tcp",
			Banner:   "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3",
			Handler:  sshDecoyHandler,
		},
		{
			Port:     80,
			Protocol: "tcp",
			Banner:   "Apache/2.4.41 (Ubuntu)",
			Handler:  httpDecoyHandler,
		},
		{
			Port:     443,
			Protocol: "tcp",
			Banner:   "Apache/2.4.41 (Ubuntu) mod_ssl/2.4.41",
			Handler:  httpsDecoyHandler,
		},
		{
			Port:     3306,
			Protocol: "tcp",
			Banner:   "10.5.15-MariaDB-0ubuntu0.20.04.1",
			Handler:  mysqlDecoyHandler,
		},
	}
}

func InitDecoyEngineCustom(services []DecoyService) *DecoyEngine {
	d := &DecoyEngine{
		stopCh:   make(chan struct{}),
		services: services,
	}
	GlobalDecoy = d
	return d
}

func (de *DecoyEngine) Start() {
	de.mu.Lock()
	defer de.mu.Unlock()
	if de.running {
		return
	}
	de.running = true

	for _, svc := range de.services {
		go de.serveService(svc)
	}
}

func (de *DecoyEngine) Stop() {
	de.mu.Lock()
	defer de.mu.Unlock()
	if !de.running {
		return
	}
	de.running = false
	close(de.stopCh)

	for _, l := range de.listeners {
		l.Close()
	}
	de.listeners = nil
}

func (de *DecoyEngine) serveService(svc DecoyService) {
	addr := fmt.Sprintf("0.0.0.0:%d", svc.Port)
	l, err := net.Listen(svc.Protocol, addr)
	if err != nil {
		select {
		case <-de.stopCh:
			return
		default:
		}
		return
	}

	de.mu.Lock()
	de.listeners = append(de.listeners, l)
	de.mu.Unlock()

	for {
		conn, err := l.Accept()
		if err != nil {
			return
		}

		de.mu.Lock()
		de.hitCount++
		de.lastHitAt = time.Now()
		de.mu.Unlock()

		go svc.Handler(conn)
	}
}

func (de *DecoyEngine) AddService(svc DecoyService) {
	de.mu.Lock()
	defer de.mu.Unlock()
	de.services = append(de.services, svc)
	if de.running {
		go de.serveService(svc)
	}
}

func sshDecoyHandler(conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	conn.Write([]byte("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3\r\n"))
	buf := make([]byte, 1024)
	conn.Read(buf)
	time.Sleep(1 * time.Second)
	conn.Write([]byte("Permission denied (publickey,password).\r\n"))
}

func httpDecoyHandler(conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 1024)
	n, _ := conn.Read(buf)

	response := "HTTP/1.1 200 OK\r\nServer: Apache/2.4.41 (Ubuntu)\r\nContent-Type: text/html\r\nContent-Length: 154\r\nConnection: close\r\n\r\n<html><body><h1>It works!</h1><p>This is the default web page for this server.</p><p>The web server software is running but no content has been added, yet.</p></body></html>"

	_ = n
	conn.Write([]byte(response))
}

func httpsDecoyHandler(conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 1024)
	conn.Read(buf)
	conn.Write([]byte("HTTP/1.1 400 Bad Request\r\nServer: Apache/2.4.41 (Ubuntu)\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
}

func mysqlDecoyHandler(conn net.Conn) {
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))

	handshake := []byte{
		0x4a, 0x00, 0x00, 0x00, 0x0a, 0x38, 0x2e, 0x30,
		0x2e, 0x31, 0x35, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x6d, 0x79, 0x73, 0x71, 0x6c, 0x5f, 0x6e, 0x61,
		0x74, 0x69, 0x76, 0x65, 0x5f, 0x70, 0x61, 0x73,
		0x73, 0x77, 0x6f, 0x72, 0x64, 0x00,
	}
	conn.Write(handshake)

	buf := make([]byte, 1024)
	conn.Read(buf)
	time.Sleep(500 * time.Millisecond)
	errPkt := []byte{
		0xff, 0x00, 0x00, 0x00,
		0x04, 0x41, 0x63, 0x63, 0x65, 0x73, 0x73, 0x20,
		0x64, 0x65, 0x6e, 0x69, 0x65, 0x64, 0x20, 0x66,
		0x6f, 0x72, 0x20, 0x75, 0x73, 0x65, 0x72, 0x20,
		0x27, 0x72, 0x6f, 0x6f, 0x74, 0x27, 0x40, 0x27,
		0x6c, 0x6f, 0x63, 0x61, 0x6c, 0x68, 0x6f, 0x73,
		0x74, 0x27,
	}
	conn.Write(errPkt)
}

func (de *DecoyEngine) GetHits() int64 {
	de.mu.RLock()
	defer de.mu.RUnlock()
	return de.hitCount
}

func (de *DecoyEngine) GetStats() map[string]interface{} {
	de.mu.RLock()
	defer de.mu.RUnlock()
	return map[string]interface{}{
		"running":      de.running,
		"services":     len(de.services),
		"listeners":    len(de.listeners),
		"hit_count":    de.hitCount,
		"last_hit_at":  de.lastHitAt,
	}
}
