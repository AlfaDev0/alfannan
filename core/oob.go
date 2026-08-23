package core

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

type OOBRequest struct {
	ID         string            `json:"id"`
	Timestamp  time.Time         `json:"timestamp"`
	RemoteAddr string            `json:"remote_addr"`
	Method     string            `json:"method"`
	Path       string            `json:"path"`
	Headers    map[string]string `json:"headers"`
	Body       string            `json:"body"`
	Query      string            `json:"query"`
}

type OOBServer struct {
	server    *http.Server
	port      int
	callbacks map[string][]OOBRequest
	mu        sync.Mutex
	started   bool
	closed    bool
}

func NewOOBServer() (*OOBServer, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("oob listen: %v", err)
	}

	oob := &OOBServer{
		port:      listener.Addr().(*net.TCPAddr).Port,
		callbacks: make(map[string][]OOBRequest),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", oob.handleCallback)

	oob.server = &http.Server{
		Handler:      mux,
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 5 * time.Second,
		IdleTimeout:  30 * time.Second,
	}

	go oob.server.Serve(listener)
	oob.started = true

	return oob, nil
}

func (o *OOBServer) Port() int {
	return o.port
}

func (o *OOBServer) GenerateID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (o *OOBServer) CallbackURL(id string) string {
	return fmt.Sprintf("http://127.0.0.1:%d/cb/%s", o.port, id)
}

func (o *OOBServer) CallbackHost(id string) string {
	return fmt.Sprintf("127.0.0.1:%d/cb/%s", o.port, id)
}

func (o *OOBServer) HasCallback(id string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	reqs, ok := o.callbacks[id]
	return ok && len(reqs) > 0
}

func (o *OOBServer) GetCallbacks(id string) []OOBRequest {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.callbacks[id]
}

func (o *OOBServer) WaitForCallback(id string, timeout time.Duration) []OOBRequest {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if o.HasCallback(id) {
			return o.GetCallbacks(id)
		}
		time.Sleep(200 * time.Millisecond)
	}
	return nil
}

func (o *OOBServer) Reset() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.callbacks = make(map[string][]OOBRequest)
}

func (o *OOBServer) Close() {
	if o.closed || !o.started {
		return
	}
	o.closed = true
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	o.server.Shutdown(ctx)
}

func (o *OOBServer) handleCallback(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	r.Body.Close()

	req := OOBRequest{
		Timestamp:  time.Now().UTC(),
		RemoteAddr: r.RemoteAddr,
		Method:     r.Method,
		Path:       r.URL.Path,
		Query:      r.URL.RawQuery,
		Headers:    make(map[string]string),
		Body:       string(body),
	}
	for k, v := range r.Header {
		if len(v) > 0 {
			req.Headers[k] = v[0]
		}
	}

	// extract ID from path /cb/<id>
	var id string
	if len(r.URL.Path) > 4 && r.URL.Path[:4] == "/cb/" {
		id = r.URL.Path[4:]
	}

	o.mu.Lock()
	if id != "" {
		req.ID = id
		o.callbacks[id] = append(o.callbacks[id], req)
	}
	o.mu.Unlock()

	w.WriteHeader(http.StatusOK)
	w.Write([]byte("OK"))
}

type OOBManager struct {
	Server *OOBServer
}

func GetOOB() *OOBServer {
	if GlobalOOB == nil {
		return nil
	}
	return GlobalOOB.Server
}

var GlobalOOB *OOBManager

func InitOOB() (*OOBServer, error) {
	if GlobalOOB != nil && GlobalOOB.Server != nil {
		return GlobalOOB.Server, nil
	}
	srv, err := NewOOBServer()
	if err != nil {
		return nil, err
	}
	GlobalOOB = &OOBManager{Server: srv}
	return srv, nil
}
