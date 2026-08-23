package protocols

import (
	"crypto/tls"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

type TCPClient struct {
	conn    net.Conn
	addr    string
	timeout time.Duration
	tls     bool
	pool    *ConnPool
	mu      sync.Mutex
}

type TCPConfig struct {
	Host        string
	Port        int
	Timeout     time.Duration
	TLS         bool
	SkipVerify  bool
	Proxy       string
	BindAddress string
	CertFile    string
	KeyFile     string
	KeepAlive   time.Duration
	PoolSize    int
	PoolIdle    time.Duration
}

func Dial(cfg TCPConfig) (*TCPClient, error) {
	if cfg.Timeout == 0 {
		cfg.Timeout = 10 * time.Second
	}
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))

	var conn net.Conn
	var err error

	if cfg.Proxy != "" {
		conn, err = dialViaProxy(cfg.Proxy, addr, cfg.Timeout)
		if err != nil {
			return nil, fmt.Errorf("proxy dial %s via %s: %w", addr, cfg.Proxy, err)
		}
	} else if cfg.TLS {
		tlsCfg := &tls.Config{
			InsecureSkipVerify: cfg.SkipVerify,
		}
		if cfg.CertFile != "" && cfg.KeyFile != "" {
			cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
			if err != nil {
				return nil, fmt.Errorf("load cert: %w", err)
			}
			tlsCfg.Certificates = []tls.Certificate{cert}
		}
		dialer := &tls.Dialer{
			NetDialer: &net.Dialer{Timeout: cfg.Timeout},
			Config:    tlsCfg,
		}
		conn, err = dialer.Dial("tcp", addr)
	} else {
		dialer := net.Dialer{Timeout: cfg.Timeout}
		if cfg.BindAddress != "" {
			localAddr, err := net.ResolveTCPAddr("tcp", cfg.BindAddress+":0")
			if err == nil {
				dialer.LocalAddr = localAddr
			}
		}
		conn, err = dialer.Dial("tcp", addr)
	}

	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", addr, err)
	}

	if cfg.KeepAlive > 0 {
		if tcpConn, ok := conn.(*net.TCPConn); ok {
			tcpConn.SetKeepAlive(true)
			tcpConn.SetKeepAlivePeriod(cfg.KeepAlive)
		}
	}

	return &TCPClient{
		conn:    conn,
		addr:    addr,
		timeout: cfg.Timeout,
		tls:     cfg.TLS,
	}, nil
}

func dialViaProxy(proxyURL, targetAddr string, timeout time.Duration) (net.Conn, error) {
	u, err := url.Parse(proxyURL)
	if err != nil {
		return nil, fmt.Errorf("parse proxy URL: %w", err)
	}

	proxyHost := u.Host
	if !strings.Contains(proxyHost, ":") {
		if u.Scheme == "socks5" {
			proxyHost = net.JoinHostPort(proxyHost, "1080")
		} else {
			proxyHost = net.JoinHostPort(proxyHost, "8080")
		}
	}

	switch u.Scheme {
	case "socks5", "socks5h":
		dialer := net.Dialer{Timeout: timeout}
		conn, err := dialer.Dial("tcp", proxyHost)
		if err != nil {
			return nil, err
		}
		conn.Write([]byte{0x05, 0x01, 0x00})
		resp := make([]byte, 2)
		conn.Read(resp)
		if resp[0] != 0x05 || resp[1] != 0x00 {
			conn.Close()
			return nil, fmt.Errorf("socks5 auth not supported")
		}
		host, portStr, _ := net.SplitHostPort(targetAddr)
		port, _ := strconv.Atoi(portStr)
		req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
		req = append(req, []byte(host)...)
		req = append(req, byte(port>>8), byte(port))
		conn.Write(req)
		resp = make([]byte, 10)
		conn.Read(resp)
		if resp[1] != 0x00 {
			conn.Close()
			return nil, fmt.Errorf("socks5 connect failed: code %d", resp[1])
		}
		return conn, nil

	case "http", "https":
		dialer := net.Dialer{Timeout: timeout}
		conn, err := dialer.Dial("tcp", proxyHost)
		if err != nil {
			return nil, err
		}
		reqStr := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targetAddr, targetAddr)
		conn.Write([]byte(reqStr))
		resp := make([]byte, 4096)
		n, _ := conn.Read(resp)
		if !strings.HasPrefix(string(resp[:n]), "HTTP/1.1 200") {
			conn.Close()
			return nil, fmt.Errorf("http proxy connect failed: %s", string(resp[:n]))
		}
		return conn, nil

	default:
		return nil, fmt.Errorf("unsupported proxy scheme: %s", u.Scheme)
	}
}

func (c *TCPClient) Send(data []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.conn.SetWriteDeadline(time.Now().Add(c.timeout))
	n, err := c.conn.Write(data)
	if err != nil {
		return fmt.Errorf("write %d bytes: %w", len(data), err)
	}
	if n != len(data) {
		return fmt.Errorf("short write: %d/%d", n, len(data))
	}
	return nil
}

func (c *TCPClient) Recv(size int) ([]byte, error) {
	if size <= 0 {
		size = 4096
	}
	c.mu.Lock()
	c.conn.SetReadDeadline(time.Now().Add(c.timeout))
	c.mu.Unlock()
	buf := make([]byte, size)
	n, err := c.conn.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func (c *TCPClient) RecvN(n int) ([]byte, error) {
	buf := make([]byte, n)
	_, err := c.conn.Read(buf)
	if err != nil {
		return nil, fmt.Errorf("readn %d: %w", n, err)
	}
	return buf, nil
}

func (c *TCPClient) RecvUntil(delim []byte) ([]byte, error) {
	buf := make([]byte, 0)
	tmp := make([]byte, 1)
	for {
		n, err := c.conn.Read(tmp)
		if err != nil {
			return nil, err
		}
		if n == 0 {
			continue
		}
		buf = append(buf, tmp[0])
		if len(buf) >= len(delim) {
			if string(buf[len(buf)-len(delim):]) == string(delim) {
				return buf[:len(buf)-len(delim)], nil
			}
		}
	}
}

func (c *TCPClient) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pool != nil {
		c.pool.Release(c)
		return nil
	}
	return c.conn.Close()
}

func (c *TCPClient) RemoteAddr() string {
	return c.conn.RemoteAddr().String()
}

func (c *TCPClient) LocalAddr() string {
	return c.conn.LocalAddr().String()
}

func (c *TCPClient) SetTimeout(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.timeout = d
}

func (c *TCPClient) IsTLS() bool {
	return c.tls
}

func (c *TCPClient) UpgradeTLS(cfg *tls.Config) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	tlsConn := tls.Client(c.conn, cfg)
	if err := tlsConn.Handshake(); err != nil {
		return fmt.Errorf("tls upgrade: %w", err)
	}
	c.conn = tlsConn
	c.tls = true
	return nil
}

func (c *TCPClient) HealthCheck() error {
	c.mu.Lock()
	c.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	c.mu.Unlock()
	one := []byte{0}
	err := c.conn.SetReadDeadline(time.Now().Add(time.Millisecond))
	if err != nil {
		return err
	}
	_ = one
	return nil
}

type ConnPool struct {
	clients chan *TCPClient
	cfg     TCPConfig
	mu      sync.Mutex
}

func NewConnPool(cfg TCPConfig, size int) *ConnPool {
	if size <= 0 {
		size = 5
	}
	p := &ConnPool{
		clients: make(chan *TCPClient, size),
		cfg:     cfg,
	}
	for i := 0; i < size; i++ {
		go p.preconnect()
	}
	return p
}

func (p *ConnPool) preconnect() {
	c, err := Dial(p.cfg)
	if err != nil {
		return
	}
	c.pool = p
	p.clients <- c
}

func (p *ConnPool) Acquire() (*TCPClient, error) {
	select {
	case c := <-p.clients:
		return c, nil
	default:
		return Dial(p.cfg)
	}
}

func (p *ConnPool) Release(c *TCPClient) {
	select {
	case p.clients <- c:
	default:
		c.mu.Lock()
		c.conn.Close()
		c.mu.Unlock()
	}
}

func (p *ConnPool) Close() {
	close(p.clients)
	for c := range p.clients {
		c.conn.Close()
	}
}

func addrPort(host string, port int) string {
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func IsOpen(host string, port int, timeout time.Duration) bool {
	conn, err := net.DialTimeout("tcp", addrPort(host, port), timeout)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

type ConnResult struct {
	Host     string
	Port     int
	Open     bool
	Banner   string
	Duration time.Duration
	Error    string
}

func ScanTCP(host string, ports []int, timeout time.Duration) []ConnResult {
	results := make([]ConnResult, 0, len(ports))
	sem := make(chan struct{}, 20)
	resultCh := make(chan ConnResult, len(ports))

	for _, port := range ports {
		sem <- struct{}{}
		go func(p int) {
			defer func() { <-sem }()
			start := time.Now()
			conn, err := net.DialTimeout("tcp", addrPort(host, p), timeout)
			duration := time.Since(start)

			r := ConnResult{Host: host, Port: p, Open: err == nil, Duration: duration}
			if err != nil {
				r.Error = err.Error()
			} else {
				conn.SetReadDeadline(time.Now().Add(timeout / 2))
				buf := make([]byte, 256)
				n, _ := conn.Read(buf)
				if n > 0 {
					r.Banner = string(buf[:n])
				}
				conn.Close()
			}
			resultCh <- r
		}(port)
	}

	for i := 0; i < len(ports); i++ {
		results = append(results, <-resultCh)
	}

	return results
}

func GrabBanner(host string, port int, timeout time.Duration) string {
	if IsOpen(host, port, timeout) {
		conn, err := net.DialTimeout("tcp", addrPort(host, port), timeout)
		if err == nil {
			defer conn.Close()
			conn.SetReadDeadline(time.Now().Add(timeout))
			buf := make([]byte, 1024)
			n, _ := conn.Read(buf)
			if n > 0 {
				return string(buf[:n])
			}
		}
	}
	return ""
}


