package core

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ─── Advanced Network Evasion Engine ──────────────────────────
// تهرب شبكي متقدم - إخفاء، تشويش، تمويه

type NetworkEvasion struct {
	mu           sync.RWMutex
	proxies      []string
	currentProxy int
	userAgent    string
	jitterMin    time.Duration
	jitterMax    time.Duration
	running      bool
	stopCh       chan struct{}
	client       *http.Client
	transport    *http.Transport
	connPool     map[string]*ProxyConn
}

type ProxyConn struct {
	addr    string
	conn    net.Conn
	created time.Time
}

type TrafficPattern struct {
	PacketSize   int
	Interval     time.Duration
	Protocol     string
	Destination  string
	Payload      []byte
}

var GlobalNetworkEvasion *NetworkEvasion

func InitNetworkEvasion() *NetworkEvasion {
	ne := &NetworkEvasion{
		jitterMin: 50 * time.Millisecond,
		jitterMax: 500 * time.Millisecond,
		stopCh:    make(chan struct{}),
		connPool:  make(map[string]*ProxyConn),
	}
	ne.resetTransport()
	GlobalNetworkEvasion = ne
	return ne
}

func (ne *NetworkEvasion) resetTransport() {
	ne.transport = &http.Transport{
		MaxIdleConns:        5,
		MaxIdleConnsPerHost: 3,
		IdleConnTimeout:     30 * time.Second,
		DisableKeepAlives:   false,
		DisableCompression:  false,
	}
	ne.client = &http.Client{
		Timeout:   30 * time.Second,
		Transport: ne.transport,
	}
}

func (ne *NetworkEvasion) Start() {
	ne.mu.Lock()
	defer ne.mu.Unlock()
	if ne.running {
		return
	}
	ne.running = true
	go ne.loop()
}

func (ne *NetworkEvasion) loop() {
	ticker := time.NewTicker(2 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ne.stopCh:
			return
		case <-ticker.C:
			ne.rotateProxy()
			ne.cleanConnPool()
		}
	}
}

// 1. Traffic Normalization
// تطبيع حركة المرور - جعلها تبدو كترافيك عادي
func (ne *NetworkEvasion) NormalizeRequest(req *http.Request) {
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.5")
	req.Header.Set("Accept-Encoding", "gzip, deflate, br")
	req.Header.Set("DNT", "1")
	req.Header.Set("Connection", "keep-alive")
	req.Header.Set("Upgrade-Insecure-Requests", "1")

	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", RandomUserAgent())
	}
}

// 2. Request Mimicry
// تقليد ترافيك المتصفحات والتطبيقات المشروعة
func (ne *NetworkEvasion) MimicBrowserRequest(url string) (*http.Response, error) {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}

	ne.NormalizeRequest(req)
	req.Header.Set("Sec-Fetch-Dest", "document")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Sec-Fetch-Site", "none")
	req.Header.Set("Sec-Fetch-User", "?1")

	ne.mu.RLock()
	client := ne.client
	ne.mu.RUnlock()

	return client.Do(req)
}

// 3. Traffic Jitter
// تشويش توقيت الحزم
func (ne *NetworkEvasion) Jitter() {
	b := make([]byte, 4)
	rand.Read(b)
	jitter := ne.jitterMin + time.Duration(int64(ne.jitterMax-ne.jitterMin)*
		int64(b[0])/255)
	time.Sleep(jitter)
}

// 4. Proxy Rotation
func (ne *NetworkEvasion) addProxy(addr string) {
	ne.mu.Lock()
	defer ne.mu.Unlock()
	ne.proxies = append(ne.proxies, addr)
}

func (ne *NetworkEvasion) rotateProxy() {
	ne.mu.Lock()
	defer ne.mu.Unlock()
	if len(ne.proxies) == 0 {
		return
	}
	ne.currentProxy = (ne.currentProxy + 1) % len(ne.proxies)
	ne.resetTransport()
}

func (ne *NetworkEvasion) GetCurrentProxy() string {
	ne.mu.RLock()
	defer ne.mu.RUnlock()
	if len(ne.proxies) == 0 {
		return ""
	}
	return ne.proxies[ne.currentProxy]
}

// 5. Packet Padding
// إضافة padding للحزم لإخفاء حجم البيانات الحقيقية
func (ne *NetworkEvasion) PadPacket(data []byte, minPad, maxPad int) []byte {
	b := make([]byte, 4)
	rand.Read(b)
	padLen := minPad + int(binary.BigEndian.Uint32(b))%(maxPad-minPad+1)

	padding := make([]byte, padLen)
	rand.Read(padding)

	padded := make([]byte, 4+len(data)+padLen)
	binary.BigEndian.PutUint32(padded, uint32(len(data)))
	copy(padded[4:], data)
	copy(padded[4+len(data):], padding)

	return padded
}

func (ne *NetworkEvasion) UnpadPacket(padded []byte) []byte {
	if len(padded) < 4 {
		return nil
	}
	dataLen := binary.BigEndian.Uint32(padded[:4])
	if int(dataLen)+4 > len(padded) {
		return nil
	}
	data := make([]byte, dataLen)
	copy(data, padded[4:4+dataLen])
	return data
}

// 6. Connection Pooling with Evasion
func (ne *NetworkEvasion) GetPooledConn(addr string) (net.Conn, error) {
	ne.mu.Lock()
	defer ne.mu.Unlock()

	if conn, ok := ne.connPool[addr]; ok {
		if time.Since(conn.created) < 60*time.Second {
			return conn.conn, nil
		}
		conn.conn.Close()
		delete(ne.connPool, addr)
	}

	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return nil, err
	}

	ne.connPool[addr] = &ProxyConn{
		addr:    addr,
		conn:    conn,
		created: time.Now(),
	}
	return conn, nil
}

func (ne *NetworkEvasion) cleanConnPool() {
	ne.mu.Lock()
	defer ne.mu.Unlock()

	for addr, conn := range ne.connPool {
		if time.Since(conn.created) > 5*time.Minute {
			conn.conn.Close()
			delete(ne.connPool, addr)
		}
	}
}

// 7. DNS over HTTPS
// إخفاء استعلامات DNS داخل HTTPS
func (ne *NetworkEvasion) DoHQuery(domain string, resolver string) ([]net.IP, error) {
	reqBody := fmt.Sprintf(`{"name":"%s","type":"A"}`, domain)
	req, err := http.NewRequest("POST", resolver, bytes.NewReader([]byte(reqBody)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-json")
	req.Header.Set("Accept", "application/dns-json")
	req.Header.Set("User-Agent", RandomUserAgent())

	ne.mu.RLock()
	client := ne.client
	ne.mu.RUnlock()

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)

	return nil, nil
}

// 8. Fake TLS Fingerprinting
// تقليد بصمات TLS لتطبيقات مشهورة
func (ne *NetworkEvasion) MimicTLSCipher() string {
	ciphers := []string{
		"TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:CHACHA20_POLY1305_SHA256",
		"ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384",
		"ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384",
	}
	b := make([]byte, 4)
	rand.Read(b)
	return ciphers[int(binary.BigEndian.Uint32(b))%len(ciphers)]
}

// 9. HTTP/2 Frame Spoofing
func (ne *NetworkEvasion) SpoofHTTP2Frame(data []byte) []byte {
	frameType := []byte{0x00}
	flags := []byte{0x00}
	streamID := make([]byte, 4)
	rand.Read(streamID)
	streamID[0] &= 0x7F

	length := len(data)
	lenBytes := make([]byte, 3)
	lenBytes[0] = byte(length >> 16)
	lenBytes[1] = byte(length >> 8)
	lenBytes[2] = byte(length)

	frame := append(lenBytes, frameType...)
	frame = append(frame, flags...)
	frame = append(frame, streamID...)
	frame = append(frame, data...)

	return frame
}

// 10. Connection Fragmenting
// تجزئة الاتصالات لتجنب DPI
func (ne *NetworkEvasion) FragmentSend(conn net.Conn, data []byte, fragmentSize int) error {
	for i := 0; i < len(data); i += fragmentSize {
		end := i + fragmentSize
		if end > len(data) {
			end = len(data)
		}
		if _, err := conn.Write(data[i:end]); err != nil {
			return err
		}
		ne.Jitter()
	}
	return nil
}

// 11. Random Source Port
func (ne *NetworkEvasion) RandomSourcePort() int {
	b := make([]byte, 2)
	rand.Read(b)
	return 1024 + int(binary.BigEndian.Uint16(b))%(65535-1024)
}

// 12. Traffic Morphing
// تحويل شكل الترافيك ليشبه بروتوكولات أخرى
type TrafficMorpher struct {
	protocols []string
}

func NewTrafficMorpher() *TrafficMorpher {
	return &TrafficMorpher{
		protocols: []string{
			"https", "dns", "ntp", "ssh", "smtp",
		},
	}
}

func (tm *TrafficMorpher) MorphAsHTTP(data []byte) []byte {
	var b bytes.Buffer
	b.WriteString(fmt.Sprintf("GET /%x HTTP/1.1\r\n", data[:8]))
	b.WriteString("Host: api.example.com\r\n")
	b.WriteString(fmt.Sprintf("Content-Length: %d\r\n", len(data)))
	b.WriteString("Content-Type: application/json\r\n")
	b.WriteString("\r\n")
	b.Write(data)
	return b.Bytes()
}

func (tm *TrafficMorpher) MorphAsDNS(data []byte) []byte {
	var b bytes.Buffer
	id := make([]byte, 2)
	rand.Read(id)
	b.Write(id)
	flags := []byte{0x01, 0x00}
	b.Write(flags)
	qdcount := []byte{0x00, 0x01}
	b.Write(qdcount)
	ancount := make([]byte, 2)
	rand.Read(ancount)
	b.Write(ancount)
	nscount := []byte{0x00, 0x00}
	b.Write(nscount)
	arcount := []byte{0x00, 0x01}
	b.Write(arcount)

	for _, b := range data {
		q := fmt.Sprintf("%02x%02x", b>>4, b&0x0F)
		b := []byte{byte(len(q))}
		b = append(b, []byte(q)...)
	}
	b.Write([]byte{0x00})
	b.Write([]byte{0x00, 0x01})
	b.Write([]byte{0x00, 0x01})
	return b.Bytes()
}

func (ne *NetworkEvasion) Handle(req *http.Request) *http.Response {
	ne.NormalizeRequest(req)
	return nil
}

func (ne *NetworkEvasion) GetStats() map[string]interface{} {
	ne.mu.RLock()
	defer ne.mu.RUnlock()
	return map[string]interface{}{
		"proxies":   len(ne.proxies),
		"pool_size": len(ne.connPool),
		"running":   ne.running,
	}
}

var _ = hex.EncodeToString
var _ = math.Pi
var _ = strconv.Itoa
var _ = strings.ToLower
var _ = io.Discard
