package core

import (
	"encoding/binary"
	"fmt"
	"math/rand"
	"net"
	"sync"
	"time"
)

type ICMPChanEngine struct {
	mu          sync.RWMutex
	running     bool
	stopCh      chan struct{}
	listeners   []*icmpListener
	messagesIn  int64
	messagesOut int64
	lastMsg     time.Time
}

type icmpListener struct {
	id    string
	conn  *net.IPConn
	data  chan []byte
	done  chan struct{}
}

var GlobalICMPChan *ICMPChanEngine

func InitICMPChanEngine() *ICMPChanEngine {
	i := &ICMPChanEngine{stopCh: make(chan struct{})}
	GlobalICMPChan = i
	return i
}

func (ic *ICMPChanEngine) Start() {
	ic.mu.Lock()
	defer ic.mu.Unlock()
	if ic.running {
		return
	}
	ic.running = true
}

func (ic *ICMPChanEngine) Stop() {
	close(ic.stopCh)
	ic.mu.Lock()
	ic.running = false
	for _, l := range ic.listeners {
		close(l.done)
		l.conn.Close()
	}
	ic.listeners = nil
	ic.mu.Unlock()
}

func (ic *ICMPChanEngine) Listen(id, addr string) error {
	udpAddr, err := net.ResolveIPAddr("ip4:icmp", addr)
	if err != nil {
		return err
	}

	conn, err := net.ListenIP("ip4:icmp", udpAddr)
	if err != nil {
		return err
	}

	l := &icmpListener{
		id:   id,
		conn: conn,
		data: make(chan []byte, 100),
		done: make(chan struct{}),
	}

	ic.mu.Lock()
	ic.listeners = append(ic.listeners, l)
	ic.mu.Unlock()

	go ic.receiveLoop(l)
	return nil
}

func (ic *ICMPChanEngine) receiveLoop(l *icmpListener) {
	buf := make([]byte, 1500)
	for {
		select {
		case <-l.done:
			return
		default:
			l.conn.SetReadDeadline(time.Now().Add(1 * time.Second))
			n, _, err := l.conn.ReadFromIP(buf)
			if err != nil {
				continue
			}

			if n < 28 {
				continue
			}

			payload := buf[28:n]
			if len(payload) > 0 {
				l.data <- payload
				ic.mu.Lock()
				ic.messagesIn++
				ic.lastMsg = time.Now()
				ic.mu.Unlock()
			}
		}
	}
}

func (ic *ICMPChanEngine) Send(target string, data []byte) error {
	raddr, err := net.ResolveIPAddr("ip4:icmp", target)
	if err != nil {
		return err
	}

	conn, err := net.DialIP("ip4:icmp", nil, raddr)
	if err != nil {
		return err
	}
	defer conn.Close()

	packet := make([]byte, 28+len(data))
	packet[0] = 8
	packet[1] = 0
	binary.BigEndian.PutUint16(packet[2:4], 0)
	binary.BigEndian.PutUint16(packet[4:6], uint16(rand.Intn(65535)))
	binary.BigEndian.PutUint16(packet[6:8], 0)
	copy(packet[28:], data)

	checksum := icmpChecksum(packet)
	binary.BigEndian.PutUint16(packet[2:4], checksum)

	_, err = conn.Write(packet)
	if err == nil {
		ic.mu.Lock()
		ic.messagesOut++
		ic.lastMsg = time.Now()
		ic.mu.Unlock()
	}

	return err
}

func (ic *ICMPChanEngine) Receive(id string) ([]byte, bool) {
	ic.mu.RLock()
	defer ic.mu.RUnlock()

	for _, l := range ic.listeners {
		if l.id == id {
			select {
			case data := <-l.data:
				return data, true
			default:
				return nil, false
			}
		}
	}

	return nil, false
}

func (ic *ICMPChanEngine) SendCovert(target string, message string) error {
	encoded := make([]byte, len(message))
	for i := 0; i < len(message); i++ {
		encoded[i] = message[i] ^ 0xAA
	}

	return ic.Send(target, encoded)
}

func (ic *ICMPChanEngine) ReceiveCovert(id string) (string, bool) {
	data, ok := ic.Receive(id)
	if !ok {
		return "", false
	}

	for i := range data {
		data[i] ^= 0xAA
	}

	return string(data), true
}

func icmpChecksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i < len(data)-1; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i:]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum>>16 > 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}

func (ic *ICMPChanEngine) GetStats() map[string]interface{} {
	ic.mu.RLock()
	defer ic.mu.RUnlock()
	return map[string]interface{}{
		"running":      ic.running,
		"listeners":    len(ic.listeners),
		"messages_in":  ic.messagesIn,
		"messages_out": ic.messagesOut,
		"last_msg":     ic.lastMsg,
	}
}

var _ = fmt.Sprintf
