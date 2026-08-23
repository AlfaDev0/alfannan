package c2

import (
	"bufio"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"alfannan/core"
)

type WSProtocol struct {
	Config  core.C2Config
	Crypto  *CryptoManager
	Conn    net.Conn
	Reader  *bufio.Reader
	Writer  *bufio.Writer
}

func NewWSProtocol(cfg core.C2Config) *WSProtocol {
	return &WSProtocol{
		Config: cfg,
		Crypto: NewCryptoManager(cfg.PSK),
	}
}

func (p *WSProtocol) Connect(url string) error {
	parts := strings.SplitN(url, "://", 2)
	scheme := parts[0]
	host := parts[1]

	addr := host
	if strings.Contains(addr, "/") {
		addr = strings.SplitN(addr, "/", 2)[0]
	}

	var conn net.Conn
	var err error

	if scheme == "wss" {
		conn, err = tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true})
	} else {
		conn, err = net.DialTimeout("tcp", addr, 10*time.Second)
	}

	if err != nil {
		return fmt.Errorf("ws connect: %v", err)
	}

	p.Conn = conn
	p.Reader = bufio.NewReader(conn)
	p.Writer = bufio.NewWriter(conn)

	return p.handshake(host)
}

func (p *WSProtocol) handshake(host string) error {
	key := base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("%d", time.Now().UnixNano())))

	req := fmt.Sprintf("GET /ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		host, key)

	_, err := p.Writer.WriteString(req)
	if err != nil {
		return err
	}
	p.Writer.Flush()

	resp, err := p.Reader.ReadString('\n')
	if err != nil {
		return err
	}

	if !strings.Contains(resp, "101") {
		return fmt.Errorf("ws handshake failed: %s", resp)
	}

	for {
		line, err := p.Reader.ReadString('\n')
		if err != nil {
			return err
		}
		if line == "\r\n" {
			break
		}
	}

	expectedAccept := p.computeAcceptKey(key)
	_ = expectedAccept

	return nil
}

func (p *WSProtocol) computeAcceptKey(key string) string {
	magic := "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	h := sha1.New()
	h.Write([]byte(key + magic))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func (p *WSProtocol) Send(data []byte) error {
	maskedData := p.maskData(data)
	frame := p.buildFrame(opcodeBinary, maskedData, true)

	_, err := p.Writer.Write(frame)
	if err != nil {
		return err
	}
	return p.Writer.Flush()
}

func (p *WSProtocol) Receive() ([]byte, error) {
	frame, err := p.readFrame()
	if err != nil {
		return nil, err
	}

	return frame.Payload, nil
}

func (p *WSProtocol) Beacon(agent *Agent) ([]Task, error) {
	agentData, err := json.Marshal(agent)
	if err != nil {
		return nil, err
	}

	encrypted, err := p.Crypto.EncryptRaw(agentData)
	if err != nil {
		return nil, err
	}

	if err := p.Send(encrypted); err != nil {
		return nil, err
	}

	data, err := p.Receive()
	if err != nil {
		return nil, err
	}

	decrypted, err := p.Crypto.DecryptRaw(data)
	if err != nil {
		return nil, nil
	}

	var tasks []Task
	if err := json.Unmarshal(decrypted, &tasks); err != nil {
		return nil, err
	}

	return tasks, nil
}

func (p *WSProtocol) SendResult(result *Result) error {
	data, err := json.Marshal(result)
	if err != nil {
		return err
	}

	encrypted, err := p.Crypto.EncryptRaw(data)
	if err != nil {
		return err
	}

	return p.Send(encrypted)
}

const (
	opcodeText   = 0x1
	opcodeBinary = 0x2
	opcodeClose  = 0x8
	opcodePing   = 0x9
	opcodePong   = 0xA
)

type WSFrame struct {
	Fin        bool
	Opcode     byte
	Mask       bool
	PayloadLen uint64
	MaskingKey [4]byte
	Payload    []byte
}

func (p *WSProtocol) buildFrame(opcode byte, payload []byte, fin bool) []byte {
	var frame []byte

	firstByte := byte(opcode)
	if fin {
		firstByte |= 0x80
	}
	frame = append(frame, firstByte)

	secondByte := byte(0x80)

	length := len(payload)
	if length < 126 {
		secondByte |= byte(length)
		frame = append(frame, secondByte)
	} else if length < 65536 {
		secondByte |= 126
		frame = append(frame, secondByte)
		lenBytes := make([]byte, 2)
		binary.BigEndian.PutUint16(lenBytes, uint16(length))
		frame = append(frame, lenBytes...)
	} else {
		secondByte |= 127
		frame = append(frame, secondByte)
		lenBytes := make([]byte, 8)
		binary.BigEndian.PutUint64(lenBytes, uint64(length))
		frame = append(frame, lenBytes...)
	}

	maskKey := []byte{0x00, 0x00, 0x00, 0x00}
	frame = append(frame, maskKey...)

	masked := p.maskData(payload)
	frame = append(frame, masked...)

	return frame
}

func (p *WSProtocol) readFrame() (*WSFrame, error) {
	frame := &WSFrame{}

	firstByte := make([]byte, 1)
	if _, err := io.ReadFull(p.Reader, firstByte); err != nil {
		return nil, err
	}

	frame.Fin = (firstByte[0] & 0x80) != 0
	frame.Opcode = firstByte[0] & 0x0F

	secondByte := make([]byte, 1)
	if _, err := io.ReadFull(p.Reader, secondByte); err != nil {
		return nil, err
	}

	frame.Mask = (secondByte[0] & 0x80) != 0
	frame.PayloadLen = uint64(secondByte[0] & 0x7F)

	if frame.PayloadLen == 126 {
		lenBytes := make([]byte, 2)
		if _, err := io.ReadFull(p.Reader, lenBytes); err != nil {
			return nil, err
		}
		frame.PayloadLen = uint64(binary.BigEndian.Uint16(lenBytes))
	} else if frame.PayloadLen == 127 {
		lenBytes := make([]byte, 8)
		if _, err := io.ReadFull(p.Reader, lenBytes); err != nil {
			return nil, err
		}
		frame.PayloadLen = binary.BigEndian.Uint64(lenBytes)
	}

	if frame.Mask {
		if _, err := io.ReadFull(p.Reader, frame.MaskingKey[:]); err != nil {
			return nil, err
		}
	}

	frame.Payload = make([]byte, frame.PayloadLen)
	if _, err := io.ReadFull(p.Reader, frame.Payload); err != nil {
		return nil, err
	}

	if frame.Mask {
		for i := range frame.Payload {
			frame.Payload[i] ^= frame.MaskingKey[i%4]
		}
	}

	return frame, nil
}

func (p *WSProtocol) maskData(data []byte) []byte {
	masked := make([]byte, len(data))
	key := []byte{0x00, 0x00, 0x00, 0x00}

	for i := range data {
		masked[i] = data[i] ^ key[i%4]
	}

	return masked
}

func (p *WSProtocol) Close() error {
	closeFrame := p.buildFrame(opcodeClose, []byte{}, true)
	p.Writer.Write(closeFrame)
	p.Writer.Flush()
	return p.Conn.Close()
}


