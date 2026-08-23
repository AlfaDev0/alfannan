package scanner

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"time"
)

type AMQPResult struct {
	Open       bool
	TLS        bool
	Version    string
	NoAuth     bool
	ServerInfo string
}

func ScanAMQP(target string, port int) (*AMQPResult, error) {
	if port == 0 {
		port = 5672
	}

	isTLS := (port == 5671)

	addr := net.JoinHostPort(target, fmt.Sprintf("%d", port))
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return &AMQPResult{Open: false}, nil
	}
	defer conn.Close()

	result := &AMQPResult{Open: true, TLS: isTLS}
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	amqpHeader := []byte("AMQP\x00\x01\x00\x00")
	if _, err := conn.Write(amqpHeader); err != nil {
		return result, nil
	}

	resp := make([]byte, 8)
	n, err := conn.Read(resp)
	if err != nil || n < 8 {
		return result, nil
	}

	if string(resp[:4]) == "AMQP" {
		major := resp[4]
		minor := resp[5]
		result.Version = fmt.Sprintf("%d.%d", major, minor)
	}

	conn.SetDeadline(time.Now().Add(5 * time.Second))

	startFrame := make([]byte, 4096)
	n, err = conn.Read(startFrame)
	if err == nil && n > 0 {
		info := parseAMQPStartFrame(startFrame[:n])
		if info != "" {
			result.ServerInfo = info
		}
	}

	result.NoAuth = TestAMQPNoAuth(target)

	return result, nil
}

func parseAMQPStartFrame(data []byte) string {
	if len(data) < 4 {
		return ""
	}

	if data[0] != 0x00 {
		return ""
	}

	dataType := data[1]

	if dataType != 0x0A {
		return ""
	}

	channel := binary.BigEndian.Uint16(data[2:4])
	_ = channel

	if len(data) < 8 {
		return ""
	}

	size := binary.BigEndian.Uint32(data[4:8])
	_ = size

	if len(data) < 12 {
		return ""
	}

	offset := 8

	doff := data[offset]
	_ = doff

	offset += 4

	if offset+4 > len(data) {
		return ""
	}

	frameType := data[offset]
	frameChannel := binary.BigEndian.Uint16(data[offset+1 : offset+3])
	_ = frameType
	_ = frameChannel

	return fmt.Sprintf("channel:%d", channel)
}

func TestAMQPNoAuth(target string) bool {
	addr := net.JoinHostPort(target, "5672")
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return false
	}
	defer conn.Close()

	conn.SetDeadline(time.Now().Add(5 * time.Second))

	header := []byte("AMQP\x00\x01\x00\x00")
	if _, err := conn.Write(header); err != nil {
		return false
	}

	resp := make([]byte, 8)
	if _, err := conn.Read(resp); err != nil {
		return false
	}

	if string(resp[:4]) != "AMQP" {
		return false
	}

	conn.SetDeadline(time.Now().Add(3 * time.Second))

	startFrame := make([]byte, 1024)
	n, err := conn.Read(startFrame)
	if err != nil || n < 20 {
		return false
	}

	data := string(startFrame[:n])
	return strings.Contains(data, "ANONYMOUS") || strings.Contains(data, "PLAIN")
}
