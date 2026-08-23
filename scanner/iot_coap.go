package scanner

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"time"
)

type CoAPResult struct {
	Open      bool
	Resources []string
	DeviceInfo string
	Security  string
}

func ScanCoAP(target string, port int) (*CoAPResult, error) {
	if port == 0 {
		port = 5683
	}

	addr := net.JoinHostPort(target, fmt.Sprintf("%d", port))
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return &CoAPResult{Open: false}, nil
	}

	conn, err := net.DialTimeout("udp", addr, 5*time.Second)
	if err != nil {
		return &CoAPResult{Open: false}, nil
	}
	defer conn.Close()

	result := &CoAPResult{Open: true, Security: "NoSec"}

	resources, deviceInfo := coapDiscover(conn, udpAddr)
	result.Resources = resources
	result.DeviceInfo = deviceInfo

	return result, nil
}

func coapDiscover(conn net.Conn, addr *net.UDPAddr) ([]string, string) {
	var resources []string
	var deviceInfo string

	msgID := uint16(time.Now().UnixNano() & 0xFFFF)

	paths := []string{
		".well-known/core",
		"device/info",
		"device",
		"info",
		"status",
		"health",
		"version",
		"description",
		"name",
		"model",
		"manufacturer",
		"serial",
	}

	for _, path := range paths {
		req := buildCoAPGet(msgID, path)
		conn.SetDeadline(time.Now().Add(3 * time.Second))

		if _, err := conn.Write(req); err != nil {
			continue
		}

		resp := make([]byte, 2048)
		n, err := conn.Read(resp)
		if err != nil {
			continue
		}

		if n < 4 {
			continue
		}

		payload := parseCoAPResponse(resp[:n])
		if payload == "" {
			continue
		}

		if path == ".well-known/core" {
			for _, part := range strings.Fields(payload) {
				part = strings.TrimSpace(part)
				if strings.HasPrefix(part, "<") && strings.Contains(part, ">") {
					resource := strings.Trim(part, "<>")
					if strings.Contains(resource, "/") {
						resources = append(resources, resource)
					}
				} else if strings.Contains(part, "rt=") || strings.Contains(part, "if=") {
					if len(resources) > 0 {
						resources[len(resources)-1] += " " + part
					}
				}
			}
		} else {
			if deviceInfo == "" {
				deviceInfo = fmt.Sprintf("%s: %s", path, payload)
			}
		}

		msgID++
	}

	if len(resources) == 0 {
		resources = nil
	}

	return resources, deviceInfo
}

func buildCoAPGet(msgID uint16, path string) []byte {
	version := byte(1)
	tokenLen := byte(1)
	code := byte(1)
	msgType := byte(0)

	packet := []byte{
		version<<6 | msgType<<4 | tokenLen,
		code,
		byte(msgID >> 8),
		byte(msgID),
	}

	packet = append(packet, byte(0xFF))
	token := byte(0x01)
	packet = append(packet, token)

	packet = append(packet, addCoAPOption(11, []byte(path))...)

	packet = append(packet, 0xFF)

	return packet
}

func addCoAPOption(optNum uint16, value []byte) []byte {
	var buf []byte

	if optNum < 13 {
		buf = append(buf, byte(optNum<<4))
	} else if optNum < 269 {
		buf = append(buf, byte(13<<4)|byte(optNum-13))
	} else {
		buf = append(buf, byte(14<<4)|byte((optNum-269)>>8))
		buf = append(buf, byte((optNum-269)&0xFF))
	}

	buf = append(buf, value...)
	return buf
}

func parseCoAPResponse(data []byte) string {
	if len(data) < 4 {
		return ""
	}

	code := data[1]
	if code == 0 {
		return ""
	}

	var payload []byte
	offset := 4

	if len(data) > offset {
		tokenLen := int(data[0] & 0x0F)
		offset += tokenLen
	}

	for offset < len(data)-1 {
		optDelta := data[offset] >> 4
		optLen := data[offset] & 0x0F
		offset++

		if optDelta == 15 && optLen == 15 {
			break
		}

		deltaExtra := 0
		lenExtra := 0

		if optDelta == 13 {
			if offset < len(data) {
				deltaExtra = int(data[offset]) + 13
				offset++
			}
		} else if optDelta == 14 {
			if offset+1 < len(data) {
				deltaExtra = int(binary.BigEndian.Uint16(data[offset:offset+2])) + 269
				offset += 2
			}
		}

		if optLen == 13 {
			if offset < len(data) {
				lenExtra = int(data[offset]) + 13
				offset++
			}
		} else if optLen == 14 {
			if offset+1 < len(data) {
				lenExtra = int(binary.BigEndian.Uint16(data[offset:offset+2])) + 269
				offset += 2
			}
		}

		optValueLen := int(optLen)
		if optLen == 13 {
			optValueLen = lenExtra
		} else if optLen == 14 {
			optValueLen = lenExtra
		}
		_ = deltaExtra

		offset += optValueLen
	}

	if offset < len(data) && data[offset] == 0xFF {
		offset++
	}

	if offset < len(data) {
		payload = data[offset:]
	}

	if len(payload) > 0 {
		return strings.TrimSpace(string(payload))
	}

	return ""
}
