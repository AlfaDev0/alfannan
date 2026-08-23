package scanner

import (
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"time"
)

type MQTTResult struct {
	Open       bool
	Version    string
	NoAuth     bool
	Topics     []string
	BrokerInfo string
}

func ScanMQTT(target string, port int) (*MQTTResult, error) {
	if port == 0 {
		port = 1883
	}

	addr := net.JoinHostPort(target, fmt.Sprintf("%d", port))
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return &MQTTResult{Open: false}, nil
	}
	defer conn.Close()

	result := &MQTTResult{Open: true}
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	version, brokerInfo, err := mqttHandshake(conn)
	if err == nil {
		result.Version = version
		result.BrokerInfo = brokerInfo
	}

	result.NoAuth = TestMQTTNoAuth(target)

	result.Topics, _ = EnumerateMQTTTopics(target)

	return result, nil
}

func mqttHandshake(conn net.Conn) (string, string, error) {
	versions := []struct {
		name    string
		level   byte
		proto   []byte
	}{
		{"5.0", 5, []byte("MQTT")},
		{"3.1.1", 4, []byte("MQTT")},
		{"3.1", 3, []byte("MQIsdp")},
	}

	for _, v := range versions {
		clientID := fmt.Sprintf("alfannan_%d", time.Now().UnixNano()%1000000)
		clientIDBytes := []byte(clientID)

		remainingLen := 2 + len(v.proto) + 1 + 1 + 2 + 2 + len(clientIDBytes)
		packet := buildMQTTConnect(v.proto, v.level, clientIDBytes, remainingLen)

		conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write(packet); err != nil {
			continue
		}

		header := make([]byte, 1)
		if _, err := conn.Read(header); err != nil {
			continue
		}

		if header[0] != 0x20 {
			continue
		}

		remLen, err := decodeRemainingLength(conn)
		if err != nil {
			continue
		}

		payload := make([]byte, remLen)
		if _, err := conn.Read(payload); err != nil {
			continue
		}

		if len(payload) < 1 {
			continue
		}

		reasonCode := payload[0]

		var info string
		if len(payload) > 2 {
			propLen := int(payload[1])
			if propLen > 0 && len(payload) >= 2+propLen {
				info = parseMQTTProperties(payload[2 : 2+propLen])
			}
		}

		if reasonCode == 0 {
			return v.name, info, nil
		}

		return v.name, fmt.Sprintf("connack code: %d", reasonCode), nil
	}

	return "", "", fmt.Errorf("no MQTT version matched")
}

func buildMQTTConnect(proto []byte, level byte, clientID []byte, remainingLen int) []byte {
	packet := []byte{0x10}
	packet = append(packet, encodeRemainingLength(remainingLen)...)
	protoLen := uint16(len(proto))
	packet = append(packet, byte(protoLen>>8), byte(protoLen))
	packet = append(packet, proto...)
	packet = append(packet, level)
	packet = append(packet, 0x02)
	keepAlive := uint16(60)
	packet = append(packet, byte(keepAlive>>8), byte(keepAlive))
	cidLen := uint16(len(clientID))
	packet = append(packet, byte(cidLen>>8), byte(cidLen))
	packet = append(packet, clientID...)

	return packet
}

func encodeRemainingLength(length int) []byte {
	var enc []byte
	for {
		digit := byte(length % 128)
		length /= 128
		if length > 0 {
			digit |= 0x80
		}
		enc = append(enc, digit)
		if length == 0 {
			break
		}
	}
	return enc
}

func decodeRemainingLength(conn net.Conn) (int, error) {
	multiplier := 1
	value := 0
	for {
		buf := make([]byte, 1)
		if _, err := conn.Read(buf); err != nil {
			return 0, err
		}
		digit := buf[0]
		value += int(digit&0x7F) * multiplier
		multiplier *= 128
		if digit&0x80 == 0 {
			break
		}
	}
	return value, nil
}

func parseMQTTProperties(data []byte) string {
	var parts []string
	i := 0
	for i < len(data) {
		if i+1 >= len(data) {
			break
		}
		propType := data[i]
		i++
		switch propType {
		case 0x11:
			if i+2 <= len(data) {
				parts = append(parts, fmt.Sprintf("session_expiry:%d", binary.BigEndian.Uint16(data[i:i+2])))
				i += 2
			}
		case 0x13:
			if i+2 <= len(data) {
				parts = append(parts, fmt.Sprintf("max_packet:%d", binary.BigEndian.Uint16(data[i:i+2])))
				i += 2
			}
		case 0x12:
			if i+2 <= len(data) {
				recvMax := binary.BigEndian.Uint16(data[i : i+2])
				if recvMax > 0 {
					parts = append(parts, fmt.Sprintf("recv_max:%d", recvMax))
				}
				i += 2
			}
		case 0x15:
			if i+2 <= len(data) {
				parts = append(parts, fmt.Sprintf("max_qos:%d", data[i]))
				i++
			}
		case 0x1A:
			if i < len(data) {
				strLen := int(data[i])
				i++
				if i+strLen <= len(data) {
					parts = append(parts, fmt.Sprintf("assigned_id:%s", string(data[i:i+strLen])))
					i += strLen
				}
			}
		case 0x1C:
			if i < len(data) {
				strLen := int(data[i])
				i++
				if i+strLen <= len(data) {
					parts = append(parts, fmt.Sprintf("server_ref:%s", string(data[i:i+strLen])))
					i += strLen
				}
			}
		default:
			i++
		}
	}
	return strings.Join(parts, " | ")
}

func TestMQTTNoAuth(target string) bool {
	addr := net.JoinHostPort(target, "1883")
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return false
	}
	defer conn.Close()

	conn.SetDeadline(time.Now().Add(5 * time.Second))

	clientID := []byte(fmt.Sprintf("noauth_%d", time.Now().UnixNano()%1000000))
	remainingLen := 2 + 4 + 1 + 1 + 2 + 2 + len(clientID)
	packet := buildMQTTConnect([]byte("MQTT"), 4, clientID, remainingLen)

	if _, err := conn.Write(packet); err != nil {
		return false
	}

	header := make([]byte, 1)
	if _, err := conn.Read(header); err != nil {
		return false
	}
	if header[0] != 0x20 {
		return false
	}

	remLen, err := decodeRemainingLength(conn)
	if err != nil {
		return false
	}

	payload := make([]byte, remLen)
	if _, err := conn.Read(payload); err != nil {
		return false
	}

	return len(payload) > 0 && payload[0] == 0
}

var commonMQTTTopics = []string{
	"$SYS/broker/version",
	"$SYS/broker/uptime",
	"$SYS/broker/clients/total",
	"$SYS/broker/clients/connected",
	"$SYS/broker/load/bytes/received",
	"$SYS/broker/load/bytes/sent",
	"$SYS/broker/messages/stored",
	"$SYS/broker/version",
	"$SYS/broker/uptime",
	"$SYS/broker/clients/total",
	"$SYS/broker/clients/connected",
	"$SYS/broker/clients/disconnected",
	"$SYS/broker/clients/maximum",
	"$SYS/broker/messages/sent",
	"$SYS/broker/messages/received",
	"$SYS/broker/messages/dropped",
	"$SYS/broker/bytes/sent",
	"$SYS/broker/bytes/received",
	"$SYS/broker/publish/sent",
	"$SYS/broker/publish/received",
	"$SYS/broker/subscriptions/count",
	"$SYS/broker/retained messages/count",
	"$SYS/broker/heap/current",
	"$SYS/broker/heap/maximum",
	"$SYS/broker/store/messages/count",
	"$SYS/broker/store/messages/bytes",
	"$SYS/broker/version",
	"$SYS/broker/uptime",
	"$SYS/broker/timestamp",
	"$SYS/broker/time",
	"$SYS/broker/sysdescr",
	"$SYS/broker/contact",
	"$SYS/broker/location",
	"$SYS/broker/commands/sys_uptime",
	"test/topic",
	"data/sensor1",
	"data/sensor2",
	"status",
	"status/device",
	"events",
	"alerts",
	"telemetry",
	"config",
	"command",
}

func EnumerateMQTTTopics(target string) ([]string, error) {
	var found []string

	addr := net.JoinHostPort(target, "1883")
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	conn.SetDeadline(time.Now().Add(8 * time.Second))

	clientID := []byte(fmt.Sprintf("enum_%d", time.Now().UnixNano()%1000000))
	remainingLen := 2 + 4 + 1 + 1 + 2 + 2 + len(clientID)
	packet := buildMQTTConnect([]byte("MQTT"), 4, clientID, remainingLen)

	if _, err := conn.Write(packet); err != nil {
		return nil, err
	}

	header := make([]byte, 4)
	if _, err := conn.Read(header); err != nil {
		return nil, err
	}

	if header[0] != 0x20 {
		return nil, fmt.Errorf("unexpected response: %x", header[0])
	}

	remLen := int(header[1])
	payload := make([]byte, remLen)
	if _, err := conn.Read(payload); err != nil {
		return nil, err
	}

	for _, topic := range commonMQTTTopics {
		topicBytes := []byte(topic)
		pkt := make([]byte, 0)
		pkt = append(pkt, 0x82)
		pkt = append(pkt, encodeRemainingLength(2+len(topicBytes))...)
		topicLen := uint16(len(topicBytes))
		pkt = append(pkt, byte(topicLen>>8), byte(topicLen))
		pkt = append(pkt, topicBytes...)

		conn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := conn.Write(pkt); err != nil {
			continue
		}

		resp := make([]byte, 4)
		n, _ := conn.Read(resp)
		if n > 0 && resp[0] == 0x90 {
			found = append(found, topic)
		}
	}

	return found, nil
}
