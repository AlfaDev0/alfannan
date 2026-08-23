package plugins

import (
	"context"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
	"alfannan/framework"
)

type IoTScanner struct {
	status framework.ModuleStatus
}

func init() {
	framework.GlobalRegistry.Register(&IoTScanner{})
}

func (m *IoTScanner) Info() framework.ModuleInfo {
	return framework.ModuleInfo{
		ID:          "iot-scanner",
		Name:        "IoT Protocol Scanner",
		Version:     "1.0.0",
		Author:      "Qaher Team",
		Description: "مسح بروتوكولات إنترنت الأشياء - MQTT, CoAP, Modbus/TCP",
		Type:        framework.TypeScanner,
		Tags:        []string{"iot", "mqtt", "coap", "modbus", "scada", "industrial"},
		Platforms:   []string{"linux", "windows", "darwin"},
		License:     "UNLICENSE",
	}
}

func (m *IoTScanner) Init(ctx context.Context) error {
	m.status = framework.StatusActive
	return nil
}

func (m *IoTScanner) Run(ctx context.Context, opts map[string]interface{}, auth *framework.AuthContext) (*framework.Result, error) {
	target, _ := opts["target"].(string)
	if target == "" {
		return nil, fmt.Errorf("target is required")
	}

	var findings []string

	scanMQTT := func(host string) {
		conn, err := net.DialTimeout("tcp", host+":1883", 3*time.Second)
		if err == nil {
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(4 * time.Second))
			connectPacket := []byte{
				0x10, 0x1e, 0x00, 0x04, 0x4d, 0x51, 0x54, 0x54,
				0x04, 0x02, 0x00, 0x3c, 0x00, 0x12,
				0x71, 0x61, 0x68, 0x65, 0x72, 0x5f, 0x69, 0x6f,
				0x74, 0x5f, 0x73, 0x63, 0x61, 0x6e, 0x6e, 0x65,
				0x72, 0x00,
			}
			_, err = conn.Write(connectPacket)
			if err != nil {
				findings = append(findings, fmt.Sprintf("MQTT broker found at %s:1883 but connection refused", host))
				return
			}
			buf := make([]byte, 256)
			n, _ := conn.Read(buf)
			if n >= 4 && buf[0] == 0x20 {
				reasonCode := buf[3]
				if reasonCode == 0x00 {
					findings = append(findings, fmt.Sprintf("MQTT broker accessible (no auth) at %s:1883", host))
				} else if reasonCode == 0x05 {
					findings = append(findings, fmt.Sprintf("MQTT broker at %s:1883 requires authentication", host))
				} else {
					findings = append(findings, fmt.Sprintf("MQTT broker at %s:1883 (connack code: %d)", host, reasonCode))
				}
			}
		}
	}

	scanCoAP := func(host string) {
		conn, err := net.DialTimeout("udp", host+":5683", 3*time.Second)
		if err == nil {
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(3 * time.Second))
			// CoAP GET /.well-known/core
			coapDiscover := []byte{
				0x40, 0x01, 0x00, 0x00,
				0x00, 0x01, 0x00, 0x00,
				0xff, 0xfe, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x00,
				0xbb, 0x2e, 0x77, 0x65,
				0x6c, 0x6c, 0x2d, 0x6b,
				0x6e, 0x6f, 0x77, 0x6e,
				0x2f, 0x63, 0x6f, 0x72,
				0x65, 0x00, 0xff,
			}
			_, err = conn.Write(coapDiscover)
			if err == nil {
				buf := make([]byte, 1500)
				n, _ := conn.Read(buf)
				if n > 0 {
					findings = append(findings, fmt.Sprintf("CoAP service discovered at %s:5683 (response: %d bytes)", host, n))
				}
			}
		}
	}

	scanModbus := func(host string) {
		conn, err := net.DialTimeout("tcp", host+":502", 3*time.Second)
		if err == nil {
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(3 * time.Second))
			// Modbus read device identification
			modbusReq := []byte{
				0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, 0x2b,
				0x0e, 0x01, 0x00,
			}
			_, err = conn.Write(modbusReq)
			if err == nil {
				buf := make([]byte, 256)
				n, _ := conn.Read(buf)
				if n > 0 {
					findings = append(findings, fmt.Sprintf("Modbus/TCP device found at %s:502 (response: %d bytes)", host, n))
				}
			}
		}
	}

	hostParts := strings.Split(target, ":")
	host := hostParts[0]

	var wg sync.WaitGroup
	wg.Add(3)

	go func() {
		defer wg.Done()
		scanMQTT(host)
	}()
	go func() {
		defer wg.Done()
		scanCoAP(host)
	}()
	go func() {
		defer wg.Done()
		scanModbus(host)
	}()
	wg.Wait()

	if len(findings) == 0 {
		findings = append(findings, "No IoT services discovered on target")
	}

	return &framework.Result{
		Status: "success",
		Data:   map[string]interface{}{"target": host, "findings": findings},
		Output: findings,
	}, nil
}

func (m *IoTScanner) Stop(ctx context.Context) error {
	m.status = framework.StatusInactive
	return nil
}

func (m *IoTScanner) Status() framework.ModuleStatus {
	return m.status
}

func (m *IoTScanner) Options() []framework.Option {
	return []framework.Option{
		{Name: "target", Type: "string", Description: "Target IP or hostname", Required: true},
		{Name: "check_mqtt", Type: "bool", Default: true, Description: "Check MQTT broker (1883)"},
		{Name: "check_coap", Type: "bool", Default: true, Description: "Check CoAP service (5683)"},
		{Name: "check_modbus", Type: "bool", Default: true, Description: "Check Modbus/TCP (502)"},
	}
}

func (m *IoTScanner) Validate(opts map[string]interface{}) error {
	if _, ok := opts["target"]; !ok {
		return fmt.Errorf("target is required")
	}
	return nil
}
