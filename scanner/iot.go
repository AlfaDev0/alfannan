package scanner

import (
	"fmt"
	"sync"
)

type IoTResult struct {
	Target    string
	MQTT      *MQTTResult
	CoAP      *CoAPResult
	AMQP      *AMQPResult
	Bluetooth []BTDevice
	TotalOpen int
}

func ScanIoT(target string) *IoTResult {
	result := &IoTResult{Target: target}

	var wg sync.WaitGroup
	var mu sync.Mutex

	wg.Add(1)
	go func() {
		defer wg.Done()
		mqtt, err := ScanMQTT(target, 1883)
		if err != nil {
			return
		}
		mu.Lock()
		result.MQTT = mqtt
		if mqtt.Open {
			result.TotalOpen++
		}
		mu.Unlock()
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		coap, err := ScanCoAP(target, 5683)
		if err != nil {
			return
		}
		mu.Lock()
		result.CoAP = coap
		if coap.Open {
			result.TotalOpen++
		}
		mu.Unlock()
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		amqp, err := ScanAMQP(target, 5672)
		if err != nil {
			return
		}
		mu.Lock()
		result.AMQP = amqp
		if amqp.Open {
			result.TotalOpen++
		}
		mu.Unlock()
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		devices, err := ScanBluetoothDevices()
		if err == nil {
			mu.Lock()
			result.Bluetooth = devices
			mu.Unlock()
		}
	}()

	wg.Wait()

	return result
}

func PrintIoTResult(r *IoTResult) string {
	var out string
	out += fmt.Sprintf("\n  [\033[95m▶\033[0m] IoT Scan Results for \033[96m%s\033[0m\n", r.Target)
	out += fmt.Sprintf("  [\033[36m+\033[0m] Open IoT services: %d\n", r.TotalOpen)

	if r.MQTT != nil {
		out += fmt.Sprintf("  [\033[36m+\033[0m] MQTT: open=%t", r.MQTT.Open)
		if r.MQTT.Open {
			out += fmt.Sprintf(" ver=%s noauth=%t", r.MQTT.Version, r.MQTT.NoAuth)
			if r.MQTT.BrokerInfo != "" {
				out += fmt.Sprintf(" info=%s", r.MQTT.BrokerInfo)
			}
			if len(r.MQTT.Topics) > 0 {
				out += fmt.Sprintf(" topics=%d", len(r.MQTT.Topics))
			}
		}
		out += "\n"
	}

	if r.CoAP != nil {
		out += fmt.Sprintf("  [\033[36m+\033[0m] CoAP: open=%t", r.CoAP.Open)
		if r.CoAP.Open {
			if r.CoAP.DeviceInfo != "" {
				out += fmt.Sprintf(" device=%s", r.CoAP.DeviceInfo)
			}
			if len(r.CoAP.Resources) > 0 {
				out += fmt.Sprintf(" resources=%d", len(r.CoAP.Resources))
			}
			out += fmt.Sprintf(" security=%s", r.CoAP.Security)
		}
		out += "\n"
	}

	if r.AMQP != nil {
		out += fmt.Sprintf("  [\033[36m+\033[0m] AMQP: open=%t", r.AMQP.Open)
		if r.AMQP.Open {
			out += fmt.Sprintf(" tls=%t ver=%s noauth=%t", r.AMQP.TLS, r.AMQP.Version, r.AMQP.NoAuth)
			if r.AMQP.ServerInfo != "" {
				out += fmt.Sprintf(" info=%s", r.AMQP.ServerInfo)
			}
		}
		out += "\n"
	}

	if len(r.Bluetooth) > 0 {
		out += fmt.Sprintf("  [\033[36m+\033[0m] Bluetooth devices: %d\n", len(r.Bluetooth))
		for _, d := range r.Bluetooth {
			rssiStr := ""
			if d.RSSI != 0 {
				rssiStr = fmt.Sprintf(" RSSI=%d", d.RSSI)
			}
			out += fmt.Sprintf("       %s (%s)%s\n", d.Name, d.MAC, rssiStr)
		}
	}

	return out
}
