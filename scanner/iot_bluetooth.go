package scanner

import (
	"fmt"
	"os/exec"
	"strings"
)

type BTDevice struct {
	MAC      string
	Name     string
	RSSI     int
	Services []string
}

func ScanBluetoothDevices() ([]BTDevice, error) {
	var devices []BTDevice

	devices, err := scanHcitool()
	if err != nil || len(devices) == 0 {
		devices, err = scanBluetoothctl()
	}

	if err != nil {
		return nil, fmt.Errorf("Bluetooth tools not found")
	}

	return devices, nil
}

func scanHcitool() ([]BTDevice, error) {
	cmd := exec.Command("hcitool", "scan")
	output, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("hcitool: %v", err)
	}

	var devices []BTDevice
	lines := strings.Split(string(output), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "Scanning") {
			continue
		}

		parts := strings.Fields(line)
		if len(parts) >= 2 {
			mac := parts[0]
			name := strings.Join(parts[1:], " ")
			devices = append(devices, BTDevice{
				MAC:  mac,
				Name: name,
				RSSI: 0,
			})
		}
	}

	inqCmd := exec.Command("hcitool", "inq")
	inqOutput, inqErr := inqCmd.Output()
	if inqErr == nil {
		inqLines := strings.Split(string(inqOutput), "\n")
		for _, line := range inqLines {
			line = strings.TrimSpace(line)
			parts := strings.Fields(line)
			if len(parts) >= 3 {
				for i, d := range devices {
					if d.MAC == parts[0] {
						rssi := 0
						fmt.Sscanf(parts[2], "%d", &rssi)
						devices[i].RSSI = rssi
						break
					}
				}
			}
		}
	}

	return devices, nil
}

func scanBluetoothctl() ([]BTDevice, error) {
	cmd := exec.Command("bluetoothctl", "--timeout", "5", "scan", "on")
	output, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("bluetoothctl: %v", err)
	}

	var devices []BTDevice
	lines := strings.Split(string(output), "\n")
	seen := make(map[string]bool)

	for _, line := range lines {
		line = strings.TrimSpace(line)
		if !strings.Contains(line, "Device") {
			continue
		}

		parts := strings.Fields(line)
		if len(parts) < 3 {
			continue
		}

		mac := ""
		name := ""
		rssi := 0

		for i, p := range parts {
			if p == "Device" && i+1 < len(parts) {
				mac = parts[i+1]
				if i+2 < len(parts) {
					nameParts := parts[i+2:]
					name = strings.Join(nameParts, " ")
				}
				break
			}
		}

		if mac == "" || seen[mac] {
			continue
		}
		seen[mac] = true

		for i, p := range parts {
			if p == "RSSI:" && i+1 < len(parts) {
				fmt.Sscanf(parts[i+1], "%d", &rssi)
				break
			}
		}

		devices = append(devices, BTDevice{
			MAC:  mac,
			Name: name,
			RSSI: rssi,
		})
	}

	devices = append(devices, getPairedDevices()...)

	return devices, nil
}

func getPairedDevices() []BTDevice {
	var devices []BTDevice

	cmd := exec.Command("bluetoothctl", "paired-devices")
	output, err := cmd.Output()
	if err != nil {
		return nil
	}

	lines := strings.Split(string(output), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if !strings.Contains(line, "Device") {
			continue
		}

		parts := strings.Fields(line)
		if len(parts) >= 3 {
			devices = append(devices, BTDevice{
				MAC:  parts[1],
				Name: strings.Join(parts[2:], " "),
			})
		}
	}

	return devices
}
