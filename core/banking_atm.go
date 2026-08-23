package core

import (
	"fmt"
	"strings"
)

type ATMComponent struct {
	Part     string `json:"part"`
	Vendor   string `json:"vendor"`
	Protocol string `json:"protocol"`
	Ports    []int  `json:"ports"`
}

type ATMTest struct {
	Name        string `json:"name"`
	Category    string `json:"category"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
}

type ATMScanner struct {
	components []ATMComponent
}

var GlobalATM *ATMScanner

func init() {
	GlobalATM = &ATMScanner{
		components: []ATMComponent{
			{Part: "Cash Dispenser (NDC/DDC)", Vendor: "Diebold Nixdorf", Protocol: "NDC+", Ports: []int{912, 5005}},
			{Part: "PIN Pad (EPP)", Vendor: "Verifone/Ingenico", Protocol: "APACS/PCI P2PE", Ports: []int{8500, 8501}},
			{Part: "Encrypting PIN Pad (EPP)", Vendor: "Thales/Utimaco", Protocol: "IBM 3624", Ports: []int{9000}},
			{Part: "Card Reader (MSR/DIP)", Vendor: "IDTech/MagTek", Protocol: "USB HID/Serial", Ports: []int{}},
			{Part: "ATM Controller (PC)", Vendor: "NCR/Diebold/Wincor", Protocol: "TCP/IP/XFS", Ports: []int{80, 443, 8080, 5900}},
			{Part: "Journal Printer", Vendor: "Epson/Star", Protocol: "USB/Serial", Ports: []int{9100}},
			{Part: "Vault/Chest", Vendor: "Multiple", Protocol: "Physical/Electronic", Ports: []int{}},
			{Part: "UPS/Power", Vendor: "APC/Eaton", Protocol: "SNMP", Ports: []int{161}},
			{Part: "Network Switch", Vendor: "Cisco/HPE", Protocol: "SNMP/SSH", Ports: []int{22, 161, 443}},
			{Part: "Surveillance Camera", Vendor: "Hikvision/Axis", Protocol: "RTSP/ONVIF", Ports: []int{554, 80, 443}},
		},
	}
}

func (a *ATMScanner) GetTests() []ATMTest {
	return []ATMTest{
		{Name: "Physical access to dispenser", Category: "Physical", Severity: "CRITICAL", Description: "Check if dispenser unit can be accessed without key/tool"},
		{Name: "NDC/DDC protocol manipulation", Category: "Protocol", Severity: "CRITICAL", Description: "Fuzzing cash dispenser commands via NDC+ on TCP 912"},
		{Name: "PIN pad tamper detection", Category: "Physical", Severity: "CRITICAL", Description: "Verify tamper switches, mesh, and zeroization"},
		{Name: "Card skimmer detection", Category: "Physical", Severity: "HIGH", Description: "Inspect card reader for overlay/internal skimmers"},
		{Name: "ATM controller OS hardening", Category: "System", Severity: "HIGH", Description: "Check Windows/Linux embedded OS hardening level"},
		{Name: "XFS manager interface", Category: "Protocol", Severity: "HIGH", Description: "Test WOSA/XFS manager for unauthorized commands"},
		{Name: "Network segmentation", Category: "Network", Severity: "HIGH", Description: "Verify ATM is isolated from corporate network"},
		{Name: "Wireless interface", Category: "Network", Severity: "MEDIUM", Description: "Check if WiFi/Bluetooth is active and exploitable"},
		{Name: "SNMP community strings", Category: "Network", Severity: "MEDIUM", Description: "Test default public/private SNMP strings on UPS/switch"},
		{Name: "Camera feed interception", Category: "Physical", Severity: "MEDIUM", Description: "Test RTSP stream access without auth"},
		{Name: "Black box attack", Category: "Logical", Severity: "CRITICAL", Description: "Insert malicious ATM cassette with embedded device"},
		{Name: "ATM malware persistence", Category: "System", Severity: "CRITICAL", Description: "Check for Ploutus/Padpin/Suceful/GreenDispenser variants"},
	}
}

func (a *ATMScanner) GetArchitecture() []ATMComponent {
	return a.components
}

func (a *ATMScanner) AttackVectors() map[string]string {
	return map[string]string{
		"Jackpotting (Logical)":  "XFS manager injection → dispense all cash",
		"Jackpotting (Physical)": "Replace hard drive → bypass security → dispense",
		"Black Box":              "Cut dispenser ribbon cable → inject ATM cassette with control board",
		"Skimming":               "Overlay reader + pinhole camera → capture card+ PIN",
		"Shimmer":                "Insert thin card reader into dip slot → capture EMV data",
		"PIN Pad Replacement":    "Swap EPP → capture PINs in clear, forward valid transactions",
		"Network Pivoting":       "Compromise ATM → pivot to bank core banking network",
		"ATM Malware":            "Deploy GreenDispenser/Padpin → silent cash out",
		"Fake ATM":               "Deploy standalone fake ATM → harvest cards + PINs",
		"Transaction Reversal":   "Intercept + replay ISO 8583 messages → double credit",
	}
}

func PrintATMStatus() {
	fmt.Printf("\n  %sATM Security%s\n", Bold+Cyan, Reset)
	fmt.Printf("  %s\n", strings.Repeat("═", 50))
	fmt.Printf("  Components:        %d (dispenser, EPP, reader, controller...)\n", len(GlobalATM.GetArchitecture()))
	fmt.Printf("  Attack Vectors:    %d (jackpotting, black box, skimming...)\n", len(GlobalATM.AttackVectors()))
	fmt.Printf("  Test Categories:   %d (physical, protocol, network, system, logical)\n", len(GlobalATM.GetTests()))
	fmt.Printf("  Vendors covered:   Diebold Nixdorf, NCR, Verifone, Ingenico, Thales\n")
	fmt.Println()
}
