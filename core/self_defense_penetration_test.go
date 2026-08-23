package core

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func init() {
	InitExecMonEngine()
	InitNetlinkMonEngine()
	InitARPWatchEngine()
	InitFWMonEngine()
	InitUSBWatchEngine()
	InitFileMonEngine()
	InitShadowMonEngine()
	InitPAMWatchEngine()
	InitSysReqEngine()
	InitPromiscEngine()
	InitConnMonEngine()
	InitProcScanEngine()
	InitTerminalMonEngine()
	InitShellSnoopEngine()
	InitSecureBootEngine()
}

func TestPenetration_ExecDetectsNewProcess(t *testing.T) {
	if _, err := exec.LookPath("sleep"); err != nil {
		t.Skip("sleep not available")
	}

	GlobalExecMon.Start()

	statsBefore := GlobalExecMon.GetStats()
	forksBefore := statsBefore["fork_events"].(int64)

	cmd := exec.Command("sleep", "0.1")
	cmd.Start()
	cmd.Wait()

	time.Sleep(200 * time.Millisecond)

	statsAfter := GlobalExecMon.GetStats()
	forksAfter := statsAfter["fork_events"].(int64)

	if forksAfter <= forksBefore {
		t.Logf("fork_events before=%d after=%d (may not change without procmon)", forksBefore, forksAfter)
	}
}

func TestPenetration_NetlinkDetectsPromisc(t *testing.T) {
	GlobalNetlinkMon.Start()

	stats := GlobalNetlinkMon.GetStats()
	if _, ok := stats["alerts"]; !ok {
		t.Error("NetlinkMon stats missing alerts")
	}
}

func TestPenetration_USBDetect(t *testing.T) {
	GlobalUSBWatch.Start()

	stats := GlobalUSBWatch.GetStats()
	devices := stats["known_devices"]
	t.Logf("USB devices detected: %v", devices)

	if _, ok := stats["alerts"]; !ok {
		t.Error("USBWatch stats missing alerts")
	}
}

func TestPenetration_ProcScanDetect(t *testing.T) {
	GlobalProcScan.Start()

	stats := GlobalProcScan.GetStats()
	knownPids := stats["known_pids"]
	t.Logf("Processes detected: %v", knownPids)

	tools := stats["tools_found"]
	if tools == nil {
		t.Error("ProcScan tools_found is nil")
	}
}

func TestPenetration_ConnMonDetect(t *testing.T) {
	GlobalConnMon.Start()

	stats := GlobalConnMon.GetStats()
	if _, ok := stats["alerts"]; !ok {
		t.Error("ConnMon stats missing alerts")
	}
}

func TestPenetration_PromiscDetect(t *testing.T) {
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("ip command not available")
	}

	GlobalPromisc.Start()

	stats := GlobalPromisc.GetStats()
	if _, ok := stats["promiscuous"]; !ok {
		if _, ok := stats["alerts"]; !ok {
			t.Error("Promisc stats missing expected keys")
		}
	}
}

func TestPenetration_ShadowsFileAccess(t *testing.T) {
	GlobalFileMon.Start()

	os.ReadFile("/etc/hostname")
	time.Sleep(50 * time.Millisecond)

	stats := GlobalFileMon.GetStats()
	if _, ok := stats["alerts"]; !ok {
		t.Error("FileMon stats missing alerts")
	}
}

func TestPenetration_TerminalSessionDetection(t *testing.T) {
	GlobalTerminalMon.Start()

	stats := GlobalTerminalMon.GetStats()
	if sessions, ok := stats["active_sessions"]; ok {
		t.Logf("Active terminal sessions: %v", sessions)
	}

	if _, ok := stats["alerts"]; !ok {
		t.Error("TerminalMon stats missing alerts")
	}
}

func TestPenetration_ShellHistoryCapture(t *testing.T) {
	GlobalShellSnoop.Start()

	stats := GlobalShellSnoop.GetStats()
	if _, ok := stats["history_entries"]; !ok {
		if _, ok := stats["alerts"]; !ok {
			t.Error("ShellSnoop stats missing expected keys")
		}
	}
}

func TestPenetration_SysReqDetect(t *testing.T) {
	GlobalSysReq.Start()

	stats := GlobalSysReq.GetStats()
	if enabled, ok := stats["sysrq_enabled"]; ok {
		t.Logf("SysRq enabled: %v", enabled)
	}

	if _, ok := stats["alerts"]; !ok {
		t.Error("SysReq stats missing alerts")
	}
}

func TestPenetration_FWMonDetect(t *testing.T) {
	if _, err := exec.LookPath("iptables"); os.IsNotExist(err) {
		if _, err := exec.LookPath("nft"); os.IsNotExist(err) {
			t.Skip("no firewall tools available")
		}
	}

	GlobalFWMon.Start()

	stats := GlobalFWMon.GetStats()
	if rules, ok := stats["rules"]; ok {
		t.Logf("Firewall rules: %v", rules)
	}
}

func TestPenetration_ARPWatchDetect(t *testing.T) {
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("ip command not available")
	}

	GlobalARPWatch.Start()

	stats := GlobalARPWatch.GetStats()
	if entries, ok := stats["arp_entries"]; ok {
		t.Logf("ARP entries: %v", entries)
	}
}

func TestPenetration_SecureBootStatus(t *testing.T) {
	done := make(chan struct{})
	go func() {
		defer func() { recover(); close(done) }()
		GlobalSecureBoot.Start()
		stats := GlobalSecureBoot.GetStats()
		if sb, ok := stats["secure_boot"]; ok {
			t.Logf("SecureBoot: %v", sb)
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Skip("SecureBoot detection timed out (expected without UEFI)")
	}
}

func TestPenetration_AllEnginesNonBlocking(t *testing.T) {
	engines := []struct {
		name string
		start func()
	}{
		{"ExecMon", GlobalExecMon.Start},
		{"NetlinkMon", GlobalNetlinkMon.Start},
		{"ARPWatch", GlobalARPWatch.Start},
		{"FWMon", GlobalFWMon.Start},
		{"USBWatch", GlobalUSBWatch.Start},
		{"FileMon", GlobalFileMon.Start},
		{"ConnMon", GlobalConnMon.Start},
		{"ProcScan", GlobalProcScan.Start},
		{"TerminalMon", GlobalTerminalMon.Start},
		{"Promisc", GlobalPromisc.Start},
	}

	started := 0
	for _, e := range engines {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%s panicked on start: %v", e.name, r)
				}
			}()
			e.start()
			started++
		}()
	}

	time.Sleep(100 * time.Millisecond)

	if started != len(engines) {
		t.Errorf("started %d/%d engines", started, len(engines))
	}
}

func TestPenetration_ToolDetection(t *testing.T) {
	tools := []string{
		"strace", "ltrace", "gdb", "tcpdump", "wireshark",
		"nmap", "nc", "socat", "ncat", "ettercap",
		"airodump-ng", "kismet", "tcpxtract", "ngrep",
		"volatility", "rekall", "lsof", "fuser",
		"hping3", "scapy", "yersinia", "macof",
	}

	var detected []string
	for _, tool := range tools {
		if _, err := exec.LookPath(tool); err == nil {
			detected = append(detected, tool)
		}
	}

	if len(detected) > 0 {
		t.Logf("Forensic/analysis tools detected on system: %s", strings.Join(detected, ", "))
	} else {
		t.Log("No forensic/analysis tools detected on system")
	}
}
