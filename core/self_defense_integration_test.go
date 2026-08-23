package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSelfDefenseStartStop(t *testing.T) {
	tests := []struct {
		name   string
		initFn func() interface{ GetStats() map[string]interface{} }
	}{
		{"ExecMon", func() interface{ GetStats() map[string]interface{} } { InitExecMonEngine(); return GlobalExecMon }},
		{"FileMon", func() interface{ GetStats() map[string]interface{} } { InitFileMonEngine(); return GlobalFileMon }},
		{"ConnMon", func() interface{ GetStats() map[string]interface{} } { InitConnMonEngine(); return GlobalConnMon }},
		{"ProcScan", func() interface{ GetStats() map[string]interface{} } { InitProcScanEngine(); return GlobalProcScan }},
		{"USBWatch", func() interface{ GetStats() map[string]interface{} } { InitUSBWatchEngine(); return GlobalUSBWatch }},
		{"PCIWatch", func() interface{ GetStats() map[string]interface{} } { InitPCIWatchEngine(); return GlobalPCIWatch }},
		{"Sensors", func() interface{ GetStats() map[string]interface{} } { InitSensorsEngine(); return GlobalSensors }},
		{"TerminalMon", func() interface{ GetStats() map[string]interface{} } { InitTerminalMonEngine(); return GlobalTerminalMon }},
		{"ARPWatch", func() interface{ GetStats() map[string]interface{} } { InitARPWatchEngine(); return GlobalARPWatch }},
		{"DiskMon", func() interface{ GetStats() map[string]interface{} } { InitDiskMonEngine(); return GlobalDiskMon }},
		{"FWMon", func() interface{ GetStats() map[string]interface{} } { InitFWMonEngine(); return GlobalFWMon }},
		{"ShadowMon", func() interface{ GetStats() map[string]interface{} } { InitShadowMonEngine(); return GlobalShadowMon }},
		{"PAMWatch", func() interface{ GetStats() map[string]interface{} } { InitPAMWatchEngine(); return GlobalPAMWatch }},
		{"StressMon", func() interface{ GetStats() map[string]interface{} } { InitStressMonEngine(); return GlobalStressMon }},
		{"SecureBoot", func() interface{ GetStats() map[string]interface{} } { InitSecureBootEngine(); return GlobalSecureBoot }},
		{"ACPIMon", func() interface{ GetStats() map[string]interface{} } { InitACPIMonEngine(); return GlobalACPIMon }},
		{"ShellSnoop", func() interface{ GetStats() map[string]interface{} } { InitShellSnoopEngine(); return GlobalShellSnoop }},
		{"KmsgMon", func() interface{ GetStats() map[string]interface{} } { InitKmsgMonEngine(); return GlobalKmsgMon }},
		{"SysReq", func() interface{ GetStats() map[string]interface{} } { InitSysReqEngine(); return GlobalSysReq }},
		{"ProcOOM", func() interface{ GetStats() map[string]interface{} } { InitProcOOMEngine(); return GlobalProcOOM }},
		{"CloudMeta", func() interface{ GetStats() map[string]interface{} } { InitCloudMetaEngine(); return GlobalCloudMeta }},
		{"K8SMon", func() interface{ GetStats() map[string]interface{} } { InitK8SMonEngine(); return GlobalK8SMon }},
		{"UserMon", func() interface{ GetStats() map[string]interface{} } { InitUserMonEngine(); return GlobalUserMon }},
		{"X11Mon", func() interface{ GetStats() map[string]interface{} } { InitX11MonEngine(); return GlobalX11Mon }},
		{"ContEscape", func() interface{ GetStats() map[string]interface{} } { InitContEscapeEngine(); return GlobalContEscape }},
		{"CoreDump", func() interface{ GetStats() map[string]interface{} } { InitCoreDumpEngine(); return GlobalCoreDump }},
		{"FUSE", func() interface{ GetStats() map[string]interface{} } { InitFUSEEngine(); return GlobalFUSE }},
		{"VDSO", func() interface{ GetStats() map[string]interface{} } { InitVDSOEngine(); return GlobalVDSO }},
		{"TPM", func() interface{ GetStats() map[string]interface{} } { InitTPMEngine(); return GlobalTPM }},
		{"UEFI", func() interface{ GetStats() map[string]interface{} } { InitUEFIEngine(); return GlobalUEFI }},
		{"SeccompMon", func() interface{ GetStats() map[string]interface{} } { InitSeccompMonEngine(); return GlobalSeccompMon }},
		{"AppArmorMon", func() interface{ GetStats() map[string]interface{} } { InitAppArmorMonEngine(); return GlobalAppArmorMon }},
		{"ContainerRT", func() interface{ GetStats() map[string]interface{} } { InitContainerRTEngine(); return GlobalContainerRT }},
		{"KConfig", func() interface{ GetStats() map[string]interface{} } { InitKConfigEngine(); return GlobalKConfig }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			engine := tt.initFn()

			stats := engine.GetStats()
			if stats == nil {
				t.Fatal("GetStats() returned nil")
			}
			if _, ok := stats["running"]; !ok {
				t.Error("expected 'running' key in stats")
			}
		})
	}
}

func TestSelfDefenseFakeWriters(t *testing.T) {
	dir := t.TempDir()

	t.Run("FakeProcStat", func(t *testing.T) {
		InitFakeProcStatEngine()
		statPath := filepath.Join(dir, "stat")
		GlobalFakeProcStat.WriteFakeProcStat(statPath)
		_, err := os.Stat(statPath)
		if err != nil {
			t.Errorf("FakeProcStat did not write stat file: %v", err)
		}
	})

	t.Run("FakeDNS", func(t *testing.T) {
		InitFakeDNSEngine()
		hostsPath := filepath.Join(dir, "hosts")
		GlobalFakeDNS.WriteFakeHosts(hostsPath)
		data, err := os.ReadFile(hostsPath)
		if err != nil {
			t.Errorf("FakeDNS did not write hosts: %v", err)
		}
		if !strings.Contains(string(data), "localhost") {
			t.Error("hosts missing localhost entry")
		}
	})

	t.Run("FakeHost", func(t *testing.T) {
		InitFakeHostEngine()
		hostnamePath := filepath.Join(dir, "hostname")
		GlobalFakeHost.WriteFakeHostname(hostnamePath)
		_, err := os.Stat(hostnamePath)
		if err != nil {
			t.Errorf("FakeHost did not write hostname: %v", err)
		}
	})

	t.Run("FakeMemInfo", func(t *testing.T) {
		InitFakeMemInfoEngine()
		meminfoPath := filepath.Join(dir, "meminfo")
		GlobalFakeMemInfo.WriteFakeMemInfo(meminfoPath)
		data, err := os.ReadFile(meminfoPath)
		if err != nil {
			t.Errorf("FakeMemInfo did not write meminfo: %v", err)
		}
		if !strings.Contains(string(data), "MemTotal:") {
			t.Error("meminfo missing MemTotal")
		}
	})

	t.Run("K8SMon", func(t *testing.T) {
		InitK8SMonEngine()
		GlobalK8SMon.WriteFakeK8SEnv(dir)
		_, err := os.Stat(filepath.Join(dir, "secrets/kubernetes.io/serviceaccount/token"))
		if err != nil {
			t.Errorf("K8SMon did not write K8s secrets: %v", err)
		}
	})

	t.Run("CoreDump", func(t *testing.T) {
		InitCoreDumpEngine()
		GlobalCoreDump.WriteFakeCoredump(dir, 3)
		entries, _ := os.ReadDir(dir)
		count := 0
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".core") {
				count++
			}
		}
		if count == 0 {
			t.Error("CoreDump wrote no core files")
		}
	})

	t.Run("TPM", func(t *testing.T) {
		InitTPMEngine()
		GlobalTPM.WriteFakeTPM(dir)
		_, err := os.Stat(filepath.Join(dir, "tpm0"))
		if err != nil {
			t.Errorf("TPM did not write tpm0: %v", err)
		}
	})

	t.Run("UEFI", func(t *testing.T) {
		InitUEFIEngine()
		GlobalUEFI.WriteFakeEFI(dir)
		_, err := os.Stat(filepath.Join(dir, "firmware/efi/SecureBoot"))
		if err != nil {
			t.Errorf("UEFI did not write SecureBoot: %v", err)
		}
	})

	t.Run("ACPIMon", func(t *testing.T) {
		InitACPIMonEngine()
		GlobalACPIMon.WriteFakeACPI(dir)
		_, err := os.Stat(filepath.Join(dir, "tables/DSDT"))
		if err != nil {
			t.Errorf("ACPIMon did not write ACPI tables: %v", err)
		}
	})

	t.Run("AppArmorMon", func(t *testing.T) {
		InitAppArmorMonEngine()
		GlobalAppArmorMon.WriteFakeAppArmor(dir)
		_, err := os.Stat(filepath.Join(dir, "apparmor/profiles"))
		if err != nil {
			t.Errorf("AppArmorMon did not write profiles: %v", err)
		}
	})

	t.Run("X11Mon", func(t *testing.T) {
		InitX11MonEngine()
		GlobalX11Mon.WriteFakeX11(dir)
		_, err := os.Stat(filepath.Join(dir, "X0-lock"))
		if err != nil {
			t.Errorf("X11Mon did not write X0-lock: %v", err)
		}
	})
}

func TestSelfDefenseContEscape(t *testing.T) {
	InitContEscapeEngine()
	ec := GlobalContEscape

	stats := ec.GetStats()
	if _, ok := stats["can_escape"]; !ok {
		t.Error("can_escape not in stats")
	}
	_ = ec.GetEscapeVectors()
}

func TestSelfDefenseSeccomp(t *testing.T) {
	InitSeccompMonEngine()
	stats := GlobalSeccompMon.GetStats()
	if _, ok := stats["seccomp_mode"]; !ok {
		t.Error("seccomp_mode not in stats")
	}
}

func TestSelfDefenseCollectStats(t *testing.T) {
	stats := collectSelfDefenseStats()
	if len(stats) == 0 {
		t.Fatal("collectSelfDefenseStats returned empty")
	}

	groups := make(map[string]int)
	for _, s := range stats {
		groups[s.Group]++
	}

	for _, g := range []string{"Memory", "Kernel", "Network", "Deception", "Hardware", "Container", "Integrity", "Monitor", "Process"} {
		if _, ok := groups[g]; !ok {
			t.Errorf("expected group %q not found", g)
		}
	}
}
