package core

import (
	"net/http"
	"sort"
)

type SelfDefenseStat struct {
	Name   string                 `json:"name"`
	Group  string                 `json:"group"`
	Stats  map[string]interface{} `json:"stats"`
}

func collectSelfDefenseStats() []SelfDefenseStat {
	var stats []SelfDefenseStat

	add := func(name, group string, fn func() map[string]interface{}) {
		s := SelfDefenseStat{Name: name, Group: group}
		if fn != nil {
			func() {
				defer func() {
					if r := recover(); r != nil {
						s.Stats = map[string]interface{}{"error": "nil global"}
					}
				}()
				s.Stats = fn()
			}()
		}
		stats = append(stats, s)
	}

	add("ACPIMon", "Hardware", GlobalACPIMon.GetStats)
	add("Anomaly", "Core", GlobalAnomaly.GetStats)
	add("AnonMem", "Memory", GlobalAnonMem.GetStats)
	add("AntiDump", "Anti-Forensic", GlobalAntiDump.GetStats)
	add("AntiEmu", "Anti-Emulation", GlobalAntiEmu.GetStats)
	add("AntiForensic", "Anti-Forensic", nil)
	add("AntiRE", "Anti-RE", GlobalAntiRE.GetStats)
	add("AppArmorMon", "Integrity", GlobalAppArmorMon.GetStats)
	add("ARPWatch", "Network", GlobalARPWatch.GetStats)
	add("AuditMon", "Audit", GlobalAuditMon.GetStats)
	add("Behavioral", "Core", GlobalBehavioral.GetStats)
	add("BootGuard", "Integrity", GlobalBootGuard.GetStats)
	add("BootMon", "Boot", GlobalBootMon.GetStats)
	add("Capabilities", "Core", GlobalCapabilities.GetStats)
	add("CGroupMon", "Container", GlobalCGroupMon.GetStats)
	add("CloudMeta", "Cloud", GlobalCloudMeta.GetStats)
	add("CodeHide", "Deception", GlobalCodeHide.GetStats)
	add("ConnMon", "Network", GlobalConnMon.GetStats)
	add("ContEscape", "Container", GlobalContEscape.GetStats)
	add("ContainerRT", "Container", GlobalContainerRT.GetStats)
	add("ContainerSec", "Container", GlobalContainerSec.GetStats)
	add("CovertChannel", "Network", nil)
	add("CPUFeatures", "Hardware", GlobalCPUFeatures.GetStats)
	add("Crypter", "Core", GlobalCrypter.GetStats)
	add("DbusSpoof", "Deception", GlobalDbusSpoof.GetStats)
	add("Deception", "Deception", GlobalDeception.GetStats)
	add("Decoy", "Deception", GlobalDecoy.GetStats)
	add("DiskMon", "Hardware", GlobalDiskMon.GetStats)
	add("DMIWatch", "Hardware", GlobalDMIWatch.GetStats)
	add("EBPFLoad", "Kernel", GlobalEBPFLoad.GetStats)
	add("EFIWatch", "Monitor", GlobalEFIWatch.GetStats)
	add("EntropyHarvester", "Memory", GlobalEntropyHarvester.GetStats)
	add("Entropy", "Memory", GlobalEntropy.GetStats)
	add("EnvFaker", "Deception", GlobalEnvFaker.GetStats)
	add("Evolution", "Core", GlobalEvolution.GetStats)
	add("ExecMon", "Monitor", GlobalExecMon.GetStats)
	add("FakeAudit", "Deception", GlobalFakeAudit.GetStats)
	add("FakeBat", "Deception", GlobalBatteryWatch.GetStats)
	add("FakeBoot", "Deception", GlobalFakeBoot.GetStats)
	add("FakeCap", "Deception", GlobalFakeCap.GetStats)
	add("FakeCGroup", "Deception", GlobalFakeCGroup.GetStats)
	add("FakeConn", "Deception", GlobalFakeConn.GetStats)
	add("FakeContainer", "Deception", GlobalFakeContainer.GetStats)
	add("FakeCrash", "Deception", GlobalFakeCrash.GetStats)
	add("FakeCron", "Deception", GlobalFakeCron.GetStats)
	add("FakeDev", "Deception", GlobalFakeDev.GetStats)
	add("FakeDNS", "Deception", GlobalFakeDNS.GetStats)
	add("FakeHost", "Deception", GlobalFakeHost.GetStats)
	add("FakeJournal", "Deception", GlobalFakeJournal.GetStats)
	add("FakeMemInfo", "Deception", GlobalFakeMemInfo.GetStats)
	add("FakeNet", "Deception", GlobalFakeNet.GetStats)
	add("FakeProcStat", "Deception", GlobalFakeProcStat.GetStats)
	add("FakeResource", "Deception", GlobalFakeResource.GetStats)
	add("FakeSELinux", "Deception", GlobalFakeSELinux.GetStats)
	add("FakeSSH", "Deception", GlobalFakeSSH.GetStats)
	add("FakeSwap", "Deception", GlobalFakeSwap.GetStats)
	add("FakeSystemd", "Deception", GlobalFakeSystemd.GetStats)
	add("FakeTime", "Deception", GlobalFakeTime.GetStats)
	add("FakeUsers", "Deception", GlobalFakeUsers.GetStats)
	add("FakeVuln", "Deception", GlobalFakeVuln.GetStats)
	add("FDGuard", "Memory", GlobalFDGuard.GetStats)
	add("Fileless", "Memory", GlobalFileless.GetStats)
	add("FileMon", "Monitor", GlobalFileMon.GetStats)
	add("Firmware", "Hardware", GlobalFirmware.GetStats)
	add("FUSE", "Forensics", GlobalFUSE.GetStats)
	add("FWMon", "Network", GlobalFWMon.GetStats)
	add("Ghost", "Core", GlobalGhost.GetStats)
	add("HugePages", "Memory", GlobalHugePages.GetStats)
	add("ICMPChan", "Network", GlobalICMPChan.GetStats)
	add("Inject", "Core", GlobalInject.GetStats)
	add("IOStat", "Hardware", GlobalIOStat.GetStats)
	add("JournalTrunc", "Deception", GlobalJournalTrunc.GetStats)
	add("K8SMon", "Container", GlobalK8SMon.GetStats)
	add("KConfig", "Integrity", GlobalKConfig.GetStats)
	add("Kernel", "Kernel", GlobalKernel.GetStats)
	add("KModHide", "Kernel", GlobalKModHide.GetStats)
	add("KmsgMon", "Kernel", GlobalKmsgMon.GetStats)
	add("KPwn", "Kernel", GlobalKPwn.GetStats)
	add("LdPreload", "Persistence", GlobalLdPreload.GetStats)
	add("LibInject", "Core", GlobalLibInject.GetStats)
	add("License", "Core", nil)
	add("LogWatch", "Audit", GlobalLogWatch.GetStats)
	add("MemGuard", "Memory", GlobalMemGuard.GetStats)
	add("MemoryFortress", "Memory", GlobalMemoryFortress.GetStats)
	add("ModLoadWatch", "Kernel", GlobalModLoadWatch.GetStats)
	add("NetDev", "Network", GlobalNetDev.GetStats)
	add("NetFaker", "Deception", GlobalNetFaker.GetStats)
	add("NetlinkMon", "Network", GlobalNetlinkMon.GetStats)
	add("NetworkEvasion", "Network", GlobalNetworkEvasion.GetStats)
	add("NSDetect", "Container", GlobalNSDetect.GetStats)
	add("OOMMon", "Memory", GlobalOOMMon.GetStats)
	add("OverlayHide", "Deception", GlobalOverlayHide.GetStats)
	add("P2P", "Network", GlobalP2P.GetStats)
	add("PageMap", "Memory", GlobalPageMap.GetStats)
	add("PamFaker", "Deception", GlobalPamFaker.GetStats)
	add("PAMWatch", "Integrity", GlobalPAMWatch.GetStats)
	add("PCIWatch", "Hardware", GlobalPCIWatch.GetStats)
	add("PerfMon", "Kernel", GlobalPerfMon.GetStats)
	add("Persistence", "Persistence", GlobalPersistence.GetStats)
	add("Polymorphic", "Core", nil)
	add("MemoryNoise", "Memory", nil)
	add("ProcFSWatch", "Monitor", GlobalProcFSWatch.GetStats)
	add("ProcGuard", "Process", GlobalProcGuard.GetStats)
	add("ProcHollow", "Process", GlobalProcHollow.GetStats)
	add("ProcIO", "Process", GlobalProcIO.GetStats)
	add("ProcMount", "Process", GlobalProcMount.GetStats)
	add("ProcName", "Process", GlobalProcName.GetStats)
	add("ProcOOM", "Process", GlobalProcOOM.GetStats)
	add("ProcScan", "Monitor", GlobalProcScan.GetStats)
	add("ProcTree", "Process", GlobalProcTree.GetStats)
	add("Promisc", "Network", GlobalPromisc.GetStats)
	add("SelfHeal", "Core", nil)
	add("Sanitizer", "Memory", GlobalSanitizer.GetStats)
	add("SeccompMon", "Integrity", GlobalSeccompMon.GetStats)
	add("SecureLog", "Audit", GlobalSecureLog.GetStats)
	add("SecureDaemon", "Core", GlobalSecureDaemon.GetStats)
	add("SecureBoot", "Integrity", GlobalSecureBoot.GetStats)
	add("SecureIPC", "Core", GlobalSecureIPC.GetStats)
	add("SelfDelete", "Core", GlobalSelfDelete.GetStats)
	add("Sensors", "Hardware", GlobalSensors.GetStats)
	add("ShadowMon", "Integrity", GlobalShadowMon.GetStats)
	add("ShellSnoop", "Monitor", GlobalShellSnoop.GetStats)
	add("Shredder", "Anti-Forensic", GlobalShredder.GetStats)
	add("Spoofing", "Deception", GlobalSpoofing.GetStats)
	add("Stego", "Deception", nil)
	add("StressMon", "Hardware", GlobalStressMon.GetStats)
	add("SwapGuard", "Memory", GlobalSwapGuard.GetStats)
	add("SysctlWatch", "Kernel", GlobalSysctlWatch.GetStats)
	add("SyslogFlood", "Deception", GlobalSyslogFlood.GetStats)
	add("SyslogMon", "Audit", GlobalSyslogMon.GetStats)
	add("SysReq", "Kernel", GlobalSysReq.GetStats)
	add("TerminalMon", "Monitor", GlobalTerminalMon.GetStats)
	add("TimeGate", "Core", GlobalTimeGate.GetStats)
	add("TimeStomp", "Deception", GlobalTimeStomp.GetStats)
	add("TimingShield", "Anti-Debug", GlobalTimingShield.GetStats)
	add("TMPWatch", "Monitor", GlobalTMPWatch.GetStats)
	add("Token", "Core", GlobalToken.GetStats)
	add("TPM", "Integrity", GlobalTPM.GetStats)
	add("UEFI", "Integrity", GlobalUEFI.GetStats)
	add("USBWatch", "Hardware", GlobalUSBWatch.GetStats)
	add("UserCheck", "Core", GlobalUserCheck.GetStats)
	add("UserMon", "Monitor", GlobalUserMon.GetStats)
	add("Vault", "Memory", GlobalVault.GetStats)
	add("VDSO", "Forensics", GlobalVDSO.GetStats)
	add("VMCore", "Anti-Forensic", GlobalVMCore.GetStats)
	add("Watchdog", "Monitor", GlobalWatchdog.GetStats)
	add("X11Mon", "Monitor", GlobalX11Mon.GetStats)
	add("CoreDump", "Forensics", GlobalCoreDump.GetStats)
	add("IOCTLMon", "Kernel", GlobalIOCTLMon.GetStats)
	add("SysRet", "Kernel", GlobalSysRet.GetStats)
	add("InotifyMon", "Monitor", GlobalInotifyMon.GetStats)
	add("LdAudit", "Integrity", GlobalLdAudit.GetStats)
	add("NamespaceMon", "Container", GlobalNamespaceMon.GetStats)
	add("CGroupV2", "Container", GlobalCGroupV2.GetStats)
	add("BootkitLeak", "Forensics", GlobalBootkitLeak.GetStats)
	add("FakeDevMem", "Deception", GlobalFakeDevMem.GetStats)
	add("CapMon", "Kernel", GlobalCapMon.GetStats)
	add("ThermalMon", "Hardware", GlobalThermalMon.GetStats)
	add("BluetoothMon", "Hardware", GlobalBluetoothMon.GetStats)
	add("WirelessMon", "Network", GlobalWirelessMon.GetStats)
	add("FirmwareMon", "Integrity", GlobalFirmwareMon.GetStats)

	add("SWIFT", "Banking", func() map[string]interface{} {
		return map[string]interface{}{"controls": len(GlobalSWIFT.checklist)}
	})
	add("SAP", "Banking", func() map[string]interface{} {
		return map[string]interface{}{"vulns": len(GlobalSAP.GetVulns())}
	})
	add("OracleDB", "Banking", func() map[string]interface{} {
		return map[string]interface{}{"vulns": len(GlobalOracle.GetVulns())}
	})
	add("HSM", "Banking", func() map[string]interface{} {
		return map[string]interface{}{"models": len(GlobalHSM.models)}
	})
	add("ATMSecurity", "Banking", func() map[string]interface{} {
		return map[string]interface{}{"tests": len(GlobalATM.GetTests())}
	})
	add("FraudML", "ML", func() map[string]interface{} {
		return map[string]interface{}{"records": len(GlobalMLFraud.records), "models": len(GlobalMLFraud.models)}
	})
	add("HA", "Infra", func() map[string]interface{} {
		state := GlobalHA.GetState()
		return map[string]interface{}{"state": state.State, "leader": state.LeaderID, "peers": len(GlobalHA.GetPeers())}
	})
	add("AuditLog", "Infra", func() map[string]interface{} {
		return map[string]interface{}{"events": len(GlobalAuditLog.Recent(100000))}
	})

	sort.Slice(stats, func(i, j int) bool {
		if stats[i].Group != stats[j].Group {
			return stats[i].Group < stats[j].Group
		}
		return stats[i].Name < stats[j].Name
	})

	return stats
}

func handleSelfDefenseStats(w http.ResponseWriter, r *http.Request) {
	stats := collectSelfDefenseStats()

	groups := make(map[string][]SelfDefenseStat)
	for _, s := range stats {
		groups[s.Group] = append(groups[s.Group], s)
	}

	writeJSON(w, map[string]interface{}{
		"total":  len(stats),
		"groups": groups,
	})
}
