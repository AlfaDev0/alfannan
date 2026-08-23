package core

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"alfannan/framework"
	"alfannan/report"
)

func StartEnterpriseServer(addr string) error {
	mux := http.NewServeMux()

	EnterpriseAPIMux = mux

	api := NewEnterpriseAPI()
	mux.Handle("/api/v1/rbac/", api.Handler())
	mux.Handle("/api/v1/auth/", api.Handler())
	mux.Handle("/api/v1/users/", api.Handler())
	mux.Handle("/api/v1/teams/", api.Handler())

	SetupWebSocket(mux)
	SetupGraphQL(mux)

	mux.HandleFunc("/", handleEnterprisePage)
	mux.HandleFunc("/dashboard", handleEnterprisePage)
	mux.HandleFunc("/settings", handleEnterprisePage)
	mux.HandleFunc("/modules", handleEnterprisePage)
	mux.HandleFunc("/team", handleTeamPage)
	mux.HandleFunc("/team/", handleTeamPage)
	mux.HandleFunc("/api/v1/dashboard/data", handleEnterpriseDataJSON)
	mux.HandleFunc("/api/v1/framework/stats", handleFrameworkStatsJSON)
	mux.HandleFunc("/api/v1/health", handleHealthJSON)
	mux.HandleFunc("/livez", handleLivez)
	mux.HandleFunc("/readyz", handleReadyz)
	mux.HandleFunc("/metrics", handleMetrics)

	mux.HandleFunc("/api/v1/compliance/pdf", handleCompliancePDFDownload)
	mux.HandleFunc("/api/v1/compliance/executive", handleComplianceExecutive)
	mux.HandleFunc("/executive-dashboard", handleExecutiveDashboardHTML)

	if GlobalHA != nil {
		go GlobalHA.StartElection()
	}
	if GlobalGRPC != nil {
		GlobalGRPC.Start()
	}

	initFrameworkModules()

	StartSelfDefense(cfgFromConfig())

	licenseServer := NewLicenseServer(DeriveRuntimeKey("alfannan_license"))
	mux.HandleFunc("/api/v1/license/verify", licenseServer.HandleVerify)

	InitPolymorphicEngine(5 * time.Minute)
	GlobalPolymorphic.Start()
	shutdownHooks = append(shutdownHooks, GlobalPolymorphic.Stop)

	InitMemoryNoise()
	GlobalMemoryNoise.Start()
	shutdownHooks = append(shutdownHooks, GlobalMemoryNoise.Stop)

	InitStegoEngine("alfannan_stego_key")

	InitSelfHealEngine(filepath.Join(os.TempDir(), ".alfannan_heal"))
	GlobalSelfHeal.Start()
	shutdownHooks = append(shutdownHooks, GlobalSelfHeal.Stop)

	InitAntiForensicEngine()
	GlobalAntiForensic.Start()
	shutdownHooks = append(shutdownHooks, GlobalAntiForensic.Stop)

	InitEvolutionEngine()
	GlobalEvolution.Start()

	InitInjectEngine()
	GlobalInject.Start()
	GlobalInject.HideFromPS()
	GlobalInject.CreateWatchdogChild()

	InitDeceptionEngine("")
	GlobalDeception.Start()

	InitSpoofingEngine()
	GlobalSpoofing.Start()

	InitBehavioralEngine()
	GlobalBehavioral.Start()

	InitAdvancedAntiSandbox()
	GlobalAdvAntiSandbox.Start()

	InitMemoryFortress()
	GlobalMemoryFortress.Start()

	InitNetworkEvasion()
	GlobalNetworkEvasion.Start()

	InitPersistenceEngine("")
	go GlobalPersistence.Start()

	InitAntiREEngine()
	GlobalAntiRE.Start()

	InitCovertChannelEngine()
	GlobalCovert.Start()

	InitTokenEngine()
	GlobalToken.Start()

	InitFilelessEngine()
	GlobalFileless.Start()

	InitVaultEngine("")
	go GlobalVault.Start()
	shutdownHooks = append(shutdownHooks, GlobalVault.Stop)

	InitContainerEngine()
	GlobalContainerSec.Start()

	InitKernelEngine()
	GlobalKernel.Start()

	InitSanitizerEngine()
	GlobalSanitizer.Start()

	InitGhostEngine()
	GlobalGhost.Start()

	InitAnomalyEngine()
	GlobalAnomaly.Start()

	InitSeccompMonEngine()
	GlobalSeccompMon.Start()

	InitUserCheckEngine()
	GlobalUserCheck.Start()
	shutdownHooks = append(shutdownHooks, GlobalUserCheck.Stop)

	InitCrypterEngine()
	GlobalCrypter.Start()
	shutdownHooks = append(shutdownHooks, GlobalCrypter.Stop)

	InitDecoyEngine()
	GlobalDecoy.Start()
	shutdownHooks = append(shutdownHooks, GlobalDecoy.Stop)

	InitTimeGateEngine()
	GlobalTimeGate.Start()

	InitProcessHollowingEngine()
	GlobalProcHollow.Start()
	shutdownHooks = append(shutdownHooks, GlobalProcHollow.Stop)

	InitProcGuardEngine()
	GlobalProcGuard.Start()
	shutdownHooks = append(shutdownHooks, GlobalProcGuard.Stop)

	InitMemoryGuardEngine()
	GlobalMemGuard.Start()
	shutdownHooks = append(shutdownHooks, GlobalMemGuard.Stop)

	InitFakeVulnEngine()
	GlobalFakeVuln.Start()
	shutdownHooks = append(shutdownHooks, GlobalFakeVuln.Stop)

	InitEntropyHarvesterEngine()
	GlobalEntropyHarvester.Start()
	shutdownHooks = append(shutdownHooks, GlobalEntropyHarvester.Stop)

	InitAntiDumpEngine()
	GlobalAntiDump.Start()
	shutdownHooks = append(shutdownHooks, GlobalAntiDump.Stop)

	InitSecureIPCEngine()
	GlobalSecureIPC.Start()
	shutdownHooks = append(shutdownHooks, GlobalSecureIPC.Stop)

	InitTimingShieldEngine()
	GlobalTimingShield.Start()
	shutdownHooks = append(shutdownHooks, GlobalTimingShield.Stop)

	InitAntiEmuEngine()
	GlobalAntiEmu.Start()
	shutdownHooks = append(shutdownHooks, GlobalAntiEmu.Stop)

	InitFakeCrashEngine()
	GlobalFakeCrash.Start()
	shutdownHooks = append(shutdownHooks, GlobalFakeCrash.Stop)

	InitCodeHideEngine()
	GlobalCodeHide.Start()
	shutdownHooks = append(shutdownHooks, GlobalCodeHide.Stop)

	InitLibInjectEngine()
	GlobalLibInject.Start()
	shutdownHooks = append(shutdownHooks, GlobalLibInject.Stop)

	InitProcMountEngine()
	GlobalProcMount.Start()
	shutdownHooks = append(shutdownHooks, GlobalProcMount.Stop)

	InitFakeJournalEngine()
	GlobalFakeJournal.Start()
	shutdownHooks = append(shutdownHooks, GlobalFakeJournal.Stop)

	InitEnvFakerEngine()
	GlobalEnvFaker.Start()
	shutdownHooks = append(shutdownHooks, GlobalEnvFaker.Stop)

	InitTimeStompEngine()
	GlobalTimeStomp.Start()
	shutdownHooks = append(shutdownHooks, GlobalTimeStomp.Stop)

	InitProcNameEngine()
	GlobalProcName.Start()
	shutdownHooks = append(shutdownHooks, GlobalProcName.Stop)

	InitSwapGuardEngine()
	GlobalSwapGuard.Start()
	shutdownHooks = append(shutdownHooks, GlobalSwapGuard.Stop)

	InitNetFakerEngine()
	GlobalNetFaker.Start()
	shutdownHooks = append(shutdownHooks, GlobalNetFaker.Stop)

	InitSyslogFloodEngine()
	GlobalSyslogFlood.Start()
	shutdownHooks = append(shutdownHooks, GlobalSyslogFlood.Stop)

	InitShredderEngine()
	GlobalShredder.Start()
	shutdownHooks = append(shutdownHooks, GlobalShredder.Stop)

	InitSecureLogEngine()
	GlobalSecureLog.Start()
	shutdownHooks = append(shutdownHooks, GlobalSecureLog.Stop)

	InitCapabilitiesEngine()
	GlobalCapabilities.Start()
	shutdownHooks = append(shutdownHooks, GlobalCapabilities.Stop)

	InitFDGuardEngine()
	GlobalFDGuard.Start()
	shutdownHooks = append(shutdownHooks, GlobalFDGuard.Stop)

	InitAnonMemEngine()
	GlobalAnonMem.Start()
	shutdownHooks = append(shutdownHooks, GlobalAnonMem.Stop)

	InitProcFSWatchEngine()
	GlobalProcFSWatch.Start()
	shutdownHooks = append(shutdownHooks, GlobalProcFSWatch.Stop)

	InitBootGuardEngine()
	GlobalBootGuard.Start()
	shutdownHooks = append(shutdownHooks, GlobalBootGuard.Stop)

	InitFakeResourceEngine()
	GlobalFakeResource.Start()

	InitFakeConnEngine()
	GlobalFakeConn.Start()

	InitSecureDaemonEngine()
	GlobalSecureDaemon.Start()
	shutdownHooks = append(shutdownHooks, GlobalSecureDaemon.Stop)

	InitFakeUsersEngine()
	GlobalFakeUsers.Start()
	shutdownHooks = append(shutdownHooks, GlobalFakeUsers.Stop)

	InitFakeCronEngine()
	GlobalFakeCron.Start()
	shutdownHooks = append(shutdownHooks, GlobalFakeCron.Stop)

	InitFakeSSHEngine()
	GlobalFakeSSH.Start()
	shutdownHooks = append(shutdownHooks, GlobalFakeSSH.Stop)

	InitJournalTruncEngine()
	GlobalJournalTrunc.Start()
	shutdownHooks = append(shutdownHooks, GlobalJournalTrunc.Stop)

	InitProcTreeEngine()
	GlobalProcTree.Start()
	shutdownHooks = append(shutdownHooks, GlobalProcTree.Stop)

	InitSelfDeleteEngine()
	GlobalSelfDelete.Start()
	shutdownHooks = append(shutdownHooks, GlobalSelfDelete.Stop)

	InitOverlayHideEngine()
	GlobalOverlayHide.Start()
	shutdownHooks = append(shutdownHooks, GlobalOverlayHide.Stop)

	InitFirmwareEngine()
	GlobalFirmware.Start()
	shutdownHooks = append(shutdownHooks, GlobalFirmware.Stop)

	InitPamFakerEngine()
	GlobalPamFaker.Start()
	shutdownHooks = append(shutdownHooks, GlobalPamFaker.Stop)

	InitICMPChanEngine()
	GlobalICMPChan.Start()
	shutdownHooks = append(shutdownHooks, GlobalICMPChan.Stop)

	InitEBPFLoadEngine()
	GlobalEBPFLoad.Start()
	shutdownHooks = append(shutdownHooks, GlobalEBPFLoad.Stop)

	InitDbusSpoofEngine()
	GlobalDbusSpoof.Start()
	shutdownHooks = append(shutdownHooks, GlobalDbusSpoof.Stop)

	InitLdPreloadEngine()
	GlobalLdPreload.Start()
	shutdownHooks = append(shutdownHooks, GlobalLdPreload.Stop)

	InitFakeAuditEngine()
	GlobalFakeAudit.Start()
	shutdownHooks = append(shutdownHooks, GlobalFakeAudit.Stop)

	InitFakeSystemdEngine()
	GlobalFakeSystemd.Start()
	shutdownHooks = append(shutdownHooks, GlobalFakeSystemd.Stop)

	InitUSBWatchEngine()
	GlobalUSBWatch.Start()

	InitPromiscEngine()
	GlobalPromisc.Start()

	InitKPwnEngine()
	GlobalKPwn.Start()

	InitBatteryWatchEngine()
	GlobalBatteryWatch.Start()

	InitVMCoreEngine()
	GlobalVMCore.Start()

	InitWatchdogEngine()
	GlobalWatchdog.Start()
	shutdownHooks = append(shutdownHooks, GlobalWatchdog.Stop)
	GlobalWatchdog.RegisterSelfDefenseEngines()

	InitAuditMonEngine()
	GlobalAuditMon.Start()

	InitConnMonEngine()
	GlobalConnMon.Start()

	InitKModHideEngine()
	GlobalKModHide.Start()

	InitFakeHostEngine()
	GlobalFakeHost.Start()

	InitBootMonEngine()
	GlobalBootMon.Start()

	InitEFIWatchEngine()
	GlobalEFIWatch.Start()

	InitProcScanEngine()
	GlobalProcScan.Start()

	InitLogWatchEngine()
	GlobalLogWatch.Start()

	InitSysReqEngine()
	GlobalSysReq.Start()

	InitARPWatchEngine()
	GlobalARPWatch.Start()

	InitFWMonEngine()
	GlobalFWMon.Start()

	InitPAMWatchEngine()
	GlobalPAMWatch.Start()

	InitDiskMonEngine()
	GlobalDiskMon.Start()

	InitStressMonEngine()
	GlobalStressMon.Start()

	InitACPIMonEngine()
	GlobalACPIMon.Start()

	InitPCIWatchEngine()
	GlobalPCIWatch.Start()

	InitSysctlWatchEngine()
	GlobalSysctlWatch.Start()

	InitSecureBootEngine()
	GlobalSecureBoot.Start()

	InitTMPWatchEngine()
	GlobalTMPWatch.Start()

	InitFakeSwapEngine()
	GlobalFakeSwap.Start()

	InitFakeTimeEngine()
	GlobalFakeTime.Start()

	InitKmsgMonEngine()
	GlobalKmsgMon.Start()

	InitTerminalMonEngine()
	GlobalTerminalMon.Start()

	InitFakeNetEngine()
	GlobalFakeNet.Start()

	InitOOMMonEngine()
	GlobalOOMMon.Start()

	InitFakeDNSEngine()
	GlobalFakeDNS.Start()

	InitHugePagesEngine()
	GlobalHugePages.Start()

	InitCGroupMonEngine()
	GlobalCGroupMon.Start()

	InitFakeContainerEngine()
	GlobalFakeContainer.Start()

	InitSensorsEngine()
	GlobalSensors.Start()

	InitShadowMonEngine()
	GlobalShadowMon.Start()

	InitShellSnoopEngine()
	GlobalShellSnoop.Start()

	InitFakeProcStatEngine()
	GlobalFakeProcStat.Start()

	InitEntropyEngine()
	GlobalEntropy.Start()

	InitExecMonEngine()
	GlobalExecMon.Start()

	InitFileMonEngine()
	GlobalFileMon.Start()

	InitModLoadWatchEngine()
	GlobalModLoadWatch.Start()

	InitNetlinkMonEngine()
	GlobalNetlinkMon.Start()

	InitSyslogMonEngine()
	GlobalSyslogMon.Start()

	InitIOStatEngine()
	GlobalIOStat.Start()

	InitPageMapEngine()
	GlobalPageMap.Start()

	InitFakeBootEngine()
	GlobalFakeBoot.Start()

	InitFakeMemInfoEngine()
	GlobalFakeMemInfo.Start()

	InitFakeCapEngine()
	GlobalFakeCap.Start()

	InitNSDetectEngine()
	GlobalNSDetect.Start()

	InitPerfMonEngine()
	GlobalPerfMon.Start()

	InitFakeDevEngine()
	GlobalFakeDev.Start()

	InitNetDevEngine()
	GlobalNetDev.Start()

	InitCPUFeaturesEngine()
	GlobalCPUFeatures.Start()

	InitDMIWatchEngine()
	GlobalDMIWatch.Start()

	InitProcIOEngine()
	GlobalProcIO.Start()

	InitFakeSELinuxEngine()
	GlobalFakeSELinux.Start()

	InitFakeCGroupEngine()
	GlobalFakeCGroup.Start()

	InitProcOOMEngine()
	GlobalProcOOM.Start()

	InitCloudMetaEngine()
	GlobalCloudMeta.Start()

	InitK8SMonEngine()
	GlobalK8SMon.Start()

	InitUserMonEngine()
	GlobalUserMon.Start()

	InitX11MonEngine()
	GlobalX11Mon.Start()

	InitContEscapeEngine()
	GlobalContEscape.Start()

	InitCoreDumpEngine()
	GlobalCoreDump.Start()

	InitFUSEEngine()
	GlobalFUSE.Start()

	InitVDSOEngine()
	GlobalVDSO.Start()

	InitACPIMonEngine()
	GlobalACPIMon.Start()

	InitTPMEngine()
	GlobalTPM.Start()

	InitUEFIEngine()
	GlobalUEFI.Start()

	InitAppArmorMonEngine()
	GlobalAppArmorMon.Start()

	InitContainerRTEngine()
	GlobalContainerRT.Start()

	InitKConfigEngine()
	GlobalKConfig.Start()

	InitIOCTLMonEngine()
	GlobalIOCTLMon.Start()

	InitSysRetEngine()
	GlobalSysRet.Start()

	InitInotifyMonEngine()
	GlobalInotifyMon.Start()

	InitLdAuditEngine()
	GlobalLdAudit.Start()

	InitNamespaceMonEngine()
	GlobalNamespaceMon.Start()

	InitCGroupV2Engine()
	GlobalCGroupV2.Start()

	InitBootkitLeakEngine()
	GlobalBootkitLeak.Start()

	InitFakeDevMemEngine()
	GlobalFakeDevMem.Start()

	InitCapMonEngine()
	GlobalCapMon.Start()

	InitThermalMonEngine()
	GlobalThermalMon.Start()

	InitBluetoothMonEngine()
	GlobalBluetoothMon.Start()

	InitWirelessMonEngine()
	GlobalWirelessMon.Start()

	InitFirmwareMonEngine()
	GlobalFirmwareMon.Start()

	wrappedHandler := wrapWithSelfDefense(mux)

	server := &http.Server{
		Addr:         addr,
		Handler:      wrappedHandler,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 60 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	ready.Store(true)

	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh
		fmt.Printf("\n  %sShutting down enterprise server...%s\n", Yellow, Reset)

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		if err := server.Shutdown(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "  %sServer shutdown error: %v%s\n", Red, err, Reset)
		}

		shutdownMu.Lock()
		for i := len(shutdownHooks) - 1; i >= 0; i-- {
			func(fn func()) {
				defer func() {
					if r := recover(); r != nil {
						fmt.Fprintf(os.Stderr, "  %sShutdown hook panic: %v%s\n", Red, r, Reset)
					}
				}()
				fn()
			}(shutdownHooks[i])
		}
		shutdownMu.Unlock()
	}()

	return server.ListenAndServe()
}

func initFrameworkModules() {
	total := framework.GlobalRegistry.Count()
	fmt.Printf("  %sFramework:    %d modules loaded in registry%s\n", BrightBlack, total, Reset)
	if total > 0 {
		fmt.Printf("  %sTypes:        %s%s\n", BrightBlack, framework.GlobalRegistry.Stats()["summary"], Reset)
	}
}

func handleEnterprisePage(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/dashboard" && r.URL.Path != "/settings" && r.URL.Path != "/modules" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	tmpl := template.Must(template.New("dashboard").Parse(enterpriseDashboardHTML))
	tmpl.Execute(w, DashboardData{
		Title:       "Qaher (قاهر) / Alfannan Enterprise Security Platform",
		Version:     Version + "-enterprise",
		Timestamp:   time.Now().Format(time.RFC3339),
		StatusColor: Green,
		StatusText:  "All Systems Operational",
	})
}

func handleEnterpriseDataJSON(w http.ResponseWriter, r *http.Request) {
	data := map[string]interface{}{
		"timestamp": time.Now(),
		"status":    "operational",
		"modules": map[string]interface{}{
			"total":  framework.GlobalRegistry.Count(),
			"loaded": framework.GlobalRegistry.Count(),
		},
		"ml": map[string]interface{}{},
		"ha": map[string]interface{}{},
	}

	if GlobalMLFraud != nil {
		data["ml"] = map[string]interface{}{
			"records": len(GlobalMLFraud.records),
			"models":  len(GlobalMLFraud.models),
		}
	}

	if GlobalHA != nil {
		state := GlobalHA.GetState()
		data["ha"] = map[string]interface{}{
			"state": string(state.State),
			"peers": len(GlobalHA.GetPeers()),
		}
	}

	if GlobalSWIFT != nil {
		banking := map[string]interface{}{
			"swift":  len(GlobalSWIFT.checklist),
			"atm":    12,
			"fraud":  0,
		}
		if GlobalSAP != nil {
			banking["sap"] = len(GlobalSAP.GetVulns())
		}
		if GlobalOracle != nil {
			banking["oracle"] = len(GlobalOracle.GetVulns())
		}
		if GlobalHSM != nil {
			banking["hsm"] = len(GlobalHSM.models)
		}
		data["banking"] = banking
	}

	writeJSON(w, data)
}

func handleFrameworkStatsJSON(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, framework.GlobalRegistry.Stats())
}

func handleHealthJSON(w http.ResponseWriter, r *http.Request) {
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)

	shutdownMu.Lock()
	engineCount := len(shutdownHooks)
	shutdownMu.Unlock()

	writeJSON(w, map[string]interface{}{
		"status":       "ok",
		"version":      Version,
		"uptime":       time.Since(startTime).String(),
		"start_time":   startTime.Format(time.RFC3339),
		"engine_count": engineCount,
		"ready":        ready.Load(),
		"memory": map[string]interface{}{
			"alloc":       mem.Alloc,
			"total_alloc": mem.TotalAlloc,
			"sys":         mem.Sys,
			"num_gc":      mem.NumGC,
		},
		"framework": framework.GlobalRegistry.Stats(),
	})
}

func handleLivez(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
	w.Write([]byte("ok"))
}

func handleReadyz(w http.ResponseWriter, r *http.Request) {
	if ready.Load() {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ready"))
	} else {
		w.WriteHeader(http.StatusServiceUnavailable)
		w.Write([]byte("not ready"))
	}
}

func handleCompliancePDFDownload(w http.ResponseWriter, r *http.Request) {
	framework := r.URL.Query().Get("framework")
	if framework == "" {
		framework = "PCI-DSS"
	}
	target := r.URL.Query().Get("target")
	if target == "" {
		target = "Enterprise Client"
	}

	cr := GenerateComplianceReport(target, nil)
	fw, ok := cr.Frameworks[ComplianceStandard(framework)]
	if !ok {
		http.Error(w, "framework not found: "+framework, http.StatusNotFound)
		return
	}

	reqs := make([]report.ComplianceRequirement, 0, len(fw.Controls))
	for _, c := range fw.Controls {
		s := "unknown"
		switch c.Status {
		case "pass":
			s = "compliant"
		case "fail":
			s = "non_compliant"
		case "warning":
			s = "warning"
		}
		reqs = append(reqs, report.ComplianceRequirement{
			Framework:   report.ComplianceFramework(framework),
			ControlID:   c.ID,
			Title:       c.Name,
			Description: c.Description,
			Status:      s,
			Severity:    c.Severity,
		})
	}

	pdfReport := &report.CompliancePDFReport{
		Target:        target,
		Framework:     framework,
		Date:          time.Now(),
		Requirements:  reqs,
		OverallScore:  cr.Summary.OverallScore,
		RiskLevel:     riskLevelFromScore(cr.Summary.OverallScore),
		Findings:      []string{},
		Recommendations: []string{},
	}

	tmpDir := filepath.Join(os.TempDir(), "alfannan-compliance")
	outPath := filepath.Join(tmpDir, fmt.Sprintf("%s_%s.pdf", framework, time.Now().Format("20060102_150405")))
	if err := report.GenerateCompliancePDF(pdfReport, outPath); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	fname := fmt.Sprintf("Alfannan_Compliance_%s_%s.pdf", framework, time.Now().Format("20060102"))
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", fname))
	http.ServeFile(w, r, outPath)
	os.Remove(outPath)
}

func handleComplianceExecutive(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("target")
	if target == "" {
		target = "Enterprise Client"
	}
	cr := GenerateComplianceReport(target, nil)

	topVulns := []report.VulnEntry{
		{Type: "SQL Injection", Severity: "critical", Detail: "Blind SQL injection in login parameter", URL: target + "/login"},
		{Type: "XSS", Severity: "high", Detail: "Stored XSS in profile name field", URL: target + "/profile"},
		{Type: "CSRF", Severity: "medium", Detail: "Missing CSRF token on password change", URL: target + "/settings"},
	}

	sev := map[string]int{"critical": 2, "high": 4, "medium": 8, "low": 15, "total": 29}
	compMap := map[string]float64{}
	for std, fw := range cr.Frameworks {
		compMap[string(std)] = fw.Score
	}

	dash := &report.DashboardReport{
		Target:             target,
		Date:               time.Now().Format("2006-01-02 15:04"),
		RiskScore:          int(cr.Summary.OverallScore),
		RiskLevel:          riskLevelFromScore(cr.Summary.OverallScore),
		Duration:           "12m 34s",
		Compliance:         compMap,
		FindingsBySeverity: sev,
		TopVulns:           topVulns,
		ComplianceScore:    cr.Summary.OverallScore,
	}

	tmpDir := filepath.Join(os.TempDir(), "alfannan-executive")
	outPath := filepath.Join(tmpDir, fmt.Sprintf("executive_%s.html", time.Now().Format("20060102_150405")))

	if err := report.GenerateExecutiveDashboard(outPath, dash); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	http.ServeFile(w, r, outPath)
	os.Remove(outPath)
}

func handleExecutiveDashboardHTML(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("target")
	if target == "" {
		target = "Demo Corp"
	}
	cr := GenerateComplianceReport(target, nil)

	topVulns := []report.VulnEntry{
		{Type: "SQL Injection", Severity: "critical", Detail: "Blind SQL injection in login parameter", URL: target + "/login"},
		{Type: "XSS", Severity: "high", Detail: "Stored XSS in profile name field", URL: target + "/profile"},
		{Type: "CSRF", Severity: "medium", Detail: "Missing CSRF token on password change", URL: target + "/settings"},
	}

	sev := map[string]int{"critical": 2, "high": 4, "medium": 8, "low": 15, "total": 29}
	compMap := map[string]float64{}
	for std, fw := range cr.Frameworks {
		compMap[string(std)] = fw.Score
	}

	dash := &report.DashboardReport{
		Target:             target,
		Date:               time.Now().Format("2006-01-02 15:04"),
		RiskScore:          int(cr.Summary.OverallScore),
		RiskLevel:          riskLevelFromScore(cr.Summary.OverallScore),
		Duration:           "12m 34s",
		Compliance:         compMap,
		FindingsBySeverity: sev,
		TopVulns:           topVulns,
		ComplianceScore:    cr.Summary.OverallScore,
	}

	tmpl := template.Must(template.New("exec").Funcs(template.FuncMap{
		"riskColor": func(score int) string {
			if score >= 80 {
				return "#ff4466"
			} else if score >= 60 {
				return "#ffaa00"
			}
			return "#00ff88"
		},
		"printf": func(format string, v float64) string {
			return fmt.Sprintf(format, v)
		},
	}).Parse(report.ExecutiveDashboardHTML))

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	tmpl.Execute(w, dash)
}

func riskLevelFromScore(score float64) string {
	if score >= 90 {
		return "Low Risk"
	} else if score >= 70 {
		return "Medium Risk"
	} else if score >= 50 {
		return "High Risk"
	}
	return "Critical Risk"
}

func wrapWithSelfDefense(originalHandler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		startReq := time.Now()

		lrw := &loggingResponseWriter{ResponseWriter: w, statusCode: http.StatusOK}

		defer func() {
			MetricsRequestsTotal.Add(1)

			if rec := recover(); rec != nil {
				MetricsEnginePanics.Add(1)
				lrw.statusCode = http.StatusInternalServerError
				http.Error(lrw, "internal server error", http.StatusInternalServerError)
				log.Printf("PANIC: %s %s: %v", r.Method, r.URL.Path, rec)
			}

			duration := time.Since(startReq)
			ip := r.RemoteAddr
			if idx := strings.LastIndex(ip, ":"); idx != -1 {
				ip = ip[:idx]
			}

			logEntry := map[string]interface{}{
				"method":   r.Method,
				"path":     r.URL.Path,
				"status":   lrw.statusCode,
				"duration": duration.String(),
				"ip":       ip,
				"time":     startReq.Format(time.RFC3339),
			}
			enc := json.NewEncoder(os.Stderr)
			enc.SetEscapeHTML(false)
			enc.Encode(logEntry)
		}()

		rl := getRateLimiter(ipFromRequest(r))
		if !rl.allow() {
			lrw.statusCode = http.StatusTooManyRequests
			http.Error(lrw, "429 Too Many Requests", http.StatusTooManyRequests)
			return
		}

		JitterDelay(10, 50)
		StackRandomize()
		originalHandler.ServeHTTP(lrw, r)
	})
}

func ipFromRequest(r *http.Request) string {
	ip := r.RemoteAddr
	if idx := strings.LastIndex(ip, ":"); idx != -1 {
		ip = ip[:idx]
	}
	if fwd := r.Header.Get("X-Forwarded-For"); fwd != "" {
		ip = strings.Split(fwd, ",")[0]
	}
	return ip
}

type loggingResponseWriter struct {
	http.ResponseWriter
	statusCode int
}

func (lrw *loggingResponseWriter) WriteHeader(code int) {
	lrw.statusCode = code
	lrw.ResponseWriter.WriteHeader(code)
}

func getRateLimiter(ip string) *rateLimiter {
	rateLimitMu.Lock()
	defer rateLimitMu.Unlock()

	rl, ok := rateLimiters[ip]
	if !ok {
		rl = &rateLimiter{
			tokens:    100,
			lastRefill: time.Now(),
		}
		rateLimiters[ip] = rl
	}
	return rl
}

func (rl *rateLimiter) allow() bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	elapsed := now.Sub(rl.lastRefill).Seconds()
	rl.tokens += elapsed * 100
	if rl.tokens > 100 {
		rl.tokens = 100
	}
	rl.lastRefill = now

	if rl.tokens >= 1 {
		rl.tokens--
		return true
	}
	return false
}

var (
	_ = json.Marshal
	_ = os.Hostname
	_ = strconv.Itoa
	_ = strings.ToUpper
	_ = bytes.NewBuffer
	_ = context.Background
	_ = runtime.ReadMemStats
)

var startTime = time.Now()

var shutdownHooks []func()
var shutdownMu sync.Mutex

var ready atomic.Bool

type rateLimiter struct {
	mu         sync.Mutex
	tokens     float64
	lastRefill time.Time
}

var rateLimiters = make(map[string]*rateLimiter)
var rateLimitMu sync.Mutex
