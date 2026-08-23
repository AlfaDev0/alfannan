package core

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type TUI struct {
	scanner *bufio.Scanner
	Lang    string // "en" or "ar"
}

type TUIAction struct {
	Action string
	Target string
	Mode   string
	LHOST  string
	LPORT  int
}

func NewTUI() *TUI {
	return &TUI{
		scanner: bufio.NewScanner(os.Stdin),
		Lang:    "en",
	}
}

func NewTUIWithLang(lang string) *TUI {
	if lang != "ar" {
		lang = "en"
	}
	return &TUI{
		scanner: bufio.NewScanner(os.Stdin),
		Lang:    lang,
	}
}

func (t *TUI) Run() *TUIAction {
	for {
		if t.Lang == "ar" {
			t.showMainMenuAr()
		} else {
			t.showMainMenu()
		}
		choice := t.prompt("\033[93mChoose an option / اختر رقم\033[0m")

		switch choice {
		case "0":
			if t.Lang == "ar" {
				t.Lang = "en"
			} else {
				t.Lang = "ar"
			}
		case "1":
			return t.quickScan()
		case "2":
			return t.fullScan()
		case "3":
			return t.autoPwn()
		case "4":
			return t.startWebUI()
		case "5":
			t.viewReports()
		case "6":
			return t.showHistory()
		case "7":
			t.showHelp()
		case "8":
			t.launchTerminal()
		case "9":
			return &TUIAction{Action: "exit"}
		default:
			t.prompt("\033[31mInvalid choice. Press Enter to continue\033[0m")
		}
	}
}

func (t *TUI) prompt(msg string) string {
	fmt.Printf("\n  \033[1m%s\033[0m: ", msg)
	if !t.scanner.Scan() {
		return ""
	}
	return strings.TrimSpace(t.scanner.Text())
}

func (t *TUI) pause() {
	t.prompt("\033[90mPress Enter to continue\033[0m")
}

func (t *TUI) clearScreen() {
	switch runtime.GOOS {
	case "linux", "darwin", "freebsd":
		fmt.Print("\033[H\033[2J")
	default:
		fmt.Print("\033[H\033[2J")
	}
}

func (t *TUI) showMainMenu() {
	t.clearScreen()

	banner := t.renderBanner()
	fmt.Print(banner)

	profile := LoadOrInitProfile()
	skillLabel := profile.GetSkillLevel().Label("en")
	skillLine := fmt.Sprintf("  \033[93mSkill Level: %s\033[0m", skillLabel)

	fmt.Printf(`
  \033[1m\033[96m%-70s\033[0m
  \033[90m%s\033[0m
  \033[90m%s\033[0m
  \033[90m%s\033[0m
  %s

  \033[1m\033[33mMAIN MENU\033[0m
  \033[33m%s\033[0m

  \033[32m 1.\033[0m  Quick Scan \033[90m(basic reconnaissance)\033[0m
  \033[33m 2.\033[0m  Full Scan \033[90m(deep + all modules)\033[0m
  \033[31m 3.\033[0m  AutoPwn \033[90m(full exploitation pipeline)\033[0m
  \033[36m 4.\033[0m  Start Web UI \033[90m(launch browser interface)\033[0m
  \033[35m 5.\033[0m  View Reports \033[90m(browse scan reports)\033[0m
  \033[34m 6.\033[0m  Scan History \033[90m(previous scans)\033[0m
  \033[93m 7.\033[0m  Help / Documentation
  \033[96m 8.\033[0m  Computer Terminal \033[90m(interactive shell interface)\033[0m
  \033[91m 9.\033[0m  Exit
  \033[90m 0.\033[0m  اللغة العربية / Arabic

`,
		"┌"+"─"+strings.Repeat("─", 45)+"┐",
		"│ Author: Ahmed Ayman Fikry            │",
		"│ Phone:  +20 10 36795229              │",
		"│ Team:   Al-Wahsh-Lab                 │",
		skillLine,
		"└"+"─"+strings.Repeat("─", 45)+"┘",
	)
}

func (t *TUI) showMainMenuAr() {
	t.clearScreen()

	banner := t.renderBanner()
	fmt.Print(banner)

	profile := LoadOrInitProfile()
	skillLabel := profile.GetSkillLevel().Label("ar")
	skillLine := fmt.Sprintf("  \033[93mمستوى الخبرة: %s\033[0m", skillLabel)

	fmt.Printf(`
  \033[1m\033[96m%-70s\033[0m
  \033[90m%s\033[0m
  \033[90m%s\033[0m
  \033[90m%s\033[0m
  %s

  \033[1m\033[33mالقائمة الرئيسية\033[0m
  \033[33m%s\033[0m

  \033[32m 1.\033[0m  فحص سريع \033[90m(استطلاع أساسي)\033[0m
  \033[33m 2.\033[0m  فحص كامل \033[90m(عميق + كل الوحدات)\033[0m
  \033[31m 3.\033[0m  هجوم آلي \033[90m(سلسلة استغلال كاملة)\033[0m
  \033[36m 4.\033[0m  تشغيل الواجهة الرسومية \033[90m(فتح واجهة المتصفح)\033[0m
  \033[35m 5.\033[0m  عرض التقارير \033[90m(تصفح تقارير الفحص)\033[0m
  \033[34m 6.\033[0m  سجل الفحص \033[90m(الفحوصات السابقة)\033[0m
  \033[93m 7.\033[0m  المساعدة / التوثيق
  \033[96m 8.\033[0m  الطرفية \033[90m(واجهة شيل تفاعلية)\033[0m
  \033[91m 9.\033[0m  خروج
  \033[90m 0.\033[0m  English / اللغة الإنجليزية

`,
		"┌"+"─"+strings.Repeat("─", 45)+"┐",
		"│ المؤلف: أحمد أيمن فكري               │",
		"│ الهاتف: +20 10 36795229              │",
		"│ الفريق: معمل الوحش                   │",
		skillLine,
		"└"+"─"+strings.Repeat("─", 45)+"┘",
	)
}

func (t *TUI) renderBanner() string {
	return fmt.Sprintf(`
\033[36m  ╔══════════════════════════════════════════════════════════╗
  ║\033[0m  \033[96m██████╗ ██╗     ███████╗ █████╗ ███╗   ██╗███╗   ██╗ █████╗ ██╗\033[0m  \033[36m║
  ║\033[0m  \033[96m██╔══██╗██║     ██╔════╝██╔══██╗████╗  ██║████╗  ██║██╔══██╗██║\033[0m  \033[36m║
  ║\033[0m  \033[96m███████║██║     █████╗  ███████║██╔██╗ ██║██╔██╗ ██║███████║██║\033[0m  \033[36m║
  ║\033[0m  \033[96m██╔══██║██║     ██╔══╝  ██╔══██║██║╚██╗██║██║╚██╗██║██╔══██║██║\033[0m  \033[36m║
  ║\033[0m  \033[96m██║  ██║███████╗██║     ██║  ██║██║ ╚████║██║ ╚████║██║  ██║███████╗\033[0m  \033[36m║
  ║\033[0m  \033[96m╚═╝  ╚═╝╚══════╝╚═╝     ╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═══╝╚═╝  ╚═╝╚══════╝\033[0m  \033[36m║
  ║\033[0m  \033[90m%s\033[0m  \033[36m║
  ╚══════════════════════════════════════════════════════════╝
\033[0m`, "v"+Version+" | "+Author+" | Al-Wahsh-Lab")
}

func (t *TUI) quickScan() *TUIAction {
	t.clearScreen()
	fmt.Printf(`
  \033[36m╔══════════════════════════════════════╗
  ║     \033[1m\033[32mQUICK SCAN\033[0m\033[36m                  ║
  ╚══════════════════════════════════════╝
\033[0m
  \033[90mQuick scan performs basic reconnaissance:\033[0m
  \033[90m  DNS, Subdomains, Ports, WAF, Technologies\033[0m
  \033[90m  Security Headers, SSL/TLS, and more\033[0m
`)
	target := t.prompt("\033[1mEnter target\033[0m (domain/URL/IP)")
	if target == "" {
		return nil
	}
	return &TUIAction{
		Action: "scan",
		Mode:   "quick",
		Target: target,
	}
}

func (t *TUI) fullScan() *TUIAction {
	t.clearScreen()
	fmt.Printf(`
  \033[36m╔══════════════════════════════════════╗
  ║      \033[1m\033[33mFULL SCAN\033[0m\033[36m                   ║
  ╚══════════════════════════════════════╝
\033[0m
  \033[90mFull scan performs deep reconnaissance\033[0m
  \033[90mwith ALL modules enabled including:\033[0m
  \033[90m  API, JWT, OAuth, GraphQL, Cloud, AD,\033[0m
  \033[90m  Container, Log4j, ATO, gRPC, WAF-Bypass,\033[0m
  \033[90m  Memory, Banking, BizLogic, and 90+ more\033[0m
`)
	target := t.prompt("\033[1mEnter target\033[0m (domain/URL/IP)")
	if target == "" {
		return nil
	}
	return &TUIAction{
		Action: "scan",
		Mode:   "full",
		Target: target,
	}
}

func (t *TUI) autoPwn() *TUIAction {
	t.clearScreen()
	fmt.Printf(`
  \033[36m╔══════════════════════════════════════╗
  ║      \033[1m\033[31mAUTOPWN\033[0m\033[36m                     ║
  ╚══════════════════════════════════════╝
\033[0m
  \033[90mAutoPwn runs the full exploitation pipeline:\033[0m
  \033[90m  Scan -> Exploit -> Shell -> Data Dump\033[0m
  \033[31m  Requires LHOST (your IP) for reverse shell\033[0m
`)
	target := t.prompt("\033[1mEnter target\033[0m (domain/URL/IP)")
	if target == "" {
		return nil
	}
	lhost := t.prompt("\033[1mEnter LHOST\033[0m (your IP for reverse shell)")
	if lhost == "" {
		return nil
	}
	lportStr := t.prompt("\033[1mEnter LPORT\033[0m (default: 4444)")
	lport := 4444
	if lportStr != "" {
		if p, err := strconv.Atoi(lportStr); err == nil && p > 0 && p < 65536 {
			lport = p
		}
	}
	return &TUIAction{
		Action: "scan",
		Mode:   "autopwn",
		Target: target,
		LHOST:  lhost,
		LPORT:  lport,
	}
}

func (t *TUI) startWebUI() *TUIAction {
	t.clearScreen()
	fmt.Printf(`
  \033[36m╔══════════════════════════════════════╗
  ║     \033[1m\033[36mWEB INTERFACE\033[0m\033[36m                ║
  ╚══════════════════════════════════════╝
\033[0m
  \033[93m  Web UI is available via the report viewer.\033[0m

  \033[90m  Open the generated HTML reports in your browser:\033[0m
  \033[96m    $Alfannan_Reports/*.html\033[0m

  \033[90m  Or serve them with:\033[0m
  \033[96m    python3 -m http.server -d Alfannan_Reports 8080\033[0m
  \033[96m    firefox http://localhost:8080\033[0m
`)
	t.pause()
	return nil
}

func (t *TUI) viewReports() {
	t.clearScreen()
	fmt.Printf(`
  \033[36m╔══════════════════════════════════════╗
  ║      \033[1m\033[35mVIEW REPORTS\033[0m\033[36m                ║
  ╚══════════════════════════════════════╝
\033[0m
`)
	reportDir := CFG.OutputDir
	entries, err := os.ReadDir(reportDir)
	if err != nil {
		fmt.Printf("  \033[31mNo reports directory found at: %s\033[0m\n", reportDir)
		fmt.Printf("  \033[90mRun a scan first to generate reports.\033[0m\n")
		t.pause()
		return
	}

	fmt.Printf("  \033[1mReports in: \033[96m%s\033[0m\n\n", reportDir)
	fmt.Printf("  \033[90m%s\033[0m\n", strings.Repeat("─", 50))

	found := false
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			continue
		}
		name := entry.Name()
		if strings.HasSuffix(name, ".json") || strings.HasSuffix(name, ".html") || strings.HasSuffix(name, ".txt") {
			found = true
			size := info.Size()
			sizeStr := fmt.Sprintf("%d B", size)
			if size > 1024 {
				sizeStr = fmt.Sprintf("%.1f KB", float64(size)/1024)
			}
			modTime := info.ModTime().Format("2006-01-02 15:04")
			fmt.Printf("  \033[36m%s\033[0m\n", name)
			fmt.Printf("  \033[90m  %s  |  %s\033[0m\n\n", modTime, sizeStr)
		}
	}

	if !found {
		fmt.Printf("  \033[33mNo report files found in %s\033[0m\n", reportDir)
		fmt.Printf("  \033[90mRun a scan first to generate reports.\033[0m\n")
	}

	fmt.Printf("  \033[90m%s\033[0m\n", strings.Repeat("─", 50))
	fmt.Printf("  \033[90mReports location: %s\033[0m\n", reportDir)
	t.pause()
}

func (t *TUI) showHistory() *TUIAction {
	t.clearScreen()
	fmt.Printf(`
  \033[36m╔══════════════════════════════════════╗
  ║     \033[1m\033[34mSCAN HISTORY\033[0m\033[36m                 ║
  ╚══════════════════════════════════════╝
\033[0m
  \033[90mView scan history and compare results\033[0m
  \033[90mfor a specific target.\033[0m
`)
	target := t.prompt("\033[1mEnter target\033[0m to show history for")
	if target == "" {
		return nil
	}
	return &TUIAction{
		Action: "history",
		Target: target,
	}
}

func (t *TUI) showHelp() {
	t.clearScreen()
	fmt.Printf(`
  \033[36m╔══════════════════════════════════════╗
  ║   \033[1m\033[93mHELP / DOCUMENTATION\033[0m\033[36m             ║
  ╚══════════════════════════════════════╝
\033[0m
  \033[1m\033[96mALFANNAN - Advanced Pentesting Framework\033[0m
  \033[90mAuthor: Ahmed Ayman Fikry\033[0m
  \033[90mTeam:  Al-Wahsh-Lab\033[0m
  \033[90mPhone: +20 10 36795229\033[0m
  \033[90mVersion: %s\033[0m

  \033[1mMENU OPTIONS:\033[0m

  \033[32m1. Quick Scan\033[0m
     Basic reconnaissance: DNS, subdomains, ports, WAF,
     technology detection, security headers, SSL/TLS.

  \033[33m2. Full Scan\033[0m
     Deep scan with ALL 90+ modules enabled: API, JWT,
     OAuth, GraphQL, Cloud, AD, Log4j, gRPC, and more.

  \033[31m3. AutoPwn\033[0m
     Full exploitation pipeline: scan -> exploit ->
     reverse shell -> data dump. Requires LHOST.

  \033[36m4. Start Web UI\033[0m
     Instructions to open HTML reports in browser.

  \033[35m5. View Reports\033[0m
     Browse generated report files from previous scans.

  \033[34m6. Scan History\033[0m
     View scan history and compare results for targets.

  \033[93m7. Help / Documentation\033[0m
     This screen.

  \033[96m8. Computer Terminal\033[0m
     Retro CRT terminal with interactive shell, privesc,
     credential dump, payload generation, and 50+ commands.

  \033[91m9. Exit\033[0m
     Exit ALFANNAN.

  \033[1mCOMMAND-LINE USAGE:\033[0m

    \033[96m  alfannan -t https://example.com\033[0m          Basic scan
    \033[96m  alfannan -t https://example.com -deep -all\033[0m   Full scan
    \033[96m  alfannan -t http://target.com -pwn -lhost IP\033[0m  AutoPwn
    \033[96m  alfannan -h\033[0m                              Show help
    \033[96m  alfannan -history example.com\033[0m            Scan history

  \033[1mMODULES:\033[0m

  \033[90m  --all  Enable all modules (90+ scanners)\033[0m
  \033[90m  --api  API security testing\033[0m
  \033[90m  --jwt  JWT attacks (alg confusion, kid injection)\033[0m
  \033[90m  --oauth  OAuth 2.0/OIDC security testing\033[0m
  \033[90m  --graphql  GraphQL attacks\033[0m
  \033[90m  --ad  Active Directory exploitation\033[0m
  \033[90m  --cloud  Cloud metadata testing\033[0m
  \033[90m  --container  Container security\033[0m
  \033[90m  --log4j  Log4Shell detection\033[0m
  \033[90m  --sqlmap  SQL injection automation\033[0m
  \033[90m  --nuclei  Nuclei template engine\033[0m

  \033[1mREPORTS:\033[0m  JSON, HTML (with charts), TXT, Telegram

  \033[90m  110+ scanner modules | 42 exploit modules\033[0m
  \033[90m  Coded by Ahmed Ayman | Al-Wahsh-Lab\033[0m
`, Version)
	t.pause()
}

func (t *TUI) launchTerminal() {
	t.clearScreen()
	fmt.Printf(`
  \033[36m╔══════════════════════════════════════╗
  ║    \033[1m\033[96mCOMPUTER TERMINAL\033[0m\033[36m              ║
  ╚══════════════════════════════════════╝
\033[0m
  \033[90mA retro-style terminal interface for exploitation.\033[0m
  \033[90mSupports interactive shell, privilege escalation,\033[0m
  \033[90mcredential dumping, payload generation, and more.\033[0m
`)
	target := t.prompt("\033[1mEnter target\033[0m (hostname/IP/URL)")
	if target == "" {
		return
	}
	cs := NewComputerScreen(target)
	cs.Interactive()
	t.pause()
}

func (t *TUI) RunScan(action *TUIAction) {
	if action == nil || action.Target == "" {
		return
	}

	t.clearScreen()
	fmt.Printf(`
  \033[36m╔══════════════════════════════════════╗
  ║     \033[1mRUNNING SCAN\033[0m\033[36m                    ║
  ╚══════════════════════════════════════╝
\033[0m
`)
	fmt.Printf("  \033[1mMode:\033[0m     \033[96m%s\033[0m\n", strings.ToUpper(action.Mode))
	fmt.Printf("  \033[1mTarget:\033[0m   \033[93m%s\033[0m\n", action.Target)
	if action.LHOST != "" {
		fmt.Printf("  \033[1mLHOST:\033[0m   \033[93m%s\033[0m\n", action.LHOST)
		fmt.Printf("  \033[1mLPORT:\033[0m   \033[93m%d\033[0m\n", action.LPORT)
	}
	fmt.Println()

	selfPath, err := os.Executable()
	if err != nil {
		fmt.Printf("  \033[31mError getting executable path: %v\033[0m\n", err)
		t.pause()
		return
	}

	args := []string{"-t", action.Target}
	switch action.Mode {
	case "full":
		args = append(args, "-deep", "-all")
	case "autopwn":
		args = append(args, "-pwn", "-lhost", action.LHOST, "-lport", strconv.Itoa(action.LPORT))
	}

	cmd := exec.Command(selfPath, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin

	sp := NewSpinner(fmt.Sprintf("Launching \033[96m%s\033[0m scan against \033[93m%s\033[0m...", action.Mode, action.Target))
	sp.Start()
	time.Sleep(600 * time.Millisecond)
	sp.Stop(true)

	fmt.Printf("\n  \033[90m%s\033[0m\n\n", strings.Repeat("═", 55))
	if err := cmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			if exitErr.ExitCode() == 130 {
				fmt.Printf("\n  \033[33mScan interrupted by user.\033[0m\n")
				return
			}
		}
		fmt.Printf("\n  \033[33mScan process exited with: %v\033[0m\n", err)
	}

	fmt.Printf("\n  \033[90m%s\033[0m\n", strings.Repeat("═", 55))
	fmt.Printf("\n  \033[32m✔ Scan completed for target: \033[96m%s\033[0m\n", action.Target)
	t.pause()
}

func (t *TUI) ShowWelcome() {
	t.clearScreen()
	banner := t.renderBanner()
	fmt.Print(banner)

	fmt.Printf(`
  \033[1m\033[96m%s\033[0m
  \033[90m%s\033[0m

  \033[1mUsage:\033[0m

    \033[93malfannan\033[0m \033[36m-t\033[0m \033[32mhttps://example.com\033[0m                Basic scan
    \033[93malfannan\033[0m \033[36m-t\033[0m \033[32mhttps://example.com\033[0m \033[36m-deep -all\033[0m     Full scan
    \033[93malfannan\033[0m \033[36m-t\033[0m \033[32mhttp://target.com\033[0m \033[36m-pwn -lhost\033[0m \033[32mIP\033[0m  AutoPwn

  \033[1mExamples:\033[0m

    \033[90m# Full scan with all modules\033[0m
    \033[93malfannan\033[0m -t https://example.com -deep -all

    \033[90m# Auto exploitation pipeline\033[0m
    \033[93malfannan\033[0m -t http://target.com -pwn -lhost 10.0.0.1

    \033[90m# Scan history\033[0m
    \033[93malfannan\033[0m -history example.com

  \033[90m110+ scanner modules, 42 exploit modules\033[0m
  \033[90mCoded by Ahmed Ayman | Al-Wahsh-Lab\033[0m
`, "Go: "+runtime.Version()+" | CPUs: "+strconv.Itoa(runtime.NumCPU()), "Type 'alfannan' with no arguments to enter interactive TUI mode")
}

func (t *TUI) ShowScanComplete(target string, riskScore int, riskLevel string, findings map[string]int, duration string) {
	DrawSummaryTable(target, riskScore, riskLevel, findings, duration)

	report := &ScanEvolutionReport{
		Target:    target,
		Duration:  duration,
		RiskScore: riskScore,
		RiskLevel: riskLevel,
	}

	report.AddPhase("Reconnaissance",
		ScanItem{"DNS Resolution", fmt.Sprintf("%s ✓", target), true},
		ScanItem{"Subdomain Enumeration", fmt.Sprintf("%d found", findings["subdomains"]), findings["subdomains"] > 0},
		ScanItem{"Port Scan", fmt.Sprintf("%d open ports", findings["ports"]), findings["ports"] > 0},
		ScanItem{"Technology Detection", fmt.Sprintf("%d technologies", findings["tech"]), findings["tech"] > 0},
	)

	report.AddPhase("Security Assessment",
		ScanItem{"Vulnerability Scan", fmt.Sprintf("%d vulnerabilities", findings["vulns"]), findings["vulns"] > 0},
		ScanItem{"WAF Detection", fmt.Sprintf("%d detected", findings["waf"]), findings["waf"] > 0},
		ScanItem{"API Endpoints", fmt.Sprintf("%d endpoints", findings["apis"]), findings["apis"] > 0},
		ScanItem{"CVEs Found", fmt.Sprintf("%d CVEs", findings["cves"]), findings["cves"] > 0},
	)

	report.AddPhase("Exploitation",
		ScanItem{"SQL Injection", fmt.Sprintf("%d vectors", findings["sqli"]), findings["sqli"] > 0},
		ScanItem{"XSS", fmt.Sprintf("%d vectors", findings["xss"]), findings["xss"] > 0},
		ScanItem{"LFI/RFI", fmt.Sprintf("%d vectors", findings["lfi"]), findings["lfi"] > 0},
		ScanItem{"File Upload", fmt.Sprintf("%d vulnerabilities", findings["upload"]), findings["upload"] > 0},
	)

	DrawScanEvolution(report)
}

func init() {
	homeDir, err := os.UserHomeDir()
	if err == nil {
		cfgPath := filepath.Join(homeDir, ".config", "alfannan", "config.json")
		if _, err := os.Stat(cfgPath); err == nil {
			_ = CFG.LoadFile(cfgPath)
		}
	}
}
