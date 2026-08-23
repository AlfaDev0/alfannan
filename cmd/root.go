package cmd

import (
	"context"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"alfannan/core"
	"alfannan/database"
	"alfannan/exploit"
	"alfannan/pipeline"
	"alfannan/scanner"
	"golang.org/x/net/proxy"
	"golang.org/x/term"
)

// Variables moved to flags.go

func Execute() error {
	fs := flag.NewFlagSet("Alfannan", flag.ExitOnError)

	fs.StringVar(&configArg, "config", "", "Path to config JSON file")
	fs.StringVar(&targetArg, "target", "", "Target domain / URL / IP")
	fs.StringVar(&targetArg, "t", "", "")
	fs.StringVar(&fileArg, "file", "", "Read targets from file")
	fs.StringVar(&fileArg, "f", "", "")
	fs.BoolVar(&deepArg, "deep", false, "Enable deep scanning")
	fs.BoolVar(&stealthArg, "stealth", false, "Route through Tor")
	fs.IntVar(&threadsArg, "threads", 200, "Thread count")
	fs.StringVar(&outputArg, "output", "Alfannan_Reports", "Output directory")
	fs.StringVar(&outputArg, "o", "Alfannan_Reports", "")
	fs.IntVar(&timeoutArg, "timeout", 10, "Timeout per request (seconds)")
	fs.StringVar(&shodanArg, "shodan", "", "Shodan API key")
	fs.StringVar(&vtArg, "virustotal", "", "VirusTotal API key")
	fs.StringVar(&proxyArg, "proxy", "", "Proxy URL for scanner requests (http://host:port or socks5://host:port)")
	fs.StringVar(&wordlistArg, "wordlist", "", "Path to custom directory fuzzing wordlist")
	fs.StringVar(&core.CFG.SecurityTrailsKey, "st", "", "SecurityTrails API key")
	fs.StringVar(&exploitArg, "exploit", "", "Exploit type(s): sqli,lfi,xss")
	fs.StringVar(&exploitArg, "e", "", "")
	fs.StringVar(&historyArg, "history", "", "Show scan history for target")
	fs.StringVar(&compareArg, "compare", "", "Compare last 2 scans for target")
	fs.BoolVar(&versionArg, "version", false, "Show version")
	fs.BoolVar(&versionArg, "V", false, "")
	fs.BoolVar(&verboseArg, "verbose", false, "Verbose output")
	fs.BoolVar(&verboseArg, "v", false, "")
	fs.BoolVar(&silentArg, "silent", false, "Run in silent mode (suppress progress output)")
	fs.StringVar(&passwordHashArg, "password-hash", "", "Password hash required to start the scanner")
	fs.BoolVar(&vulndbArg, "vulndb", false, "Display vulnerability database with top CVEs")
	fs.StringVar(&vulndbSearchArg, "vulndb-search", "", "Search vulnerability database by CVE ID, software, or keyword")
	fs.StringVar(&nvdKeyArg, "nvd-key", "", "NVD API key to increase rate limits")
	fs.BoolVar(&auditArg, "audit", false, "Enable forensic audit trail (captures full request/response)")
	fs.StringVar(&authAArg, "auth-a", "", "Session A auth header/token for IDOR logic testing")
	fs.StringVar(&authBArg, "auth-b", "", "Session B auth header/token for IDOR logic testing")
	fs.BoolVar(&pwnArg, "pwn", false, "AutoPwn mode: scan -> exploit -> shell -> dump (needs --lhost)")
	fs.StringVar(&lhostArg, "lhost", "", "Local IP for reverse shell listener")
	fs.IntVar(&lportArg, "lport", 4444, "Local port for reverse shell listener")
	fs.BoolVar(&bruteArg, "brute", false, "Enable login brute forcing (admin/fast mode)")
	fs.BoolVar(&allArg, "all", false, "Enable all modules")
	fs.Bool("web", false, "Launch Web UI in browser")
	fs.BoolVar(&guiArg, "gui", false, "Launch desktop GUI using Fyne")
	fs.Bool("tui", false, "Terminal interactive menu")
	fs.BoolVar(&apiArg, "api", false, "Enable API security testing (REST fuzzing, IDOR, mass assignment)")
	fs.BoolVar(&jwtArg, "jwt", false, "Enable advanced JWT attacks (alg confusion, kid injection, empty secret)")
	fs.BoolVar(&oauthArg, "oauth", false, "Enable OAuth 2.0/OIDC security testing")
	fs.BoolVar(&graphqlArg, "graphql", false, "Enable GraphQL advanced attacks (depth, batching, introspection)")
	fs.BoolVar(&cloudArg, "cloud", false, "Enable cloud metadata testing (AWS/GCP/Azure metadata, SSRF)")
	fs.BoolVar(&containerArg, "container", false, "Enable container security testing (Docker/K8s/registry)")
	fs.BoolVar(&bizlogicArg, "bizlogic", false, "Enable business logic testing (mass assignment, price manip)")
	fs.BoolVar(&bankingArg, "banking", false, "Enable banking security testing (PCI/SWIFT/transfers)")
	fs.BoolVar(&enterpriseArg, "enterprise", false, "Enable enterprise vulnerability scanning (SSRF deep, JWT, Log4j, WAF bypass)")
	fs.BoolVar(&pythonArg, "python", false, "Enable multi-language Python plugins for banking/enterprise scanning")
	fs.BoolVar(&enterpriseAuthArg, "enterprise-auth", false, "Enable enterprise auth testing (SAML/LDAP/ADFS/SSO)")
	fs.BoolVar(&adArg, "ad", false, "Enable Active Directory exploitation (Kerberoasting, AS-REP, DCSync, SMB relay, ACL abuse)")
	fs.BoolVar(&memoryArg, "memory", false, "Enable memory corruption fuzzing (buffer overflow, format string, heap spray, ROP)")
	fs.BoolVar(&log4jArg, "log4j", false, "Enable Log4Shell (CVE-2021-44228) JNDI injection detection")
	fs.BoolVar(&atoArg, "ato", false, "Enable Account Takeover testing (password reset, email change, 2FA bypass, enumeration)")
	fs.BoolVar(&oauthDeepArg, "oauth-deep", false, "Enable deep OAuth testing (PKCE downgrade, implicit flow, auth code interception, ID token forgery)")
	fs.BoolVar(&http2Arg, "http2", false, "Enable HTTP/2 attack detection (rapid reset CVE-2023-44487, HPACK bomb, stream abuse)")
	fs.BoolVar(&wafBypassArg, "waf-bypass", false, "Enable WAF bypass fuzzing (40+ techniques: encoding, param pollution, unicode smuggling)")
	fs.BoolVar(&authLoginArg, "auth-login", false, "Enable authenticated scanning (login form detection, credential brute-force, session management)")
	fs.BoolVar(&grpcArg, "grpc", false, "Enable gRPC/Protobuf fuzzing (reflection scan, auth bypass, malformed requests, TLS, decompression bomb)")
	fs.BoolVar(&cachePoisonDeepArg, "cache-poison", false, "Enable deep cache poisoning (unkeyed headers, param cloaking, vary analysis, cache deception, key injection)")
	fs.BoolVar(&secondOrderArg, "second-order", false, "Enable second-order/stored injection detection (stored XSS, SQLi, SSTI, CMDi, blind payloads)")
	fs.BoolVar(&jsArg, "js", false, "Enable JavaScript/DOM analysis (hidden endpoints, DOM XSS sinks, sensitive exposure, source map, event handlers)")
	fs.BoolVar(&dbExploitArg, "db-exploit", false, "Enable database exploitation (SQLi auto-enum, blind/time-based, error-based, OOB, table/data extraction)")
	fs.BoolVar(&openapiArg, "openapi", false, "Enable OpenAPI/Swagger analysis (spec discovery, endpoint fuzzing, auth analysis, IDOR detection)")
	fs.BoolVar(&cvssArg, "cvss", false, "Enable CVSS v3.1 scoring for all findings (Base + Temporal + Environmental)")
	fs.BoolVar(&postExploitArg, "post-exploit", false, "Enable post-exploitation (credential hunt, browser data, screenshots, SSH/Docker/K8s checks)")
	fs.BoolVar(&nucleiArg, "nuclei", false, "Enable Nuclei template engine (built-in templates + nuclei binary auto-detect)")
	fs.BoolVar(&mobileArg, "mobile", false, "Enable mobile security analysis (API endpoints, insecure storage, hardcoded secrets, certificate pinning)")
	fs.BoolVar(&cspmArg, "cspm", false, "Enable Cloud Security Posture Management (S3/Azure/GCP buckets, metadata access, IAM issues, public assets)")
	fs.BoolVar(&c2Arg, "c2", false, "Enable C2 implant server (HTTP/DNS/WebSocket beacon, task execution)")
	fs.BoolVar(&evasionArg, "evasion", false, "Enable evasion engine (AMSI/ETW bypass, shellcode encoders, syscall stubs, unhooking)")
	fs.BoolVar(&mlArg, "ml", false, "Enable ML/AI analysis (WAF fingerprinting, payload classification, wordlist generation)")
	fs.BoolVar(&wafMLArg, "waf-ml", false, "Enable Deep Learning WAF bypass (neural network learns to bypass WAFs)")
	fs.BoolVar(&pluginArg, "plugin", false, "Enable plugin system (gRPC/FastAPI hot-reload Python plugins)")
	fs.BoolVar(&pdfArg, "pdf", false, "Generate professional PDF report")
	fs.BoolVar(&iotArg, "iot", false, "Scan for IoT protocols (MQTT, CoAP, AMQP, Bluetooth)")
	fs.BoolVar(&osintArg, "osint", false, "AI-powered OSINT intelligence gathering (no API keys required)")
	fs.BoolVar(&aiArg, "ai", false, "Enable Qaher AI engine (Ollama LLM analysis & exploit generation)")
	fs.BoolVar(&templatesArg, "templates", false, "Enable Qaher Template Engine (YAML-based vulnerability detection)")
	fs.BoolVar(&interactiveArg, "interactive", false, "Interactive Pwn mode: you approve every step")
	fs.BoolVar(&interactiveArg, "i", false, "")
	fs.BoolVar(&pipelineArg, "pipeline", false, "Full AutoPwn Pipeline: target->recon->vuln->exploit->post->report")

	fs.Usage = func() {
		fmt.Print(`Qaher (قاهر) / Alfannan - Advanced Pentesting Framework
Author: Ahmed Ayman Fikry | +20 10 36795229
Team: Al-Wahsh-Lab | Palestine

Usage:
  qaher/alfannan -target <domain> [options]

Core Options:
  -config             Path to config JSON file
  -target, -t         Target domain / URL / IP
  -file, -f           Read targets from file
  -web                Launch Web UI in browser
  -desktop            Launch Desktop App (Chromium app mode)
  -tui                Terminal interactive menu
  -setup-password     Set access password for the tool
  -deep               Enable deep scanning (subdomain + port scan)
  -stealth            Route through Tor
  -threads            Thread count (default 200)
  -timeout            Timeout per request (default 10s)
  -output, -o         Output directory (default: Alfannan_Reports)
  -proxy              Proxy URL (http://host:port or socks5://host:port)
  -wordlist           Path to custom directory fuzzing wordlist
  -shodan             Shodan API key
  -virustotal         VirusTotal API key
  -st                 SecurityTrails API key
  -exploit, -e        Exploit type(s): sqli,lfi,xss (comma separated)
  -password-hash      Password hash required to start the scanner
  -history            Show scan history for target
  -compare            Compare last 2 scans for target
  -audit              Enable forensic audit trail
  -auth-a             Session A auth header/token for IDOR testing
  -auth-b             Session B auth header/token for IDOR testing
  -interactive, -i    Interactive Pwn: you approve every step (requires -lhost)
  -pipeline           Full AutoPwn Pipeline: target→recon→vuln→exploit→post→report
  -pwn                AutoPwn: scan -> exploit -> shell -> dump
  -lhost              Local IP for reverse shell listener (required for -pwn)
  -lport              Local port for reverse shell (default 4444)
  -brute              Enable login brute forcing
  -all                Enable all modules
  -api                API security testing
  -jwt                Advanced JWT attacks
  -oauth              OAuth 2.0/OIDC testing
  -graphql            GraphQL advanced attacks
  -cloud              Cloud metadata testing
  -container          Container security testing
  -bizlogic           Business logic testing
  -banking            Banking security (PCI/SWIFT)
  -enterprise-auth    Enterprise auth (SAML/LDAP/ADFS)
  -ad                 Active Directory exploitation
  -memory             Memory corruption fuzzing
  -log4j              Log4Shell detection
  -ato                Account takeover testing
  -oauth-deep         Deep OAuth testing
  -http2              HTTP/2 attack detection
  -waf-bypass         WAF bypass fuzzing
  -auth-login         Authenticated scanning
  -grpc               gRPC/Protobuf fuzzing
  -cache-poison       Deep cache poisoning
  -second-order       Second-order injection
  -js                 JavaScript/DOM analysis
  -db-exploit         Database exploitation
  -openapi            OpenAPI/Swagger analysis
  -nuclei             Nuclei template engine
  -post-exploit       Post-exploitation
  -mobile             Mobile security analysis
  -cspm               Cloud Security Posture Management
  -cvss               CVSS v3.1 scoring
  -verbose, -v        Verbose output
  -version, -V        Show version
  -silent             Suppress progress output

Examples:
  ./alfannan                         Interactive menu
  ./alfannan --web                   Web UI browser interface
  ./alfannan --desktop               Desktop Application
  ./alfannan -t example.com
  ./alfannan -t example.com -deep -all
  ./alfannan -t example.com -pwn -lhost 10.0.0.1
  ./alfannan -history example.com
`)
	}

	fs.Parse(os.Args[1:])

	fmt.Println("================================================================")
	fmt.Println("Qaher (قاهر) / Alfannan Security Framework | Ahmed Ayman Fikry")
	fmt.Println("Phone: +20 10 36795229")
	fmt.Println("Team: Al-Wahsh-Lab | Palestine")
	fmt.Println("================================================================")
	fmt.Println()

	if threadsArg < 1 {
		return fmt.Errorf("--threads must be at least 1")
	}
	if timeoutArg < 1 {
		return fmt.Errorf("--timeout must be at least 1 second")
	}
	if lportArg < 1 || lportArg > 65535 {
		return fmt.Errorf("--lport must be between 1 and 65535")
	}
	if pwnArg && lhostArg == "" {
		return fmt.Errorf("--pwn requires --lhost")
	}
	if interactiveArg && lhostArg == "" {
		return fmt.Errorf("--interactive requires --lhost")
	}
	if fileArg != "" {
		if _, err := os.Stat(fileArg); os.IsNotExist(err) {
			return fmt.Errorf("target file not found: %s", fileArg)
		}
	}
	if wordlistArg != "" {
		if _, err := os.Stat(wordlistArg); os.IsNotExist(err) {
			return fmt.Errorf("wordlist not found: %s", wordlistArg)
		}
	}
	if configArg != "" {
		if err := core.CFG.LoadFile(configArg); err != nil {
			return fmt.Errorf("config file: %v", err)
		}
	}

	core.CFG.Threads = threadsArg
	core.CFG.Timeout = timeoutArg
	core.CFG.DeepScan = deepArg
	core.CFG.StealthMode = stealthArg
	core.CFG.Verbose = verboseArg
	core.CFG.Silent = silentArg
	core.CFG.BankingScan = bankingArg || pythonArg
	core.CFG.EnterpriseScan = enterpriseArg || pythonArg
	core.CFG.C2.Enabled = c2Arg
	core.CFG.C2.Protocol = "http"
	core.CFG.C2.SleepTime = 30
	core.CFG.C2.JitterMin = 10
	core.CFG.C2.JitterMax = 50
	core.CFG.Evasion.Enabled = evasionArg
	core.CFG.ML.Enabled = mlArg || wafMLArg
	if wafMLArg {
		core.CFG.ML.ClassifyWAF = true
	}
	core.CFG.Plugin.Enabled = pluginArg
	// allow NVD API key via environment variable or CLI flag
	if env := os.Getenv("NVD_API_KEY"); env != "" {
		core.CFG.NvdAPIKey = env
	}
	if nvdKeyArg != "" {
		core.CFG.NvdAPIKey = nvdKeyArg
	}
	core.CFG.OutputDir = outputArg
	if shodanArg != "" {
		core.CFG.ShodanKey = shodanArg
	}
	if vtArg != "" {
		core.CFG.VirusTotalKey = vtArg
	}
	if passwordHashArg != "" {
		core.CFG.PasswordHash = passwordHashArg
	}
	if proxyArg != "" {
		core.CFG.Proxy = proxyArg
	}
	if wordlistArg != "" {
		core.CFG.WordlistPath = wordlistArg
	}
	if core.CFG.Proxy != "" {
		if err := configureProxy(core.CFG.Proxy); err != nil {
			return err
		}
		fmt.Printf("  [\033[36m+\033[0m] Proxy: %s\n", core.CFG.Proxy)
	}

	if aiArg {
		fmt.Print("\n  [Qaher] Initializing AI Engine...\n")
		core.GlobalAI.Enable()
	}

	if templatesArg {
		fmt.Print("  [Qaher] Loading template engine...\n")
		tplDir := "templates"
		if err := core.GlobalTemplateEngine.LoadDirectory(tplDir); err != nil {
			fmt.Printf("  [Qaher] Warning: no templates directory found, creating one...\n")
		} else {
			stats := core.GlobalTemplateEngine.CountBySeverity()
			total := 0
			for _, c := range stats {
				total += c
			}
			fmt.Printf("  [Qaher] Loaded %d templates\n", total)
		}
	}

	if guiArg {
		core.WebUIScanFn = WebUIScan
		core.RunGUI(core.CFG)
		return nil
	}

	if versionArg {
		fmt.Printf("Qaher (قاهر) / Alfannan v%s\n", core.Version)
		return nil
	}

	if core.CFG.PasswordHash != "" {
		if err := requirePassword(core.CFG.PasswordHash); err != nil {
			return err
		}
	}

	if err := core.CFG.EnsureOutputDir(); err != nil {
		return fmt.Errorf("output dir: %v", err)
	}

	db, err := database.New(core.CFG.OutputDir)
	if err != nil {
		return fmt.Errorf("database: %v", err)
	}
	defer db.Close()

	if vulndbArg || vulndbSearchArg != "" {
		vdb, err := database.NewVulnDB(core.CFG.OutputDir)
		if err != nil {
			return fmt.Errorf("vulndb: %v", err)
		}
		defer vdb.Close()
		count, _ := vdb.Count()
		if count == 0 {
			fmt.Print("  [\033[36m+\033[0m] Seeding vulnerability database...\n")
			if err := database.SeedCVEs(vdb); err != nil {
				return fmt.Errorf("seed vulndb: %v", err)
			}
		}

		if vulndbSearchArg != "" {
			results, err := vdb.SearchCVE(vulndbSearchArg)
			if err != nil {
				return fmt.Errorf("search vulndb: %v", err)
			}
			if len(results) == 0 {
				fmt.Printf("  [\033[33m!\033[0m] No CVEs found for: %s\n", vulndbSearchArg)
				return nil
			}
			fmt.Printf("\n  [\033[36m✓\033[0m] Found %d CVEs matching \"%s\":\n\n", len(results), vulndbSearchArg)
			for _, cve := range results {
				fmt.Println(cve.Display())
				fmt.Println(strings.Repeat("-", 60))
			}
		} else {
			cves, err := vdb.GetTopCVEs(10)
			if err != nil {
				return fmt.Errorf("top CVEs: %v", err)
			}
			fmt.Printf("\n  [\033[36m✓\033[0m] Top %d CVEs by CVSS Score:\n\n", len(cves))
			for _, cve := range cves {
				fmt.Println(cve.Display())
				fmt.Println(strings.Repeat("-", 60))
			}
		}
		return nil
	}

	if historyArg != "" {
		return showHistory(db, historyArg)
	}
	if compareArg != "" {
		return showComparison(db, compareArg)
	}

	targets := []string{}
	if targetArg != "" {
		targets = append(targets, targetArg)
	}
	if fileArg != "" {
		data, err := os.ReadFile(fileArg)
		if err != nil {
			return fmt.Errorf("read file: %v", err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, "#") {
				targets = append(targets, line)
			}
		}
	}

	if len(targets) == 0 {
		fs.Usage()
		return nil
	}

	if allArg {
		apiArg = true
		jwtArg = true
		oauthArg = true
		graphqlArg = true
		cloudArg = true
		containerArg = true
		bizlogicArg = true
		bankingArg = true
		enterpriseArg = true
		pythonArg = true
		enterpriseAuthArg = true
		adArg = true
		memoryArg = true
		log4jArg = true
		atoArg = true
		oauthDeepArg = true
		http2Arg = true
		wafBypassArg = true
		authLoginArg = true
		grpcArg = true
		cachePoisonDeepArg = true
		secondOrderArg = true
		jsArg = true
		dbExploitArg = true
		openapiArg = true
		cvssArg = true
		postExploitArg = true
		nucleiArg = true
		mobileArg = true
		cspmArg = true
		c2Arg = true
		evasionArg = true
		mlArg = true
		wafMLArg = true
		pluginArg = true
	}

	startTime := time.Now()

	if auditArg {
		scanner.EnableAudit(core.CFG.OutputDir)
		fmt.Printf("  [\033[36m+\033[0m] Audit trail enabled\n")
	}

	if deepArg || stealthArg {
		core.CFG.Throttle = core.NewAdaptiveThrottle(1000)
		fmt.Printf("  [\033[36m+\033[0m] Adaptive throttling enabled\n")
	}

	if deepArg {
		if oob, err := core.InitOOB(); err == nil {
			fmt.Printf("  [\033[36m+\033[0m] OOB detection server on port %d\n", oob.Port())
		}
	}

	if pipelineArg {
		for _, target := range targets {
			pwnTarget := target
			if !strings.HasPrefix(pwnTarget, "http://") && !strings.HasPrefix(pwnTarget, "https://") {
				pwnTarget = "https://" + pwnTarget
			}
			p := pipeline.New(pwnTarget, lhostArg, lportArg, interactiveArg)
			p.Config.Verbose = verboseArg
			p.Run()
		}
		return nil
	}

	if interactiveArg {
		for _, target := range targets {
			pwnTarget := target
			if !strings.HasPrefix(pwnTarget, "http://") && !strings.HasPrefix(pwnTarget, "https://") {
				pwnTarget = "https://" + pwnTarget
			}
			listener, err := core.StartShellListener(lportArg)
			if err == nil {
				fmt.Printf("  [\033[36m+\033[0m] Shell listener on port %d\n", listener.Port())
			}
			_ = listener
			exploit.InteractivePwn(pwnTarget, lhostArg, lportArg)
		}
		return nil
	}

	if pwnArg {
		for _, target := range targets {
			pwnTarget := target
			if !strings.HasPrefix(pwnTarget, "http://") && !strings.HasPrefix(pwnTarget, "https://") {
				pwnTarget = "https://" + pwnTarget
			}
			fmt.Printf("\n  [\033[91m⚡\033[0m] AutoPwn: \033[96m%s\033[0m\n\n", pwnTarget)
			if lhostArg != "" {
				listener, err := core.StartShellListener(lportArg)
				if err == nil {
					fmt.Printf("  [\033[36m+\033[0m] Shell listener on port %d\n", listener.Port())
				}
			}
			session := exploit.AutoPwn(pwnTarget, lhostArg, lportArg)
			fmt.Print(session.Summary())

			if session.WebShell != nil {
				fmt.Printf("\n  [\033[92m▶\033[0m] WebShell deployed! Launching interactive shell...\n")
				time.Sleep(300 * time.Millisecond)
				session.WebShell.Interactive()
			} else if session.Stage == exploit.StageShell || session.Stage == exploit.StageDump {
				fmt.Printf("\n  [\033[92m▶\033[0m] Shell obtained! Launching interactive terminal...\n")
				time.Sleep(300 * time.Millisecond)
				if core.GlobalShell != nil && core.GlobalShell.SessionsCount() > 0 {
					core.GlobalShell.Interactive()
				}
			} else {
				shellCount := 0
				if core.GlobalShell != nil {
					shellCount = core.GlobalShell.SessionsCount()
				}
				if shellCount > 0 {
					fmt.Printf("\n  [\033[92m▶\033[0m] Reverse shell connected! Launching...\n")
					core.GlobalShell.Interactive()
				} else {
					fmt.Printf("\n  [\033[93m!\033[0m] No shell was obtained. Target may be protected by Cloudflare/WAF.\n")
					fmt.Printf("  [\033[93m!\033[0m] Try using --st (SecurityTrails API key) for better origin discovery.\n")
				}
			}
		}
		return nil
	}

	if osintArg {
		for _, target := range targets {
			result := scanner.PerformAIOSINT(target)
			if result != nil {
				fmt.Print(result.Summary)
				riskColor := "32"
				if result.RiskScore >= 60 {
					riskColor = "31"
				} else if result.RiskScore >= 40 {
					riskColor = "33"
				} else if result.RiskScore >= 20 {
					riskColor = "36"
				}
				fmt.Printf("  Risk Score: \033[%sm%d/100\033[0m\n", riskColor, result.RiskScore)
			}
		}
		return nil
	}

	for _, target := range targets {
		if err := scanTarget(target, db, startTime); err != nil {
			fmt.Fprintf(os.Stderr, "  Error scanning %s: %v\n", target, err)
		}
	}

	if deepArg {
		if oob := core.GetOOB(); oob != nil {
			oob.Close()
		}
	}

	if auditArg {
		auditPath := scanner.FlushAudit()
		if auditPath != "" {
			fmt.Printf("  [\033[36m+\033[0m] Audit trail saved: %s\n", auditPath)
		}
	}

	fmt.Printf("\n  [\033[36m✓\033[0m] All scans complete in %s\n", time.Since(startTime).Round(time.Second))
	return nil
}

func requirePassword(hash string) error {
	fmt.Print("Password: ")
	password, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()
	if err != nil {
		return fmt.Errorf("password prompt: %v", err)
	}

	if err := core.VerifyPassword(hash, password); err != nil {
		return fmt.Errorf("Access Denied: Unauthorized")
	}

	return nil
}

func configureProxy(proxyAddr string) error {
	proxyURL, err := url.Parse(proxyAddr)
	if err != nil {
		return fmt.Errorf("invalid proxy URL: %v", err)
	}

	transport, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return fmt.Errorf("default transport is not *http.Transport")
	}
	transport = transport.Clone()

	switch proxyURL.Scheme {
	case "http", "https":
		transport.Proxy = http.ProxyURL(proxyURL)
	case "socks5", "socks5h":
		var auth *proxy.Auth
		if proxyURL.User != nil {
			auth = &proxy.Auth{
				User: proxyURL.User.Username(),
			}
			if pass, ok := proxyURL.User.Password(); ok {
				auth.Password = pass
			}
		}

		dialer, err := proxy.SOCKS5("tcp", proxyURL.Host, auth, proxy.Direct)
		if err != nil {
			return fmt.Errorf("failed to configure socks5 proxy: %v", err)
		}

		transport.Proxy = nil
		transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.Dial(network, addr)
		}
	default:
		return fmt.Errorf("unsupported proxy scheme %q, use http:// or socks5://", proxyURL.Scheme)
	}

	http.DefaultTransport = transport
	return nil
}

// Helper functions moved to output.go
