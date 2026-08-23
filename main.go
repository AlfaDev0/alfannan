package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"syscall"

	"alfannan/cmd"
	"alfannan/core"
	_ "alfannan/plugins"
	"alfannan/report"
	"golang.org/x/term"
)

func showWelcome() {
	fmt.Print(core.Reset)
	PrintBanner(core.Version)

	fmt.Printf("  %sGo: %s%s | %sCPUs: %d%s\n\n",
		core.BrightBlack, runtime.Version(), core.Reset,
		core.BrightBlack, runtime.NumCPU(), core.Reset)

	fmt.Printf("  %sUsage:%s\n\n", core.Bold+core.White+core.Underline, core.Reset)

	fmt.Printf("    %sQaher/Alfannan%s                    %sInteractive menu (TUI)%s\n",
		core.RedTeam["gold"], core.Reset,
		core.BrightBlack, core.Reset)
	fmt.Printf("    %sQaher/Alfannan%s %s--desktop%s               %sLaunch Desktop App%s\n",
		core.RedTeam["gold"], core.Reset,
		core.Cyan, core.Reset,
		core.BrightBlack, core.Reset)
	fmt.Printf("    %sQaher/Alfannan%s %s--web%s                   %sLaunch Web UI (browser)%s\n",
		core.RedTeam["gold"], core.Reset,
		core.Cyan, core.Reset,
		core.BrightBlack, core.Reset)
	fmt.Printf("    %sQaher/Alfannan%s %s--tui%s                   %sTerminal menu mode%s\n",
		core.RedTeam["gold"], core.Reset,
		core.Cyan, core.Reset,
		core.BrightBlack, core.Reset)
	fmt.Printf("    %sQaher/Alfannan%s %s--target%s %sURL%s        %sBasic scan%s\n",
		core.RedTeam["gold"], core.Reset,
		core.Cyan, core.Reset,
		core.Green, core.Reset,
		core.BrightBlack, core.Reset)
	fmt.Printf("    %sQaher/Alfannan%s %s--target%s %sURL%s %s--deep --all%s  %sFull scan%s\n",
		core.RedTeam["gold"], core.Reset,
		core.Cyan, core.Reset,
		core.Green, core.Reset,
		core.RedTeam["crimson"], core.Reset,
		core.BrightBlack, core.Reset)
	fmt.Printf("    %sQaher/Alfannan%s %s--target%s %sURL%s %s--pwn --lhost%s %sIP%s %sAutoPwn%s\n",
		core.RedTeam["gold"], core.Reset,
		core.Cyan, core.Reset,
		core.Green, core.Reset,
		core.RedTeam["blood"], core.Reset,
		core.Green, core.Reset,
		core.BrightBlack, core.Reset)
	fmt.Printf("    %sQaher/Alfannan%s %s--terminal%s %s[target]%s      %sComputer terminal interface%s\n",
		core.RedTeam["gold"], core.Reset,
		core.Cyan, core.Reset,
		core.Green, core.Reset,
		core.BrightBlack, core.Reset)
	fmt.Printf("    %sQaher/Alfannan%s %s--setup-password%s          %sSet access password%s\n",
		core.RedTeam["gold"], core.Reset,
		core.RedTeam["crimson"], core.Reset,
		core.BrightBlack, core.Reset)
	fmt.Printf("    %sQaher/Alfannan%s %s--help%s                    %sShow all options%s\n\n",
		core.RedTeam["gold"], core.Reset,
		core.Cyan, core.Reset,
		core.BrightBlack, core.Reset)

	fmt.Printf("  %sExamples:%s\n\n", core.Bold+core.White, core.Reset)

	fmt.Printf("    %s# Interactive menu%s\n", core.BrightBlack, core.Reset)
	fmt.Printf("    ./alfannan\n\n")
	fmt.Printf("    %s# Web UI in browser%s\n", core.BrightBlack, core.Reset)
	fmt.Printf("    ./alfannan --web\n\n")
	fmt.Printf("    %s# Desktop App%s\n", core.BrightBlack, core.Reset)
	fmt.Printf("    ./alfannan --desktop\n\n")
	fmt.Printf("    %s# Full scan with all modules%s\n", core.BrightBlack, core.Reset)
	fmt.Printf("    ./alfannan -t https://example.com -deep -all\n\n")
	fmt.Printf("    %s# Auto exploitation pipeline%s\n", core.BrightBlack, core.Reset)
	fmt.Printf("    ./alfannan -t http://target.com -pwn -lhost 10.0.0.1\n\n")
	fmt.Printf("    %s# Multi-target from file%s\n", core.BrightBlack, core.Reset)
	fmt.Printf("    ./alfannan -f targets.txt --deep\n\n")

	fmt.Printf("  %sModules:%s  --all, --api, --jwt, --oauth, --graphql, --cloud,\n",
		core.Bold+core.White, core.Reset)
	fmt.Printf("    --container, --ad, --log4j, --ato, --http2, --waf-bypass,\n")
	fmt.Printf("    --grpc, --banking, --bizlogic, --memory, --db-exploit\n\n")

	fmt.Printf("  %sAuthor:%s %sAhmed Ayman Fikry%s | %s+20 10 36795229%s\n",
		core.Bold+core.White, core.Reset,
		core.RedTeam["gold"], core.Reset,
		core.Cyan, core.Reset)
	fmt.Printf("  %sTeam:%s  %sAl-Wahsh-Lab | Palestine%s\n\n",
		core.Bold+core.White, core.Reset,
		core.RedTeam["blood"], core.Reset)
	fmt.Printf("  %sPhone:%s %s+20 10 36795229%s\n\n",
		core.Bold+core.White, core.Reset,
		core.Cyan, core.Reset)
}

func setupPassword() {
	fmt.Print("\n  " + core.RedTeam["crimson"] + "◆" + core.Reset + " ")
	fmt.Print(core.Bold + "Qaher (قاهر) / Alfannan Password Setup" + core.Reset + "\n\n")

	fmt.Print("  " + core.BrightBlack + "Enter new password: " + core.Reset)
	pwd1, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()
	if err != nil {
		fmt.Fprintf(os.Stderr, "  %sError reading password: %v%s\n", core.Red, err, core.Reset)
		os.Exit(1)
	}

	fmt.Print("  " + core.BrightBlack + "Confirm new password: " + core.Reset)
	pwd2, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()
	if err != nil {
		fmt.Fprintf(os.Stderr, "  %sError reading password: %v%s\n", core.Red, err, core.Reset)
		os.Exit(1)
	}

	if string(pwd1) != string(pwd2) {
		fmt.Fprintf(os.Stderr, "  %s✗ Passwords do not match%s\n", core.Red, core.Reset)
		os.Exit(1)
	}

	if len(pwd1) < 4 {
		fmt.Fprintf(os.Stderr, "  %s✗ Password must be at least 4 characters%s\n", core.Red, core.Reset)
		os.Exit(1)
	}

	hash, err := core.HashPassword(pwd1)
	if err != nil {
		fmt.Fprintf(os.Stderr, "  %s✗ Failed to hash password: %v%s\n", core.Red, err, core.Reset)
		os.Exit(1)
	}

	cfg := core.Config{}
	configPath := "config.json"
	if data, err := os.ReadFile(configPath); err == nil {
		json.Unmarshal(data, &cfg)
	}

	cfg.PasswordHash = hash
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "  %s✗ Failed to serialize config: %v%s\n", core.Red, err, core.Reset)
		os.Exit(1)
	}

	if err := os.WriteFile(configPath, data, 0644); err != nil {
		fmt.Fprintf(os.Stderr, "  %s✗ Failed to write config: %v%s\n", core.Red, err, core.Reset)
		os.Exit(1)
	}

	fmt.Printf("\n  %s✓ Password set successfully!%s\n", core.Green, core.Reset)
	fmt.Printf("  %sStored in: %s%s%s\n\n", core.BrightBlack, core.Cyan, configPath, core.Reset)
}

func isFirstRun() bool {
	configPath := "config.json"
	if _, err := os.Stat(configPath); os.IsNotExist(err) {
		return true
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		return true
	}
	cfg := core.Config{}
	if err := json.Unmarshal(data, &cfg); err != nil {
		return true
	}
	return cfg.PasswordHash == ""
}

func requireStartupPassword() bool {
	if isFirstRun() {
		fmt.Print("\n  " + core.RedTeam["gold"] + "◆" + core.Reset + " ")
		fmt.Print(core.Bold + "First Run Setup" + core.Reset + "\n\n")
		fmt.Print("  " + core.BrightBlack + "No password configured." + core.Reset + "\n")
		fmt.Print("  " + core.BrightBlack + "Set up an access password to secure Qaher/Alfannan." + core.Reset + "\n\n")
		setupPassword()
		return true
	}

	fmt.Print("\n  " + core.RedTeam["blood"] + "◆" + core.Reset + " ")
	fmt.Print(core.Bold + "Qaher/Alfannan " + core.RedTeam["crimson"] + "SECURE" + core.Reset + "\n")
	fmt.Print("  " + core.BrightBlack + strings.Repeat("─", 40) + core.Reset + "\n")
	fmt.Print("  " + core.BrightBlack + "Enter access password: " + core.Reset)
	password, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Println()
	if err != nil || len(password) == 0 {
		fmt.Fprintf(os.Stderr, "\n  %s✗ Access Denied%s\n", core.Red, core.Reset)
		os.Exit(1)
	}

	data, _ := os.ReadFile("config.json")
	cfg := core.Config{}
	json.Unmarshal(data, &cfg)

	if err := core.VerifyPassword(cfg.PasswordHash, password); err != nil {
		fmt.Fprintf(os.Stderr, "\n  %s✗ ACCESS DENIED - Unauthorized%s\n", core.Red, core.Reset)
		fmt.Print("  " + core.RedTeam["dark_blood"] + "This incident will be reported." + core.Reset + "\n\n")
		os.Exit(1)
	}

	fmt.Println()
	return true
}

func main() {
	runtime.GOMAXPROCS(runtime.NumCPU())

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		fmt.Printf("\n\n  %sInterrupted by user. Cleaning up...%s\n", core.Yellow, core.Reset)
		os.Exit(130)
	}()

	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "--help", "-h", "--version", "-V":
			PrintBanner(core.Version)
			if os.Args[1] == "--version" || os.Args[1] == "-V" {
				fmt.Printf("  %sQaher (قاهر) v%s | Go: %s | CPUs: %d%s\n",
					core.Cyan, core.Version, runtime.Version(), runtime.NumCPU(), core.Reset)
				os.Exit(0)
			}
			cmd.Execute()
			os.Exit(0)
		case "--setup-password":
			setupPassword()
			os.Exit(0)
		case "--enterprise", "-E":
			requireStartupPassword()
			PrintBanner(core.Version)
			fmt.Printf("  %sStarting Enterprise Security Platform...%s\n", core.Cyan, core.Reset)
			fmt.Printf("  %sDashboard: %shttp://localhost:8080%s\n\n", core.Cyan, core.Green, core.Reset)
			if err := core.StartEnterpriseServer(":8080"); err != nil {
				fmt.Fprintf(os.Stderr, "  %sEnterprise server error: %v%s\n", core.Red, err, core.Reset)
				os.Exit(1)
			}
			return
		case "--migrate-db":
			fmt.Print("  " + core.BrightBlack + "Running database migrations... " + core.Reset)
			if err := core.RunDatabaseMigrations(); err != nil {
				fmt.Fprintf(os.Stderr, "%sFAILED: %v%s\n", core.Red, err, core.Reset)
				os.Exit(1)
			}
			fmt.Printf("%sOK%s\n", core.Green, core.Reset)
			return
		case "--web", "--desktop":
			requireStartupPassword()
			PrintBanner(core.Version)
			port := 8080
			fmt.Printf("  %sStarting Web UI on port %d...%s\n", core.Cyan, port, core.Reset)

			if os.Args[1] == "--desktop" {
				fmt.Printf("  %sOpening desktop application...%s\n", core.Cyan, core.Reset)
			} else {
				fmt.Printf("  %sOpen browser at %shttp://localhost:%d%s\n\n", core.Cyan, core.Green, port, core.Reset)
			}

			core.WebUIScanFn = cmd.WebUIScan
			ui := core.NewWebUI(port)

			if os.Args[1] == "--desktop" {
				go func() {
					browsers := []string{
						"chromium", "chromium-browser", "google-chrome",
						"firefox", "mozilla",
					}
					url := fmt.Sprintf("http://localhost:%d", port)
					launched := false
					for _, b := range browsers {
						bpath, err := exec.LookPath(b)
						if err == nil {
							args := []string{url}
							if b == "chromium" || b == "chromium-browser" || b == "google-chrome" {
								args = []string{"--app=" + url, "--no-first-run", "--no-default-browser-check"}
							}
							cmd := exec.Command(bpath, args...)
							if err := cmd.Start(); err == nil {
								launched = true
								fmt.Printf("  %sLaunched %s in app mode%s\n", core.Green, b, core.Reset)
								break
							}
						}
					}
					if !launched {
						fmt.Printf("  %sOpen browser at %shttp://localhost:%d%s\n\n", core.Cyan, core.Green, port, core.Reset)
					}
				}()
			}

			if err := ui.Start(); err != nil {
				fmt.Fprintf(os.Stderr, "  %sWeb UI error: %v%s\n", core.Red, err, core.Reset)
				os.Exit(1)
			}
			return
		case "--terminal", "-term":
			requireStartupPassword()
			target := "localhost"
			if len(os.Args) > 2 && !strings.HasPrefix(os.Args[2], "-") {
				target = os.Args[2]
			}
			cs := core.NewComputerScreen(target)
			cs.Interactive()
			return
		case "--vulndb":
			PrintBanner(core.Version)
			core.PrintBankingVulnDBStats()
			return
		case "--diff":
			if len(os.Args) < 4 {
				fmt.Println("  Usage: ./alfannan --diff <old.json> <new.json>")
				return
			}
			PrintBanner(core.Version)
			dr, err := report.GenerateDiffReport(os.Args[2], os.Args[3], ".")
			if err != nil {
				fmt.Printf("  Error: %v\n", err)
				os.Exit(1)
			}
			fmt.Print(dr.Summary())
			return
		case "--sign":
			if len(os.Args) < 3 {
				fmt.Println("  Usage: ./alfannan --sign <file.json> [--key-id <id>]")
				return
			}
			keyID := "default"
			for i, a := range os.Args {
				if a == "--key-id" && i+1 < len(os.Args) {
					keyID = os.Args[i+1]
				}
			}
			secret, _ := report.GenerateSignatureKey(keyID)
			sr, err := report.LoadSignedReport(os.Args[2])
			if err != nil {
				fmt.Printf("  Error: %v\n", err)
				os.Exit(1)
			}
			if err := sr.VerifyIntegrity(secret); err != nil {
				fmt.Printf("  Signature INVALID: %v\n", err)
			} else {
				fmt.Printf("  Signature VALID\n")
				fmt.Print(sr.SignerInfo())
			}
			return
		case "--siem":
			if len(os.Args) < 5 {
				fmt.Println("  Usage: ./alfannan --siem <format> <scan.json> <output-dir>")
				return
			}
			PrintBanner(core.Version)
			sr, err := report.LoadScanResult(os.Args[3])
			if err != nil {
				fmt.Printf("  Error: %v\n", err)
				os.Exit(1)
			}
			format := core.SIEMType(os.Args[2])
			outputDir := os.Args[4]
			exporter := core.NewSIEMExporter(outputDir, format)
			for _, v := range sr.Vulns {
				exporter.AddVulnerability(sr.Target, sr.Target, v.Port, v.Severity, v.Type, v.Detail, v.Mitigation, "")
			}
			path, err := exporter.Export()
			if err != nil {
				fmt.Printf("  Error: %v\n", err)
				os.Exit(1)
			}
			fmt.Printf("  SIEM export saved to: %s\n", path)
			return
		}
	}

	core.LoadOrInitProfile()

	requireStartupPassword()

	if len(os.Args) <= 1 || os.Args[1] == "" || os.Args[1] == "--wizard" {
		core.RunWizard()
		return
	}

	if os.Args[1] == "--guide" {
		tui := core.NewTUIWithLang("ar")
		for {
			action := tui.Run()
			if action == nil || action.Action == "exit" {
				break
			}
			switch action.Action {
			case "scan":
				os.Args = []string{"", "--target", action.Target}
				if action.Mode == "full" || action.Mode == "deep" {
					os.Args = append(os.Args, "--deep", "--all")
				}
				if action.Mode == "pwn" {
					os.Args = append(os.Args, "--pwn", "--lhost", action.LHOST, "--lport", fmt.Sprintf("%d", action.LPORT))
				}
				PrintBanner(core.Version)
				cmd.Execute()
			case "history":
				os.Args = []string{"", "--history", action.Target}
				cmd.Execute()
			case "webui":
				os.Args = []string{"", "--web"}
				main()
				return
			}
		}
		return
	}

	switch os.Args[1] {
	case "--tui":
		tuiLang := "en"
		for i, a := range os.Args {
			if a == "--lang" && i+1 < len(os.Args) {
				tuiLang = os.Args[i+1]
			}
		}
		tui := core.NewTUIWithLang(tuiLang)
		for {
			action := tui.Run()
			if action == nil || action.Action == "exit" {
				break
			}
			switch action.Action {
			case "scan":
				os.Args = []string{"", "--target", action.Target}
				if action.Mode == "full" || action.Mode == "deep" {
					os.Args = append(os.Args, "--deep", "--all")
				}
				if action.Mode == "pwn" {
					os.Args = append(os.Args, "--pwn", "--lhost", action.LHOST, "--lport", fmt.Sprintf("%d", action.LPORT))
				}
				PrintBanner(core.Version)
				cmd.Execute()
			case "history":
				os.Args = []string{"", "--history", action.Target}
				cmd.Execute()
			case "webui":
				os.Args = []string{"", "--web"}
				main()
				return
			}
		}

	default:
		PrintBanner(core.Version)
		fmt.Printf("  %sQaher (قاهر) v%s | Go: %s | CPUs: %d%s\n",
			core.Cyan, core.Version, runtime.Version(), runtime.NumCPU(), core.Reset)

		if err := cmd.Execute(); err != nil {
			if err.Error() == "Access Denied: Unauthorized" {
				fmt.Fprintln(os.Stderr, err)
			} else if strings.Contains(err.Error(), "Access Denied") {
				fmt.Fprintf(os.Stderr, "  %s✗ %s%s\n", core.Red, err, core.Reset)
			} else {
				fmt.Fprintf(os.Stderr, "  %sError: %v%s\n", core.Red, err, core.Reset)
			}
			os.Exit(1)
		}
	}
}
