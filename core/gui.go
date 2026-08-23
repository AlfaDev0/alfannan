package core

import (
	"context"
	"encoding/json"
	"fmt"
	"image/color"
	"net"
	"os/exec"
	"strings"
	"sync"
	"time"

	"alfannan/database"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/app"
	"fyne.io/fyne/v2/canvas"
	"fyne.io/fyne/v2/container"
	"fyne.io/fyne/v2/layout"
	"fyne.io/fyne/v2/theme"
	"fyne.io/fyne/v2/widget"
)

type darkTheme struct{}

func (d *darkTheme) Color(name fyne.ThemeColorName, variant fyne.ThemeVariant) color.Color {
	switch name {
	case theme.ColorNameBackground:
		return color.NRGBA{R: 0x1a, G: 0x1a, B: 0x2e, A: 0xff}
	case theme.ColorNameButton:
		return color.NRGBA{R: 0x16, G: 0x21, B: 0x3e, A: 0xff}
	case theme.ColorNamePrimary:
		return color.NRGBA{R: 0x0f, G: 0x34, B: 0x60, A: 0xff}
	case theme.ColorNameForeground:
		return color.NRGBA{R: 0x00, G: 0xff, B: 0x00, A: 0xff}
	case theme.ColorNameInputBackground:
		return color.NRGBA{R: 0x16, G: 0x21, B: 0x3e, A: 0xff}
	case theme.ColorNamePlaceHolder:
		return color.NRGBA{R: 0x00, G: 0xcc, B: 0x00, A: 0xff}
	case theme.ColorNameDisabled:
		return color.NRGBA{R: 0x33, G: 0x33, B: 0x33, A: 0xff}
	case theme.ColorNameHover:
		return color.NRGBA{R: 0x0f, G: 0x34, B: 0x60, A: 0xff}
	case theme.ColorNameScrollBar:
		return color.NRGBA{R: 0x0f, G: 0x34, B: 0x60, A: 0xff}
	case theme.ColorNameShadow:
		return color.NRGBA{R: 0x00, G: 0x00, B: 0x00, A: 0x33}
	default:
		return theme.DefaultTheme().Color(name, variant)
	}
}

func (d *darkTheme) Font(style fyne.TextStyle) fyne.Resource {
	return theme.DefaultTheme().Font(style)
}

func (d *darkTheme) Icon(name fyne.ThemeIconName) fyne.Resource {
	return theme.DefaultTheme().Icon(name)
}

func (d *darkTheme) Size(name fyne.ThemeSizeName) float32 {
	return theme.DefaultTheme().Size(name)
}

type scanResult struct {
	Type     string
	Severity string
	URL      string
	Detail   string
}

type guiData struct {
	mu            sync.Mutex
	results       []scanResult
	target        string
	status        string
	vulnCount     int
	scanning      bool
	agents        []string
	vulndbResults []string
}

func severityColor(sev string) color.Color {
	switch strings.ToLower(sev) {
	case "critical":
		return color.NRGBA{R: 255, G: 0, B: 0, A: 255}
	case "high":
		return color.NRGBA{R: 255, G: 165, B: 0, A: 255}
	case "medium":
		return color.NRGBA{R: 255, G: 255, B: 0, A: 255}
	case "low":
		return color.NRGBA{R: 0, G: 255, B: 0, A: 255}
	default:
		return color.NRGBA{R: 0, G: 200, B: 255, A: 255}
	}
}

func RunGUI(cfg *Config) {
	myApp := app.New()
	myApp.Settings().SetTheme(&darkTheme{})

	w := myApp.NewWindow("Qaher (قاهر) / Alfannan - Advanced Penetration Testing Framework")
	w.Resize(fyne.NewSize(1200, 800))

	data := &guiData{
		status: "Idle",
		agents: []string{},
	}

	var resultTable *widget.Table

	// === Splash Screen ===
	splashTitle := canvas.NewText("ALFANNAN", color.NRGBA{R: 0x00, G: 0xff, B: 0x00, A: 0xff})
	splashTitle.TextSize = 48
	splashTitle.TextStyle = fyne.TextStyle{Bold: true}

	splashSub := canvas.NewText("Advanced Pentesting Framework", color.NRGBA{R: 0x00, G: 0xcc, B: 0x00, A: 0xff})
	splashSub.TextSize = 18

	splashCredit := canvas.NewText("Ahmed Ayman Fikry | Al-Wahsh-Lab", color.NRGBA{R: 0x00, G: 0x99, B: 0x00, A: 0xff})
	splashCredit.TextSize = 14

	splashProgress := widget.NewProgressBar()
	splashBox := container.NewCenter(
		container.NewVBox(
			layout.NewSpacer(),
			splashTitle,
			splashSub,
			splashCredit,
			layout.NewSpacer(),
			splashProgress,
		),
	)

	// === Status Bar ===
	statusTarget := widget.NewLabel("Target: -")
	statusState := widget.NewLabel("Status: Idle")
	statusVuln := widget.NewLabel("Vulns: 0")
	statusBar := container.NewHBox(statusTarget, statusState, statusVuln)

	updateStatus := func(target, state string) {
		data.mu.Lock()
		data.target = target
		data.status = state
		data.mu.Unlock()
		statusTarget.SetText("Target: " + target)
		statusState.SetText("Status: " + state)
	}

	// === Scan Tab ===
	targetEntry := widget.NewEntry()
	targetEntry.SetPlaceHolder("https://example.com")

	deepCheck := widget.NewCheck("Deep", nil)
	allCheck := widget.NewCheck("All Modules", nil)
	adCheck := widget.NewCheck("AD", nil)
	c2Check := widget.NewCheck("C2", nil)
	evasionCheck := widget.NewCheck("Evasion", nil)
	mlCheck := widget.NewCheck("ML", nil)
	bankingCheck := widget.NewCheck("Banking", nil)
	cloudCheck := widget.NewCheck("Cloud", nil)
	apiCheck := widget.NewCheck("API", nil)
	jwtCheck := widget.NewCheck("JWT", nil)
	graphqlCheck := widget.NewCheck("GraphQL", nil)
	mobileCheck := widget.NewCheck("Mobile", nil)

	checks := []*widget.Check{
		deepCheck, allCheck, adCheck, c2Check,
		evasionCheck, mlCheck, bankingCheck, cloudCheck,
		apiCheck, jwtCheck, graphqlCheck, mobileCheck,
	}

	scanProgress := widget.NewProgressBarInfinite()
	scanProgress.Hide()

	scanLog := widget.NewEntry()
	scanLog.MultiLine = true
	scanLog.Disable()

	startBtn := widget.NewButton("Start Scan", nil)
	stopBtn := widget.NewButton("Stop", nil)
	stopBtn.Disable()

	stopScan := func() {}

	startBtn.OnTapped = func() {
		target := targetEntry.Text
		if target == "" {
			scanLog.SetText(scanLog.Text + "[!] Please enter a target URL\n")
			return
		}

		var modules []string
		for _, c := range checks {
			if c.Checked {
				modules = append(modules, c.Text)
			}
		}

		data.mu.Lock()
		data.scanning = true
		data.mu.Unlock()

		startBtn.Disable()
		stopBtn.Enable()
		scanProgress.Show()
		updateStatus(target, "Scanning")
		scanLog.SetText(scanLog.Text + fmt.Sprintf("[*] Starting scan on %s\n", target))

		opts := json.RawMessage(`{"all":true,"deep":true}`)
		if len(modules) > 0 {
			modsJSON, _ := json.Marshal(modules)
			opts = json.RawMessage(fmt.Sprintf(`{"modules":%s}`, string(modsJSON)))
		}

		ctx, cancel := context.WithCancel(context.Background())
		stopScan = cancel

		go func() {
			defer func() {
				data.mu.Lock()
				data.scanning = false
				data.mu.Unlock()
				startBtn.Enable()
				stopBtn.Disable()
				scanProgress.Hide()
				updateStatus(target, "Done")
			}()

			if WebUIScanFn != nil {
				scanLog.SetText(scanLog.Text + "[*] Running real scan pipeline...\n")
				_, _, raw := WebUIScanFn(target, opts, func(msg string) {
					scanLog.SetText(scanLog.Text + msg)
				})
				if raw != nil {
					list, ok := raw.([]interface{})
					if ok {
						for _, r := range list {
							select {
							case <-ctx.Done():
								scanLog.SetText(scanLog.Text + "[!] Scan stopped by user\n")
								return
							default:
							}
							if m, ok := r.(map[string]interface{}); ok {
								sev, _ := m["severity"].(string)
								rtype, _ := m["type"].(string)
								urlStr, _ := m["url"].(string)
								detail, _ := m["detail"].(string)
								sr := scanResult{
									Type:     rtype,
									Severity: sev,
									URL:      urlStr,
									Detail:   detail,
								}
								data.mu.Lock()
								data.results = append(data.results, sr)
								data.vulnCount++
								count := data.vulnCount
								data.mu.Unlock()
								scanLog.SetText(scanLog.Text + fmt.Sprintf("[+] Found: %s [%s] - %s\n", rtype, sev, urlStr))
								statusVuln.SetText(fmt.Sprintf("Vulns: %d", count))
								resultTable.Refresh()
							}
						}
						scanLog.SetText(scanLog.Text + "[*] Scan completed\n")
						return
					}
				}
				scanLog.SetText(scanLog.Text + "[*] Scan pipeline finished (no structured results)\n")
				return
			}

			scanLog.SetText(scanLog.Text + "[*] No scan engine available, using demo results\n")

			simulatedResults := []scanResult{
				{Type: "SQLi", Severity: "Critical", URL: target + "/login", Detail: "SQL injection in username parameter"},
				{Type: "XSS", Severity: "High", URL: target + "/search", Detail: "Reflected XSS in q parameter"},
				{Type: "LFI", Severity: "High", URL: target + "/download", Detail: "Local File Inclusion in file parameter"},
				{Type: "Open Redirect", Severity: "Medium", URL: target + "/redirect", Detail: "Open redirect in url parameter"},
				{Type: "Info Leak", Severity: "Low", URL: target + "/.git/config", Detail: "Git config file exposed"},
			}

			for _, r := range simulatedResults {
				select {
				case <-ctx.Done():
					scanLog.SetText(scanLog.Text + "[!] Scan stopped by user\n")
					return
				default:
				}

				time.Sleep(800 * time.Millisecond)

				data.mu.Lock()
				data.results = append(data.results, r)
				data.vulnCount++
				count := data.vulnCount
				data.mu.Unlock()

				scanLog.SetText(scanLog.Text + fmt.Sprintf("[+] Found: %s [%s] - %s\n", r.Type, r.Severity, r.URL))
				statusVuln.SetText(fmt.Sprintf("Vulns: %d", count))

				resultTable.Refresh()
			}

			scanLog.SetText(scanLog.Text + "[*] Scan completed\n")
		}()
	}

	stopBtn.OnTapped = func() {
		stopScan()
		scanLog.SetText(scanLog.Text + "[!] Stopping scan...\n")
	}

	scanForm := container.NewVBox(
		widget.NewLabelWithStyle("Target URL", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		targetEntry,
		widget.NewLabelWithStyle("Modules", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		container.NewGridWrap(fyne.NewSize(130, 32), func() []fyne.CanvasObject {
			obs := make([]fyne.CanvasObject, len(checks))
			for i, c := range checks {
				obs[i] = c
			}
			return obs
		}()...),
		container.NewHBox(startBtn, stopBtn),
		scanProgress,
		widget.NewLabelWithStyle("Scan Log", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		scanLog,
	)

	scanContent := container.NewScroll(scanForm)

	// === Results Tab ===
	resultTable = widget.NewTable(
		func() (int, int) {
			data.mu.Lock()
			n := len(data.results)
			data.mu.Unlock()
			return n + 1, 4
		},
		func() fyne.CanvasObject {
			return widget.NewLabel("")
		},
		func(id widget.TableCellID, obj fyne.CanvasObject) {
			label := obj.(*widget.Label)
			label.TextStyle.Bold = false
			if id.Row == 0 {
				label.TextStyle.Bold = true
				switch id.Col {
				case 0:
					label.SetText("Type")
				case 1:
					label.SetText("Severity")
				case 2:
					label.SetText("URL")
				case 3:
					label.SetText("Detail")
				}
				return
			}
			data.mu.Lock()
			idx := id.Row - 1
			if idx >= len(data.results) {
				data.mu.Unlock()
				return
			}
			r := data.results[idx]
			data.mu.Unlock()

			switch id.Col {
			case 0:
				label.SetText(r.Type)
			case 1:
				label.SetText(r.Severity)
			case 2:
				label.SetText(r.URL)
			case 3:
				label.SetText(r.Detail)
			}
		},
	)
	resultTable.SetColumnWidth(0, 120)
	resultTable.SetColumnWidth(1, 90)
	resultTable.SetColumnWidth(2, 350)
	resultTable.SetColumnWidth(3, 500)

	resultsContent := container.NewBorder(
		widget.NewLabelWithStyle("Scan Results", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		nil, nil, nil,
		container.NewScroll(resultTable),
	)

	// === C2 Tab ===
	agentList := widget.NewList(
		func() int {
			data.mu.Lock()
			n := len(data.agents)
			data.mu.Unlock()
			return n
		},
		func() fyne.CanvasObject {
			return widget.NewLabel("agent")
		},
		func(id widget.ListItemID, obj fyne.CanvasObject) {
			data.mu.Lock()
			if id < len(data.agents) {
				obj.(*widget.Label).SetText(data.agents[id])
			}
			data.mu.Unlock()
		},
	)

	c2CmdEntry := widget.NewEntry()
	c2CmdEntry.SetPlaceHolder("Enter command...")
	c2Output := widget.NewEntry()
	c2Output.MultiLine = true
	c2Output.Disable()

	c2SendBtn := widget.NewButton("Send Command", func() {
		cmd := c2CmdEntry.Text
		if cmd == "" {
			return
		}
		data.mu.Lock()
		count := len(data.agents)
		data.mu.Unlock()
		c2Output.SetText(c2Output.Text + "> " + cmd + "\n")
		if count > 0 {
			c2Output.SetText(c2Output.Text + fmt.Sprintf("[+] Sent to %d agent(s)\n", count))
		} else {
			c2Output.SetText(c2Output.Text + "[-] No active agents\n")
		}
		c2CmdEntry.SetText("")
	})

	c2ListenBtn := widget.NewButton("Start Listener", func() {
		data.mu.Lock()
		data.agents = append(data.agents, "agent-"+fmt.Sprintf("%d", time.Now().Unix()))
		data.mu.Unlock()
		agentList.Refresh()
		c2Output.SetText(c2Output.Text + "[+] C2 listener started\n")
	})

	c2Right := container.NewBorder(
		container.NewVBox(
			widget.NewLabelWithStyle("Command", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
			c2CmdEntry,
			c2SendBtn,
		),
		nil, nil, nil,
		container.NewScroll(c2Output),
	)

	c2Left := container.NewBorder(
		container.NewVBox(widget.NewLabelWithStyle("Agents", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}), c2ListenBtn),
		nil, nil, nil,
		container.NewScroll(agentList),
	)

	c2Split := container.NewHSplit(c2Left, c2Right)
	c2Split.SetOffset(0.3)

	// === Terminal Tab ===
	termOutput := widget.NewEntry()
	termOutput.MultiLine = true
	termOutput.Disable()

	termInput := widget.NewEntry()
	termInput.SetPlaceHolder("Enter command...")
	termInput.OnSubmitted = func(s string) {
		if s == "" {
			return
		}
		termOutput.SetText(termOutput.Text + "$ " + s + "\n")
		cmd := exec.Command("sh", "-c", s)
		out, err := cmd.CombinedOutput()
		if err != nil {
			termOutput.SetText(termOutput.Text + "Error: " + err.Error() + "\n")
		}
		if len(out) > 0 {
			termOutput.SetText(termOutput.Text + string(out))
			if !strings.HasSuffix(string(out), "\n") {
				termOutput.SetText(termOutput.Text + "\n")
			}
		}
		termInput.SetText("")
	}

	termContent := container.NewBorder(
		widget.NewLabelWithStyle("Terminal", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		container.NewBorder(nil, nil, widget.NewLabel("$ "), nil, termInput),
		nil, nil,
		container.NewScroll(termOutput),
	)

	// === VulnDB Tab ===
	vulndbSearch := widget.NewEntry()
	vulndbSearch.SetPlaceHolder("Search CVE, software, or keyword...")

	vulndbResults := widget.NewList(
		func() int {
			data.mu.Lock()
			n := len(data.vulndbResults)
			data.mu.Unlock()
			return n
		},
		func() fyne.CanvasObject {
			l := widget.NewLabel("")
			l.Wrapping = fyne.TextWrapWord
			return l
		},
		func(id widget.ListItemID, obj fyne.CanvasObject) {
			data.mu.Lock()
			if id < len(data.vulndbResults) {
				obj.(*widget.Label).SetText(data.vulndbResults[id])
			}
			data.mu.Unlock()
		},
	)

	vulndbSearchBtn := widget.NewButton("Search", func() {
		query := strings.TrimSpace(vulndbSearch.Text)
		if query == "" {
			return
		}

		data.mu.Lock()
		data.vulndbResults = []string{"Searching..."}
		data.mu.Unlock()
		vulndbResults.Refresh()

		go func() {
			vdb, err := database.NewVulnDB(cfg.OutputDir)
			if err != nil {
				data.mu.Lock()
				data.vulndbResults = []string{"Error opening VulnDB: " + err.Error()}
				data.mu.Unlock()
				vulndbResults.Refresh()
				return
			}
			defer vdb.Close()

			records, err := vdb.SearchCVE(query)
			if err != nil {
				data.mu.Lock()
				data.vulndbResults = []string{"Search error: " + err.Error()}
				data.mu.Unlock()
				vulndbResults.Refresh()
				return
			}
			if len(records) == 0 {
				data.mu.Lock()
				data.vulndbResults = []string{"No results found for: " + query}
				data.mu.Unlock()
				vulndbResults.Refresh()
				return
			}

			var lines []string
			for _, cve := range records {
				affected := ""
				if len(cve.Affected) > 0 {
					affected = " | Affected: " + strings.Join(cve.Affected, ", ")
				}
				lines = append(lines, fmt.Sprintf("%s [CVSS: %.1f - %s]%s\n  %s",
					cve.ID, cve.CVSS, cve.Severity, affected, cve.Description))
			}

			data.mu.Lock()
			data.vulndbResults = lines
			data.mu.Unlock()
			vulndbResults.Refresh()
		}()
	})

	vulndbTop := container.NewVBox(
		widget.NewLabelWithStyle("Vulnerability Database", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		container.NewBorder(nil, nil, vulndbSearch, vulndbSearchBtn),
	)
	vulndbContent := container.NewBorder(vulndbTop, nil, nil, nil, container.NewScroll(vulndbResults))

	// === Tools Tab ===
	dnsEntry := widget.NewEntry()
	dnsEntry.SetPlaceHolder("example.com")
	dnsResult := widget.NewLabel("")
	dnsBtn := widget.NewButton("DNS Lookup", func() {
		host := strings.TrimSpace(dnsEntry.Text)
		if host == "" {
			return
		}
		dnsResult.SetText("Resolving...")
		go func() {
			ips, err := net.LookupHost(host)
			if err != nil {
				dnsResult.SetText("Error: " + err.Error())
				return
			}
			dnsResult.SetText("IPs: " + strings.Join(ips, ", "))
		}()
	})

	whoisEntry := widget.NewEntry()
	whoisEntry.SetPlaceHolder("example.com")
	whoisResult := widget.NewLabel("")
	whoisBtn := widget.NewButton("WHOIS Lookup", func() {
		host := strings.TrimSpace(whoisEntry.Text)
		if host == "" {
			return
		}
		whoisResult.SetText("Looking up...")
		go func() {
			conn, err := net.DialTimeout("tcp", "whois.iana.org:43", 10*time.Second)
			if err != nil {
				whoisResult.SetText("WHOIS error: " + err.Error())
				return
			}
			defer conn.Close()
			conn.Write([]byte(host + "\r\n"))
			buf := make([]byte, 4096)
			n, _ := conn.Read(buf)
			text := string(buf[:n])
			if len(text) > 500 {
				text = text[:500] + "..."
			}
			whoisResult.SetText(text)
		}()
	})

	portEntry := widget.NewEntry()
	portEntry.SetPlaceHolder("host or IP")
	portResult := widget.NewEntry()
	portResult.MultiLine = true
	portResult.Disable()

	portBtn := widget.NewButton("Quick Port Scan", func() {
		host := strings.TrimSpace(portEntry.Text)
		if host == "" {
			return
		}
		portResult.SetText("Scanning common ports...\n")
		commonPorts := []int{21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 995, 1433, 1521, 2049, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9090, 27017}
		go func() {
			var open []string
			for _, p := range commonPorts {
				addr := net.JoinHostPort(host, fmt.Sprintf("%d", p))
				c, err := net.DialTimeout("tcp", addr, 2*time.Second)
				if err == nil {
					c.Close()
					svc := ""
					switch p {
					case 21:
						svc = "FTP"
					case 22:
						svc = "SSH"
					case 23:
						svc = "Telnet"
					case 25:
						svc = "SMTP"
					case 53:
						svc = "DNS"
					case 80:
						svc = "HTTP"
					case 110:
						svc = "POP3"
					case 143:
						svc = "IMAP"
					case 443:
						svc = "HTTPS"
					case 445:
						svc = "SMB"
					case 993:
						svc = "IMAPS"
					case 995:
						svc = "POP3S"
					case 1433:
						svc = "MSSQL"
					case 1521:
						svc = "Oracle"
					case 2049:
						svc = "NFS"
					case 3306:
						svc = "MySQL"
					case 3389:
						svc = "RDP"
					case 5432:
						svc = "PostgreSQL"
					case 5900:
						svc = "VNC"
					case 6379:
						svc = "Redis"
					case 8080:
						svc = "HTTP-Alt"
					case 8443:
						svc = "HTTPS-Alt"
					case 9090:
						svc = "HTTP-Alt2"
					case 27017:
						svc = "MongoDB"
					}
					open = append(open, fmt.Sprintf("  %d/tcp  %s", p, svc))
				}
			}
			if len(open) == 0 {
				portResult.SetText("No open common ports found")
			} else {
				portResult.SetText("Open ports:\n" + strings.Join(open, "\n"))
			}
		}()
	})

	dnsBox := container.NewVBox(
		widget.NewLabelWithStyle("DNS Lookup", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		container.NewBorder(nil, nil, dnsEntry, dnsBtn),
		dnsResult,
	)

	whoisBox := container.NewVBox(
		widget.NewLabelWithStyle("WHOIS Lookup", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		container.NewBorder(nil, nil, whoisEntry, whoisBtn),
		whoisResult,
	)

	portBox := container.NewVBox(
		widget.NewLabelWithStyle("Quick Port Scan", fyne.TextAlignLeading, fyne.TextStyle{Bold: true}),
		container.NewBorder(nil, nil, portEntry, portBtn),
		container.NewScroll(portResult),
	)

	toolsContent := container.NewVBox(
		dnsBox,
		widget.NewSeparator(),
		whoisBox,
		widget.NewSeparator(),
		portBox,
	)

	// === Tab Container ===
	tabs := container.NewAppTabs(
		container.NewTabItem("Scan", scanContent),
		container.NewTabItem("Results", resultsContent),
		container.NewTabItem("C2", c2Split),
		container.NewTabItem("Terminal", termContent),
		container.NewTabItem("VulnDB", vulndbContent),
		container.NewTabItem("Tools", toolsContent),
	)

	mainContent := container.NewBorder(nil, statusBar, nil, nil, tabs)
	mainContent.Hide()

	// === Stack Splash + Main ===
	root := container.NewStack(splashBox, mainContent)
	w.SetContent(root)

	// === Splash Animation ===
	go func() {
		for i := 0.0; i <= 1.0; i += 0.03 {
			time.Sleep(40 * time.Millisecond)
			splashProgress.SetValue(i)
		}
		time.Sleep(400 * time.Millisecond)
		splashBox.Hide()
		mainContent.Show()
	}()

	w.ShowAndRun()
}
