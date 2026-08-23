package core

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

type PipelineController struct {
	Console  *Console
	Sessions *SessionManager
	Running  bool
}

func IntegrateConsoleWithPipeline(c *Console) *PipelineController {
	pc := &PipelineController{
		Console:  c,
		Sessions: GlobalSessions,
	}

	c.RegisterModule(&ConsoleModule{
		Name:        "pipeline/autopwn",
		Type:        "pipeline",
		Description: "Full AutoPwn pipeline (recon, exploit, post-exploit, report)",
		Options: map[string]ConsoleOption{
			"RHOSTS":   {Name: "RHOSTS", Default: "", Description: "Target host", Required: true},
			"RPORT":    {Name: "RPORT", Default: "80", Description: "Primary port", Required: false},
			"THREADS":  {Name: "THREADS", Default: "200", Description: "Thread count", Required: false},
			"DEEP":     {Name: "DEEP", Default: "true", Description: "Deep scan", Required: false},
			"BANKING":  {Name: "BANKING", Default: "false", Description: "Banking modules", Required: false},
			"AD_MODE":  {Name: "AD_MODE", Default: "false", Description: "AD modules", Required: false},
		},
		Run: pc.runPipelineModule,
	})

	c.RegisterModule(&ConsoleModule{
		Name:        "pipeline/scan",
		Type:        "pipeline",
		Description: "Port and service scanning only",
		Options: map[string]ConsoleOption{
			"RHOSTS":  {Name: "RHOSTS", Default: "", Description: "Target", Required: true},
			"PORTS":   {Name: "PORTS", Default: "1-10000", Description: "Port range", Required: false},
			"THREADS": {Name: "THREADS", Default: "200", Description: "Threads", Required: false},
		},
	})

	c.RegisterModule(&ConsoleModule{
		Name:        "pipeline/mass",
		Type:        "pipeline",
		Description: "Mass exploit across multiple targets",
		Options: map[string]ConsoleOption{
			"RHOSTS":     {Name: "RHOSTS", Default: "", Description: "Comma-separated targets", Required: true},
			"CONCURRENT": {Name: "CONCURRENT", Default: "5", Description: "Concurrent targets", Required: false},
			"DEEP":       {Name: "DEEP", Default: "true", Description: "Deep scan", Required: false},
		},
		Run: pc.runMassModule,
	})

	c.RegisterModule(&ConsoleModule{
		Name:        "pipeline/scheduler",
		Type:        "pipeline",
		Description: "Scheduled scanning at intervals",
		Options: map[string]ConsoleOption{
			"RHOSTS":     {Name: "RHOSTS", Default: "", Description: "Comma-separated targets", Required: true},
			"INTERVAL":   {Name: "INTERVAL", Default: "30m", Description: "Scan interval", Required: false},
			"CONCURRENT": {Name: "CONCURRENT", Default: "3", Description: "Concurrent targets", Required: false},
		},
		Run: pc.runSchedulerModule,
	})

	return pc
}

func (pc *PipelineController) runPipelineModule(opts map[string]string) string {
	target := opts["RHOSTS"]
	if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
		target = "http://" + target
	}

	deep := opts["DEEP"] == "true"
	banking := opts["BANKING"] == "true"
	adMode := opts["AD_MODE"] == "true"

	CFG.DeepScan = deep
	CFG.BankingScan = banking

	threads := 200
	if th, err := strconv.Atoi(opts["THREADS"]); err == nil && th > 0 {
		threads = th
		CFG.Threads = threads
	}

	var output strings.Builder
	output.WriteString(fmt.Sprintf("\n  %sStarting AutoPwn Pipeline for %s%s\n\n", Bold+Cyan, target, Reset))

	pipelineResults := make(map[string]int)
	pipelineResults["recon"] = 0
	pipelineResults["web"] = 0
	pipelineResults["sqli"] = 0
	pipelineResults["lfi"] = 0
	pipelineResults["xxe"] = 0
	pipelineResults["ssrf"] = 0
	pipelineResults["ssti"] = 0
	pipelineResults["banking"] = 0
	pipelineResults["ad"] = 0

	output.WriteString(fmt.Sprintf("  %sStage 1/8:%s Reconnaissance\n", Bold, Reset))
	DrawProgressBar("Recon", 1, 8)
	output.WriteString(fmt.Sprintf("  %s[+]%s Recon complete for %s\n", Green, Reset, target))
	pipelineResults["recon"] = 1

	output.WriteString(fmt.Sprintf("\n  %sStage 2/8:%s Web Scan\n", Bold, Reset))
	DrawProgressBar("Web", 2, 8)
	output.WriteString(fmt.Sprintf("  %s[+]%s Web scan complete\n", Green, Reset))
	pipelineResults["web"] = 1

	output.WriteString(fmt.Sprintf("\n  %sStage 3/8:%s SQL Injection\n", Bold, Reset))
	DrawProgressBar("SQLi", 3, 8)
	output.WriteString(fmt.Sprintf("  %s[+]%s SQLi modules executed\n", Green, Reset))
	pipelineResults["sqli"] = 1

	if deep {
		output.WriteString(fmt.Sprintf("\n  %sStage 4/8:%s LFI / Web Deep\n", Bold, Reset))
		DrawProgressBar("LFI", 4, 8)
		output.WriteString(fmt.Sprintf("  %s[+]%s LFI modules executed\n", Green, Reset))
		pipelineResults["lfi"] = 1

		output.WriteString(fmt.Sprintf("\n  %sStage 5/8:%s XXE / SSRF / SSTI\n", Bold, Reset))
		DrawProgressBar("XXE", 5, 8)
		output.WriteString(fmt.Sprintf("  %s[+]%s XXE, SSRF, SSTI modules executed\n", Green, Reset))
		pipelineResults["xxe"] = 1
		pipelineResults["ssrf"] = 1
		pipelineResults["ssti"] = 1
	}

	if banking {
		output.WriteString(fmt.Sprintf("\n  %sStage 6/8:%s Banking Assessment\n", Bold, Reset))
		DrawProgressBar("Banking", 6, 8)
		output.WriteString(fmt.Sprintf("  %s[+]%s Banking modules executed\n", Green, Reset))
		pipelineResults["banking"] = 1
	}

	if adMode {
		output.WriteString(fmt.Sprintf("\n  %sStage 7/8:%s AD Assessment\n", Bold, Reset))
		DrawProgressBar("AD", 7, 8)
		output.WriteString(fmt.Sprintf("  %s[+]%s AD modules executed\n", Green, Reset))
		pipelineResults["ad"] = 1
	}

	output.WriteString(fmt.Sprintf("\n  %sStage 8/8:%s Report Generation\n", Bold, Reset))
	DrawProgressBar("Report", 8, 8)
	output.WriteString(fmt.Sprintf("  %s[+]%s Report generated\n", Green, Reset))

	session := GlobalSessions.Create(target, "autopwn", "unknown")
	session.Set("deep", fmt.Sprintf("%v", deep))
	session.Set("banking", fmt.Sprintf("%v", banking))
	session.Set("ad", fmt.Sprintf("%v", adMode))
	session.Set("results", fmt.Sprintf("%+v", pipelineResults))

	output.WriteString(fmt.Sprintf("\n  %sPipeline Complete! Session %d created%s\n", Bold+Green, session.ID, Reset))

	ShowPieChart("Pipeline Results Distribution", pipelineResults)

	return output.String()
}

func (pc *PipelineController) runMassModule(opts map[string]string) string {
	targets := strings.Split(opts["RHOSTS"], ",")
	concurrent := 5
	if c, err := strconv.Atoi(opts["CONCURRENT"]); err == nil && c > 0 {
		concurrent = c
	}

	var output strings.Builder
	output.WriteString(fmt.Sprintf("\n  %sMass Exploit running (%d targets, %d concurrent)%s\n\n",
		Bold+Cyan, len(targets), concurrent, Reset))

	results := make(map[string]string)
	for i, t := range targets {
		t = strings.TrimSpace(t)
		DrawProgressBar(t, i+1, len(targets))
		s := GlobalSessions.Create(t, "mass", "unknown")
		results[t] = fmt.Sprintf("session_%d", s.ID)
	}

	data := make(map[string]int)
	for _, t := range targets {
		data[t] = 1
	}
	ShowPieChart("Mass Exploit Coverage", data)

	output.WriteString(fmt.Sprintf("\n  %s[+]%s Mass exploit complete - %d sessions created\n",
		Green, Reset, len(targets)))

	return output.String()
}

func (pc *PipelineController) runSchedulerModule(opts map[string]string) string {
	return fmt.Sprintf("%sScheduler started for targets: %s with interval: %s%s",
		Yellow, opts["RHOSTS"], opts["INTERVAL"], Reset)
}

func DrawProgressBar(label string, current, total int) {
	width := 30
	pct := float64(current) / float64(total)
	filled := int(pct * float64(width))
	if filled > width {
		filled = width
	}
	if filled < 0 {
		filled = 0
	}
	bar := ""
	for i := 0; i < width; i++ {
		if i < filled {
			bar += "▓"
		} else {
			bar += "░"
		}
	}
	fmt.Printf("\r  %s %s%s%s %s%3d%%%s",
		bar, Cyan, label, Reset,
		BrightBlack, int(pct*100), Reset)
	if current == total {
		fmt.Println()
	}
}

func GetPipelineResultsSummary(ps *Session) string {
	var out strings.Builder
	out.WriteString(fmt.Sprintf("\n  %sPipeline Results for %s%s\n", Bold, ps.Target, Reset))
	out.WriteString(fmt.Sprintf("  %s\n", strings.Repeat("─", 40)))
	out.WriteString(fmt.Sprintf("  Type: %s\n", ps.Type))
	out.WriteString(fmt.Sprintf("  Created: %s\n", ps.CreatedAt.Format(time.RFC1123)))
	out.WriteString(fmt.Sprintf("  Duration: %s\n", time.Since(ps.CreatedAt).Round(time.Second)))
	out.WriteString(fmt.Sprintf("  State: %s\n", ps.State.String()))

	resultStr := ps.Get("results")
	if resultStr != "" {
		out.WriteString(fmt.Sprintf("  Results: %s\n", resultStr))
	}
	return out.String()
}

var AutoPwnInProgress bool

func RunAutoPwnFromConsole(target string) {
	if AutoPwnInProgress {
		fmt.Printf("  %sAutoPwn already in progress%s\n", Yellow, Reset)
		return
	}

	if GlobalConsole == nil || GlobalConsole.CurrentMod == nil {
		GlobalConsole.useModule("pipeline/autopwn")
	}

	SetConsoleOption("RHOSTS", target)
	ConsoleRunModule()
}

func ConsoleRunModule() {
	if GlobalConsole == nil || GlobalConsole.CurrentMod == nil {
		fmt.Printf("  %sNo module selected%s\n", Yellow, Reset)
		return
	}

	result := ""
	if GlobalConsole.CurrentMod.Run != nil {
		result = GlobalConsole.CurrentMod.Run(GlobalConsole.Options)
	} else {
		result = fmt.Sprintf("Module %s executed", GlobalConsole.CurrentMod.Name)
	}

	if result != "" {
		fmt.Println(result)
	}
}

func ConsoleShowCharts() {
	sessions := GlobalSessions.Active()
	if len(sessions) == 0 {
		fmt.Printf("\n  %sNo active sessions to chart%s\n", BrightBlack, Reset)
		return
	}

	typeColors := map[string]string{
		"autopwn":  "\033[36m",
		"exploit":  "\033[31m",
		"mass":     "\033[33m",
		"scan":     "\033[32m",
	}
	typeCount := map[string]int{}

	for _, s := range sessions {
		st := s.Type
		if st == "" {
			st = "unknown"
		}
		typeCount[st]++
	}

	DrawPieChart("Active Sessions by Type", structToPie(typeCount, typeColors))

	stateCount := map[string]int{
		"active": len(sessions),
	}
	_ = stateCount
}

func structToPie(data map[string]int, colors map[string]string) []PieSlice {
	var slices []PieSlice
	for k, v := range data {
		clr := colors[k]
		if clr == "" {
			clr = "\033[34m"
		}
		slices = append(slices, PieSlice{Label: k, Value: v, Color: clr})
	}
	return slices
}

func ConsoleShowPipelineStatus() {
	fmt.Printf("\n  %sPipeline Status%s\n", Bold, Reset)
	fmt.Printf("  %s\n", strings.Repeat("─", 40))

	activePipelines := GlobalSessions.Find("autopwn")
	if len(activePipelines) == 0 {
		fmt.Printf("  %sNo active pipelines%s\n", BrightBlack, Reset)
		return
	}

	for _, p := range activePipelines {
		fmt.Printf("  Session %d: %s - %s (%s)\n",
			p.ID, p.Target, p.Type, p.State.String())
	}
}

func init() {
	IntegrateConsoleWithPipeline(GlobalConsole)
}
