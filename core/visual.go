package core

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/schollz/progressbar/v3"
)

type Phase string

const (
	PhaseRecon   Phase = "Reconnaissance"
	PhaseWeb     Phase = "Web Audit"
	PhaseDeep    Phase = "Deep Scan"
	PhaseInject  Phase = "Injection Tests"
	PhaseCVE     Phase = "CVE Lookup"
	PhaseExploit Phase = "Exploitation"
	PhaseReport  Phase = "Report Generation"
)

type PhaseProgress struct {
	mu     sync.Mutex
	bars   map[Phase]*progressbar.ProgressBar
	phases []Phase
}

func NewPhaseProgress(phases []Phase) *PhaseProgress {
	return &PhaseProgress{
		bars:   make(map[Phase]*progressbar.ProgressBar),
		phases: phases,
	}
}

func (pp *PhaseProgress) StartPhase(phase Phase, total int) {
	pp.mu.Lock()
	defer pp.mu.Unlock()

	desc := string(phase)
	bar := progressbar.NewOptions(total,
		progressbar.OptionSetDescription(fmt.Sprintf("  [\033[36m▶\033[0m] %s", desc)),
		progressbar.OptionSetWidth(40),
		progressbar.OptionShowCount(),
		progressbar.OptionSetPredictTime(false),
		progressbar.OptionSetTheme(progressbar.Theme{
			Saucer:        "\033[36m█\033[0m",
			SaucerHead:    "\033[36m█\033[0m",
			SaucerPadding: "░",
			BarStart:      "[",
			BarEnd:        "]",
		}),
	)
	pp.bars[phase] = bar
}

func (pp *PhaseProgress) Advance(phase Phase) {
	pp.mu.Lock()
	defer pp.mu.Unlock()
	if bar, ok := pp.bars[phase]; ok {
		bar.Add(1)
	}
}

func (pp *PhaseProgress) Complete(phase Phase) {
	pp.mu.Lock()
	defer pp.mu.Unlock()
	if bar, ok := pp.bars[phase]; ok {
		bar.Finish()
		fmt.Printf("\033[1A\033[2K")
		fmt.Printf("  [\033[32m✓\033[0m] %s: Complete\n", string(phase))
	}
}

var spinnerChars = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}

type Spinner struct {
	msg    string
	stopCh chan struct{}
}

func NewSpinner(msg string) *Spinner {
	return &Spinner{
		msg:    msg,
		stopCh: make(chan struct{}),
	}
}

func (s *Spinner) Start() {
	go func() {
		i := 0
		for {
			select {
			case <-s.stopCh:
				return
			default:
				fmt.Printf("\r  [\033[36m%s\033[0m] %s", spinnerChars[i%len(spinnerChars)], s.msg)
				i++
				time.Sleep(100 * time.Millisecond)
			}
		}
	}()
}

func (s *Spinner) Stop(success bool) {
	close(s.stopCh)
	if success {
		fmt.Printf("\r  [\033[32m✓\033[0m] %s\n", s.msg)
	} else {
		fmt.Printf("\r  [\033[31m✗\033[0m] %s\n", s.msg)
	}
}

type StatBar struct {
	Label string
	Count int
	Color string
}

func DrawTerminalBarChart(title string, stats []StatBar) {
	maxCount := 0
	for _, s := range stats {
		if s.Count > maxCount {
			maxCount = s.Count
		}
	}

	fmt.Printf("\n  \033[1m%s\033[0m\n", title)
	fmt.Printf("  %s\n", strings.Repeat("─", 50))

	barWidth := 30
	if maxCount > 0 {
		for _, s := range stats {
			barLen := 0
			if maxCount > 0 {
				barLen = s.Count * barWidth / maxCount
			}
			if barLen < 1 && s.Count > 0 {
				barLen = 1
			}
			bar := strings.Repeat("█", barLen)
			color := s.Color
			if color == "" {
				color = "\033[36m"
			}
			fmt.Printf("  %s%s %s%d\033[0m\n", color, bar, "\033[0m", s.Count)
			fmt.Printf("  \033[90m%s\033[0m\n", s.Label)
		}
	}
	fmt.Printf("  %s\n\n", strings.Repeat("─", 50))
}

type ScanPhase struct {
	Name   string
	Status string // "done", "running", "pending"
	Items  []ScanItem
}

type ScanItem struct {
	Label string
	Value string
	Ok    bool
}

type ScanEvolutionReport struct {
	Target       string
	Duration     string
	RiskScore    int
	RiskLevel    string
	Phases       []ScanPhase
	Timeline     []string
	Technologies []string
	WAF          string
}

func (r *ScanEvolutionReport) AddPhase(name string, items ...ScanItem) *ScanPhase {
	phase := ScanPhase{
		Name:   name,
		Status: "done",
		Items:  items,
	}
	r.Phases = append(r.Phases, phase)
	return &phase
}

func DrawScanEvolution(report *ScanEvolutionReport) {
	fmt.Println()
	fmt.Printf("  %s%s╔══════════════════════════════════════════════════════════╗%s\n", Bold, RedTeam["crimson"], Reset)
	fmt.Printf("  %s%s║               SCAN EVOLUTION TIMELINE                    ║%s\n", Bold, RedTeam["crimson"], Reset)
	fmt.Printf("  %s%s╚══════════════════════════════════════════════════════════╝%s\n", Bold, RedTeam["crimson"], Reset)
	fmt.Println()

	targetStr := fmt.Sprintf("%s%s%s", Bold+Cyan, report.Target, Reset)
	fmt.Printf("  %sTarget:%s  %s\n", Bold+White, Reset, targetStr)
	fmt.Printf("  %sRisk:%s    %s%d/100 [%s]%s\n",
		Bold+White, Reset,
		riskColor(report.RiskLevel), report.RiskScore, report.RiskLevel, Reset)
	fmt.Printf("  %sTime:%s    %s%s%s\n", Bold+White, Reset, Yellow, report.Duration, Reset)
	fmt.Println()

	totalItems := 0
	doneItems := 0
	for _, phase := range report.Phases {
		totalItems += len(phase.Items)
		for _, item := range phase.Items {
			if item.Ok {
				doneItems++
			}
		}
	}

	for pi, phase := range report.Phases {
		phaseNum := pi + 1
		pct := 0
		if len(phase.Items) > 0 {
			done := 0
			for _, item := range phase.Items {
				if item.Ok {
					done++
				}
			}
			pct = done * 100 / len(phase.Items)
		}

		bar := renderMiniBar(pct, 20)
		fmt.Printf("  %sPhase %d:%s %s%-20s%s %s %s%3d%%%s\n",
			Bold+RedTeam["gold"], phaseNum, Reset,
			Bold+White, phase.Name, Reset,
			bar,
			Green, pct, Reset)

		for _, item := range phase.Items {
			icon := Red + "✗" + Reset
			if item.Ok {
				icon = Green + "✓" + Reset
			}
			label := fmt.Sprintf("%-30s", item.Label)
			val := item.Value
			if !item.Ok {
				val = BrightBlack + "—" + Reset
			}
			fmt.Printf("  %s %s %s %s\n", BrightBlack+"│"+Reset, icon, label, val)
		}

		if pi < len(report.Phases)-1 {
			fmt.Printf("  %s\n", BrightBlack+"│"+Reset)
		}
	}

	fmt.Println()
	fmt.Printf("  %s%s%s\n", BrightBlack, strings.Repeat("─", 55), Reset)

	if len(report.Technologies) > 0 {
		fmt.Printf("  %sTech:%s  %s%s%s\n", Bold+White, Reset, Cyan, strings.Join(report.Technologies, ", "), Reset)
	}
	if report.WAF != "" {
		fmt.Printf("  %sWAF:%s   %s%s%s\n", Bold+White, Reset, Yellow, report.WAF, Reset)
	}

	overallPct := 0
	if totalItems > 0 {
		overallPct = doneItems * 100 / totalItems
	}
	overallBar := renderMiniBar(overallPct, 30)
	fmt.Printf("\n  %sOverall:%s %s %s%d%%%s complete\n",
		Bold+White, Reset,
		overallBar,
		Green, overallPct, Reset)
	fmt.Println()
	fmt.Printf("  %s%s╔══════════════════════════════════════════════════════════╗%s\n", Bold, Green, Reset)
	fmt.Printf("  %s%s║              SCAN COMPLETE                               ║%s\n", Bold, Green, Reset)
	fmt.Printf("  %s%s╚══════════════════════════════════════════════════════════╝%s\n", Bold, Green, Reset)
	fmt.Println()
}

func renderMiniBar(pct, width int) string {
	filled := pct * width / 100
	if filled > width {
		filled = width
	}
	bar := ""
	for i := 0; i < width; i++ {
		if i < filled {
			bar += Green + "█" + Reset
		} else {
			bar += BrightBlack + "░" + Reset
		}
	}
	return bar
}

func riskColor(level string) string {
	m := map[string]string{
		"critical": Red,
		"high":     "\033[38;5;208m",
		"medium":   Yellow,
		"low":      Green,
		"info":     Cyan,
	}
	if c, ok := m[strings.ToLower(level)]; ok {
		return c
	}
	return White
}

func LaunchComputerTerminal(target string) {
	cs := NewComputerScreen(target)
	cs.Interactive()
}

func RunAndLaunchTerminal() {
	var target string
	if len(os.Args) > 2 && !strings.HasPrefix(os.Args[2], "-") {
		target = os.Args[2]
	} else {
		target = "localhost"
	}
	LaunchComputerTerminal(target)
}

func ExecCmd(cmdstr string) string {
	out, err := exec.Command("sh", "-c", cmdstr).Output()
	if err != nil {
		return ""
	}
	return strings.TrimRight(string(out), "\n")
}

func DrawSummaryTable(target string, riskScore int, riskLevel string, findings map[string]int, duration string) {
	levelColors := map[string]string{
		"Low":      "\033[32m",
		"Medium":   "\033[33m",
		"High":     "\033[38;5;208m",
		"Critical": "\033[31m",
	}

	lc := levelColors[riskLevel]
	if lc == "" {
		lc = "\033[36m"
	}

	fmt.Printf(`
  ╔═══════════════════════════════════════════════════════╗
  ║             \033[1mSCAN SUMMARY\033[0m                         ║
  ╠═══════════════════════════════════════════════════════╣
  ║ Target:    %-41s ║
  ║ Risk:      %s%-3d/100 (%s)\033[0m                     ║
  ║ Duration:  %-41s ║
  ╠═══════════════════════════════════════════════════════╣
`, target, lc, riskScore, riskLevel, duration)

	categories := []struct {
		name  string
		count int
		color string
	}{
		{"Vulnerabilities", findings["vulns"], "\033[31m"},
		{"Open Ports", findings["ports"], "\033[33m"},
		{"Subdomains", findings["subdomains"], "\033[36m"},
		{"WAF/Technologies", findings["tech"], "\033[35m"},
		{"API Endpoints", findings["apis"], "\033[34m"},
		{"CVEs Found", findings["cves"], "\033[31m"},
	}

	for _, c := range categories {
		if c.count > 0 || c.name == "Vulnerabilities" {
			fmt.Printf("  ║ %s%-19s\033[0m %s%5d\033[0m                    ║\n",
				c.color, c.name, "\033[1m", c.count)
		}
	}

	fmt.Printf(`  ╚═══════════════════════════════════════════════════════╝
`)
}
