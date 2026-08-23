package core

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

type ReportConsoleIntegration struct {
	Console *Console
}

func InitReportIntegration(c *Console) *ReportConsoleIntegration {
	r := &ReportConsoleIntegration{Console: c}

	c.RegisterModule(&ConsoleModule{
		Name:        "report/generate",
		Type:        "report",
		Description: "Generate a comprehensive security report from session data",
		Options: map[string]ConsoleOption{
			"SESSION":  {Name: "SESSION", Default: "", Description: "Session ID to report on", Required: true},
			"FORMAT":   {Name: "FORMAT", Default: "markdown", Description: "Report format (markdown/json/text)", Required: false},
			"OUTPUT":   {Name: "OUTPUT", Default: "", Description: "Output file path", Required: false},
		},
		Run: r.runReportModule,
	})

	c.RegisterModule(&ConsoleModule{
		Name:        "report/visualize",
		Type:        "report",
		Description: "Visualize scan results as pie/donut/bar charts",
		Options: map[string]ConsoleOption{
			"SESSION":  {Name: "SESSION", Default: "", Description: "Session ID", Required: false},
			"TYPE":     {Name: "TYPE", Default: "pie", Description: "Chart type (pie/donut/bar)", Required: false},
		},
		Run: r.runVisualizeModule,
	})

	c.RegisterModule(&ConsoleModule{
		Name:        "report/summary",
		Type:        "report",
		Description: "Show executive summary of all completed scans and exploits",
		Options: map[string]ConsoleOption{
			"SORT_BY":  {Name: "SORT_BY", Default: "severity", Description: "Sort by (severity/target/type)", Required: false},
		},
		Run: r.runSummaryModule,
	})

	return r
}

func (r *ReportConsoleIntegration) runReportModule(opts map[string]string) string {
	sessionID := opts["SESSION"]
	format := opts["FORMAT"]
	if format == "" {
		format = "markdown"
	}
	output := opts["OUTPUT"]

	id := 0
	if s, ok := parseInt(sessionID); ok {
		id = s
	}

	session := GlobalSessions.Get(id)
	if session == nil {
		return fmt.Sprintf("  %sSession %s not found%s\n", Yellow, sessionID, Reset)
	}

	duration := time.Since(session.CreatedAt).Round(time.Second)

	var out strings.Builder
	out.WriteString(fmt.Sprintf("\n  %sReport for Session %d%s\n", Bold+Cyan, id, Reset))
	out.WriteString(fmt.Sprintf("  %s\n", strings.Repeat("═", 50)))
	out.WriteString(fmt.Sprintf("  Target:     %s\n", session.Target))
	out.WriteString(fmt.Sprintf("  Type:       %s\n", session.Type))
	out.WriteString(fmt.Sprintf("  Duration:   %s\n", duration))
	out.WriteString(fmt.Sprintf("  State:      %s\n", session.State.String()))
	out.WriteString(fmt.Sprintf("  Created:    %s\n", session.CreatedAt.Format(time.RFC1123)))
	out.WriteString(fmt.Sprintf("  Platform:   %s\n", session.Platform))
	out.WriteString(fmt.Sprintf("  User:       %s\n", session.Username))

	if len(session.Data) > 0 {
		out.WriteString(fmt.Sprintf("\n  %sSession Data:%s\n", Bold, Reset))
		for k, v := range session.Data {
			out.WriteString(fmt.Sprintf("    %s: %s\n", k, v))
		}
	}

	vulnCount := 0
	sevCounts := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
	if crStr := session.Get("critical"); crStr != "" {
		sevCounts["critical"]++
		vulnCount++
	}

	vulnData := map[string]int{}
	if crStr := session.Get("critical"); crStr != "" {
		vulnData["critical"]++
	}
	if hStr := session.Get("high"); hStr != "" {
		vulnData["high"]++
	}

	out.WriteString(fmt.Sprintf("\n  %sFindings:%s\n", Bold, Reset))
	out.WriteString(fmt.Sprintf("    Total vulnerabilities: %d\n", vulnCount))
	out.WriteString(fmt.Sprintf("    Critical: %d\n", sevCounts["critical"]))
	out.WriteString(fmt.Sprintf("    High:     %d\n", sevCounts["high"]))
	out.WriteString(fmt.Sprintf("    Medium:   %d\n", sevCounts["medium"]))
	out.WriteString(fmt.Sprintf("    Low:      %d\n", sevCounts["low"]))
	out.WriteString(fmt.Sprintf("    Info:     %d\n", sevCounts["info"]))

	out.WriteString(fmt.Sprintf("\n  %sCharts:%s\n", Bold, Reset))
	DrawVulnBreakdown(sevCounts)

	if output != "" {
		writeErr := os.WriteFile(output, []byte(out.String()), 0644)
		if writeErr != nil {
			return fmt.Sprintf("  %sError writing report: %s%s\n", Red, writeErr, Reset)
		}
		out.WriteString(fmt.Sprintf("\n  %sReport saved to: %s%s\n", Green, output, Reset))
	}

	return out.String()
}

func (r *ReportConsoleIntegration) runVisualizeModule(opts map[string]string) string {
	chartType := opts["TYPE"]
	if chartType == "" {
		chartType = "pie"
	}

	sessionID := opts["SESSION"]

	sessions := GlobalSessions.Active()
	if len(sessions) == 0 {
		return fmt.Sprintf("  %sNo sessions to visualize%s\n", BrightBlack, Reset)
	}

	switch strings.ToLower(chartType) {
	case "pie":
		typeCount := map[string]int{}
		for _, s := range sessions {
			typeCount[s.Type]++
		}
		DrawPieChart("Sessions by Type", structToPie(typeCount, map[string]string{
			"autopwn":  Cyan,
			"exploit":  Red,
			"mass":     Yellow,
			"scan":     Green,
		}))

		if sessionID != "" {
			id, ok := parseInt(sessionID)
			if ok {
				s := GlobalSessions.Get(id)
				if s != nil && len(s.Data) > 0 {
					chartData := map[string]int{}
					for k, v := range s.Data {
						chartData[k] = len(v)
					}
					DrawPieChart(fmt.Sprintf("Session %d Data", id), structToPie(chartData, nil))
				}
			}
		}

	case "donut":
		stateCount := map[string]int{}
		for _, s := range GlobalSessions.List() {
			stateCount[s.State.String()]++
		}
		DrawDonutChart("Session States", structToPie(stateCount, map[string]string{
			"active": Green,
			"idle":   Yellow,
			"dead":   Red,
			"closed": BrightBlack,
		}))

	case "bar":
		targetData := make([]struct {
			Label string
			Value int
			Max   int
			Color string
		}, 0)
		for _, s := range sessions {
			targetData = append(targetData, struct {
				Label string
				Value int
				Max   int
				Color string
			}{Label: s.Target, Value: len(s.Data), Max: 20, Color: Cyan})
		}
		DrawHorizontalBar("Session Activity", targetData)

	default:
		return fmt.Sprintf("  %sUnknown chart type: %s (use pie/donut/bar)%s\n", Yellow, chartType, Reset)
	}

	return ""
}

func (r *ReportConsoleIntegration) runSummaryModule(opts map[string]string) string {
	sortBy := opts["SORT_BY"]
	if sortBy == "" {
		sortBy = "severity"
	}

	sessions := GlobalSessions.List()
	if len(sessions) == 0 {
		return fmt.Sprintf("  \n  %sExecutive Summary%s\n", Bold, Reset) +
			fmt.Sprintf("  %s\n", strings.Repeat("═", 40)) +
			fmt.Sprintf("  %sNo scan data available%s\n", BrightBlack, Reset)
	}

	var out strings.Builder
	out.WriteString(fmt.Sprintf("\n  %sExecutive Summary%s\n", Bold+Green, Reset))
	out.WriteString(fmt.Sprintf("  %s\n", strings.Repeat("═", 60)))
	out.WriteString(fmt.Sprintf("  Generated: %s\n", time.Now().Format(time.RFC1123)))
	out.WriteString(fmt.Sprintf("  Total Sessions: %d\n", len(sessions)))
	out.WriteString(fmt.Sprintf("  Active: %d\n", GlobalSessions.ActiveCount()))

	typeStats := map[string]int{}
	platformStats := map[string]int{}
	for _, s := range sessions {
		typeStats[s.Type]++
		if s.Platform != "" {
			platformStats[s.Platform]++
		}
	}

	out.WriteString("\n  Session Types:\n")
	for t, c := range typeStats {
		pct := float64(c) / float64(len(sessions)) * 100
		out.WriteString(fmt.Sprintf("    %-15s %3d (%5.1f%%)\n", t, c, pct))
	}

	out.WriteString("\n  Platforms:\n")
	for p, c := range platformStats {
		out.WriteString(fmt.Sprintf("    %-15s %d\n", p, c))
	}

	out.WriteString(fmt.Sprintf("\n  %sSession Details:%s\n", Bold, Reset))
	sortedSessions := make([]*Session, len(sessions))
	copy(sortedSessions, sessions)

	switch sortBy {
	case "target":
		sort.Slice(sortedSessions, func(i, j int) bool {
			return sortedSessions[i].Target < sortedSessions[j].Target
		})
	case "type":
		sort.Slice(sortedSessions, func(i, j int) bool {
			return sortedSessions[i].Type < sortedSessions[j].Type
		})
	default:
		sort.Slice(sortedSessions, func(i, j int) bool {
			return sortedSessions[i].State < sortedSessions[j].State
		})
	}

	for _, s := range sortedSessions {
		uptime := time.Since(s.CreatedAt).Round(time.Second)
		out.WriteString(fmt.Sprintf("  %-3d %-25s %-12s %-10s %s\n",
			s.ID, s.Target, s.Type, s.State.String(), uptime))
	}

	out.WriteString(fmt.Sprintf("\n  %sEnd of Summary%s\n\n", BrightBlack, Reset))
	return out.String()
}

func parseInt(s string) (int, bool) {
	if s == "" {
		return 0, false
	}
	var id int
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
		id = id*10 + int(c-'0')
	}
	return id, true
}

func ShowDashboard() {
	fmt.Printf("\n%s", Bold)
	fmt.Printf("  ╔══════════════════════════════════════╗\n")
	fmt.Printf("  ║        ALFANNAN DASHBOARD            ║\n")
	fmt.Printf("  ╚══════════════════════════════════════╝%s\n\n", Reset)

	sessions := GlobalSessions.List()

	typeCount := map[string]int{}
	stateCount := map[string]int{}
	for _, s := range sessions {
		typeCount[s.Type]++
		stateCount[s.State.String()]++
	}

	fmt.Printf("  %sSessions:%s\n", Bold, Reset)
	DrawPieChart("Session Types", structToPie(typeCount, map[string]string{
		"autopwn":  Cyan,
		"exploit":  Red,
		"mass":     Yellow,
		"scan":     Green,
	}))
	if len(stateCount) > 0 {
		DrawDonutChart("Session States", structToPie(stateCount, map[string]string{
			"active": Green,
			"idle":   Yellow,
			"dead":   Red,
			"closed": BrightBlack,
		}))
	}

	moduleCount := GlobalModules.Count()
	fmt.Printf("  %sModules Loaded: %d%s\n\n", Cyan+Bold, moduleCount, Reset)
}

func ShowSessionCharts() {
	sessions := GlobalSessions.Active()
	if len(sessions) == 0 {
		fmt.Printf("  %sNo active sessions%s\n", BrightBlack, Reset)
		return
	}

	typeCount := map[string]int{}
	for _, s := range sessions {
		typeCount[s.Type]++
	}
	DrawPieChart("Active Sessions", structToPie(typeCount, map[string]string{
		"autopwn":  Cyan,
		"exploit":  Red,
		"mass":     Yellow,
		"scan":     Green,
	}))
}

func init() {
	InitReportIntegration(GlobalConsole)
}
