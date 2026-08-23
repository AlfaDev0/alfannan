package cmd

import (
	"fmt"
	"strings"
	"time"

	"alfannan/scanner"
)

func printScanResults(r *scanner.ScanResult) {
	if r == nil {
		return
	}

	riskColor := riskColorCode(r.RiskScore)
	fmt.Printf("\n  Risk Score: \033[%sm%d/100\033[0m | Level: \033[%sm%s\033[0m\n",
		riskColor, r.RiskScore, riskColor, r.Severity)
	fmt.Printf("  Targets: %s | IP: %s\n", r.Target, r.IP)
	fmt.Printf("  Duration: %s | Open Ports: %d | Vulns: %d\n",
		r.Duration.Round(time.Second), r.OpenPorts, r.Vulns)
	if len(r.Technologies) > 0 {
		fmt.Printf("  Technologies: %s\n", strings.Join(r.Technologies, ", "))
	}
	if r.WAF != "" {
		fmt.Printf("  WAF: %s\n", r.WAF)
	}
	if r.HasSQLi {
		fmt.Printf("  [SQLi] Blind/Union/Error injection vectors detected\n")
	}
	if r.HasLFI {
		fmt.Printf("  [LFI] Local File Inclusion vectors detected\n")
	}
	if r.HasADVulns {
		fmt.Printf("  [AD] Active Directory vulnerabilities found\n")
	}
	if r.HasAPI {
		fmt.Printf("  [API] API endpoints discovered\n")
	}
	if r.HasCloud {
		fmt.Printf("  [Cloud] Cloud environment detected\n")
	}
	if r.SSLValid {
		fmt.Printf("  [SSL] Certificate valid\n")
	} else if r.SSLValid == false && r.SSLValid != r.SSLValid {
		fmt.Printf("  [SSL] No SSL information\n")
	}
	fmt.Printf("  Phases completed: %s\n", strings.Join(r.PhaseResults, " \u2192 "))
}

func riskColorCode(score int) string {
	switch {
	case score >= 80:
		return "31" // red
	case score >= 60:
		return "33" // yellow
	case score >= 40:
		return "36" // cyan
	case score >= 20:
		return "32" // green
	default:
		return "37" // white
	}
}

func portListFromPorts(ports []scanner.PortResult) []interface{} {
	result := make([]interface{}, len(ports))
	for i, p := range ports {
		result[i] = p.Port
	}
	return result
}

func scanSSLOnTarget(ip string, ports []scanner.PortResult, timeout int) *scanner.SSLResult {
	hasHTTPS := false
	for _, p := range ports {
		if p.Port == 443 {
			hasHTTPS = true
			break
		}
	}
	if !hasHTTPS {
		return nil
	}
	return scanner.ScanSSL(ip, 443, timeout)
}

func truncateStr(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

func sanitize(name string) string {
	return strings.NewReplacer(
		"/", "_", "\\", "_", ":", "_", "*", "_",
		"?", "_", "\"", "_", "<", "_", ">", "_", "|", "_",
	).Replace(name)
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// init removed: InitColors does not exist in core
