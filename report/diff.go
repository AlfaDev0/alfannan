package report

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type DiffChangeType string

const (
	DiffNew    DiffChangeType = "NEW"
	DiffFixed  DiffChangeType = "FIXED"
	DiffEsc    DiffChangeType = "ESCALATED"
	DiffRed    DiffChangeType = "REDUCED_CRITICALITY"
	DiffUnchanged DiffChangeType = "UNCHANGED"
)

type DiffEntry struct {
	VulnID       string         `json:"vuln_id"`
	Type         string         `json:"type"`
	Description  string         `json:"description"`
	OldSeverity  string         `json:"old_severity"`
	NewSeverity  string         `json:"new_severity"`
	Change       DiffChangeType `json:"change"`
	Port         int            `json:"port"`
	Target       string         `json:"target"`
}

type DiffReport struct {
	Target        string       `json:"target"`
	OldScanDate   string       `json:"old_scan_date"`
	NewScanDate   string       `json:"new_scan_date"`
	OldRiskScore  int          `json:"old_risk_score"`
	NewRiskScore  int          `json:"new_risk_score"`
	OldTotal      int          `json:"old_total"`
	NewTotal      int          `json:"new_total"`
	Changes       []DiffEntry `json:"changes"`
	NewFindings   int          `json:"new_findings"`
	FixedFindings int          `json:"fixed_findings"`
}

func NewDiffReport(target string) *DiffReport {
	return &DiffReport{
		Target:  target,
		Changes: make([]DiffEntry, 0),
	}
}

func (d *DiffReport) Compute(oldScan, newScan *ScanResult) {
	d.OldScanDate = oldScan.Date.Format("2006-01-02")
	d.NewScanDate = newScan.Date.Format("2006-01-02")
	d.OldRiskScore = oldScan.RiskScore
	d.NewRiskScore = newScan.RiskScore

	oldMap := map[string]*VulnEntry{}
	for i, v := range oldScan.Vulns {
		key := fmt.Sprintf("%s|%s", v.Type, v.Detail)
		oldMap[key] = &oldScan.Vulns[i]
	}
	d.OldTotal = len(oldScan.Vulns)

	newMap := map[string]*VulnEntry{}
	for i, v := range newScan.Vulns {
		key := fmt.Sprintf("%s|%s", v.Type, v.Detail)
		newMap[key] = &newScan.Vulns[i]
	}
	d.NewTotal = len(newScan.Vulns)

	for key, ov := range oldMap {
		if _, exists := newMap[key]; !exists {
			d.Changes = append(d.Changes, DiffEntry{
				VulnID:      ov.Type,
				Type:        ov.Type,
				Description: ov.Detail,
				OldSeverity: ov.Severity,
				Change:      DiffFixed,
				Target:      oldScan.Target,
			})
			d.FixedFindings++
		}
	}

	for key, nv := range newMap {
		if ov, exists := oldMap[key]; exists {
			if sevScore(ov.Severity) < sevScore(nv.Severity) {
				d.Changes = append(d.Changes, DiffEntry{
					VulnID: nv.Type, Type: nv.Type, Description: nv.Detail,
					OldSeverity: ov.Severity, NewSeverity: nv.Severity,
					Change: DiffEsc, Target: newScan.Target,
				})
			} else if sevScore(ov.Severity) > sevScore(nv.Severity) {
				d.Changes = append(d.Changes, DiffEntry{
					VulnID: nv.Type, Type: nv.Type, Description: nv.Detail,
					OldSeverity: ov.Severity, NewSeverity: nv.Severity,
					Change: DiffRed, Target: newScan.Target,
				})
			}
		} else {
			d.Changes = append(d.Changes, DiffEntry{
				VulnID: nv.Type, Type: nv.Type, Description: nv.Detail,
				NewSeverity: nv.Severity,
				Change: DiffNew, Target: newScan.Target,
			})
			d.NewFindings++
		}
	}
}

func (d *DiffReport) Summary() string {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("\n  ═══ Diff Report: %s ═══\n", d.Target))
	sb.WriteString(fmt.Sprintf("  %s → %s\n", d.OldScanDate, d.NewScanDate))
	sb.WriteString(fmt.Sprintf("  Risk Score: %d → %d (%+d)\n", d.OldRiskScore, d.NewRiskScore, d.NewRiskScore-d.OldRiskScore))
	sb.WriteString(fmt.Sprintf("  Total Vulns: %d → %d (%+d)\n", d.OldTotal, d.NewTotal, d.NewTotal-d.OldTotal))
	sb.WriteString(fmt.Sprintf("  New: %d  Fixed: %d  Escalated: %d  Reduced: %d\n\n",
		d.NewFindings, d.FixedFindings,
		countChanges(d.Changes, DiffEsc),
		countChanges(d.Changes, DiffRed)))

	if len(d.Changes) > 0 {
		sb.WriteString("  Changes:\n")
		for _, c := range d.Changes {
			icon := map[DiffChangeType]string{DiffNew: "+", DiffFixed: "-", DiffEsc: "↑", DiffRed: "↓"}[c.Change]
			sb.WriteString(fmt.Sprintf("    %s [%s] %s", icon, c.Change, c.Type))
			if c.Port > 0 {
				sb.WriteString(fmt.Sprintf(" (port %d)", c.Port))
			}
			if c.OldSeverity != "" || c.NewSeverity != "" {
				sb.WriteString(fmt.Sprintf(": %s → %s", c.OldSeverity, c.NewSeverity))
			}
			sb.WriteString("\n")
		}
	}
	return sb.String()
}

func (d *DiffReport) SaveJSON(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	return enc.Encode(d)
}

func (d *DiffReport) SaveHTML(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	riskClass := "green"
	if d.NewRiskScore >= 60 {
		riskClass = "red"
	} else if d.NewRiskScore >= 30 {
		riskClass = "orange"
	}

	html := fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Diff Report - %s</title>
<style>
body { font-family: 'Segoe UI', Tahoma, sans-serif; margin: 30px; background: #f5f5f5; color: #333; }
.container { max-width: 1000px; margin: 0 auto; background: white; padding: 30px; border-radius: 8px; box-shadow: 0 2px 8px rgba(0,0,0,0.1); }
h1 { color: #1a1a2e; border-bottom: 2px solid #d4af37; padding-bottom: 10px; }
.meta { color: #666; margin: 10px 0; }
.risk-score { display: inline-block; padding: 8px 20px; border-radius: 4px; color: white; font-weight: bold; font-size: 18px; }
.green { background: #228b22; }
.orange { background: #cc8800; }
.red { background: #b22222; }
.stats { display: flex; gap: 20px; margin: 20px 0; flex-wrap: wrap; }
.stat { background: #f8f9fa; padding: 15px; border-radius: 6px; flex: 1; min-width: 120px; text-align: center; }
.stat-value { font-size: 24px; font-weight: bold; }
.stat-label { font-size: 12px; color: #666; text-transform: uppercase; }
.new { color: #b22222; }
.fixed { color: #228b22; }
.escalated { color: #cc6600; }
.reduced { color: #0066cc; }
table { width: 100%%; border-collapse: collapse; margin-top: 20px; }
th { background: #1a1a2e; color: white; padding: 10px; text-align: left; }
td { padding: 10px; border-bottom: 1px solid #eee; }
tr:hover { background: #f0f0f0; }
.badge { display: inline-block; padding: 2px 8px; border-radius: 3px; color: white; font-size: 11px; }
.badge-new { background: #b22222; }
.badge-fixed { background: #228b22; }
.badge-esc { background: #cc6600; }
.badge-red { background: #0066cc; }
</style>
</head>
<body>
<div class="container">
<h1>Diff Report: %s</h1>
<div class="meta">%s → %s</div>
<div class="risk-score %s">Risk Score: %d → %d (%+d)</div>
<div class="stats">
<div class="stat"><div class="stat-value">%d</div><div class="stat-label">New</div></div>
<div class="stat"><div class="stat-value">%d</div><div class="stat-label">Fixed</div></div>
<div class="stat"><div class="stat-value">%d</div><div class="stat-label">Escalated</div></div>
<div class="stat"><div class="stat-value">%d</div><div class="stat-label">Reduced</div></div>
</div>
<table>
<tr><th>Change</th><th>Type</th><th>Port</th><th>Severity Change</th></tr>
%s
</table>
</div>
</body>
</html>`,
		d.Target, d.Target,
		d.OldScanDate, d.NewScanDate,
		riskClass, d.OldRiskScore, d.NewRiskScore, d.NewRiskScore-d.OldRiskScore,
		d.NewFindings, d.FixedFindings,
		countChanges(d.Changes, DiffEsc),
		countChanges(d.Changes, DiffRed),
		d.renderTableRows())

	_, err = f.WriteString(html)
	return err
}

func (d *DiffReport) renderTableRows() string {
	var rows strings.Builder
	for _, c := range d.Changes {
		badgeClass := map[DiffChangeType]string{
			DiffNew: "badge-new", DiffFixed: "badge-fixed",
			DiffEsc: "badge-esc", DiffRed: "badge-red",
		}[c.Change]
		sevChange := ""
		if c.OldSeverity != "" || c.NewSeverity != "" {
			sevChange = fmt.Sprintf("%s → %s", c.OldSeverity, c.NewSeverity)
		}
		rows.WriteString(fmt.Sprintf(
			`<tr><td><span class="badge %s">%s</span></td><td>%s</td><td>%d</td><td>%s</td></tr>`+"\n",
			badgeClass, string(c.Change), c.Type, c.Port, sevChange))
	}
	return rows.String()
}

func countChanges(changes []DiffEntry, ct DiffChangeType) int {
	count := 0
	for _, c := range changes {
		if c.Change == ct {
			count++
		}
	}
	return count
}

func sevScore(s string) int {
	switch s {
	case "Critical":
		return 5
	case "High":
		return 4
	case "Medium":
		return 3
	case "Low":
		return 2
	case "Informational":
		return 1
	}
	return 0
}

func LoadScanResult(path string) (*ScanResult, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var sr ScanResult
	if err := json.Unmarshal(data, &sr); err != nil {
		return nil, err
	}
	return &sr, nil
}

func GenerateDiffReport(oldPath, newPath, outputDir string) (*DiffReport, error) {
	oldScan, err := LoadScanResult(oldPath)
	if err != nil {
		return nil, fmt.Errorf("load old scan: %w", err)
	}
	newScan, err := LoadScanResult(newPath)
	if err != nil {
		return nil, fmt.Errorf("load new scan: %w", err)
	}
	dr := NewDiffReport(newScan.Target)
	dr.Compute(oldScan, newScan)

	ts := time.Now().Format("20060102_150405")
	if err := dr.SaveJSON(filepath.Join(outputDir, fmt.Sprintf("diff_%s.json", ts))); err != nil {
		return nil, fmt.Errorf("save json: %w", err)
	}
	if err := dr.SaveHTML(filepath.Join(outputDir, fmt.Sprintf("diff_%s.html", ts))); err != nil {
		return nil, fmt.Errorf("save html: %w", err)
	}
	return dr, nil
}
