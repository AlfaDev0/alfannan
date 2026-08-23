package report

import (
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"time"

	"github.com/jung-kurt/gofpdf"
)

type CompliancePDFReport struct {
	Target        string
	Framework     string
	Date          time.Time
	Requirements  []ComplianceRequirement
	OverallScore  float64
	RiskLevel     string
	ExecutiveSummary string
	Findings      []string
	Recommendations []string
}

func GenerateCompliancePDF(report *CompliancePDFReport, outputPath string) error {
	if err := os.MkdirAll(filepath.Dir(outputPath), 0755); err != nil {
		return err
	}

	pdf := gofpdf.New("P", "mm", "A4", "")
	pdf.SetAutoPageBreak(true, 25)

	// Cover page
	pdf.AddPage()
	pdf.SetFillColor(10, 14, 23)
	pdf.Rect(0, 0, 210, 297, "F")

	pdf.SetTextColor(0, 212, 255)
	pdf.SetFont("Helvetica", "B", 36)
	pdf.Ln(60)
	pdf.CellFormat(190, 20, "Compliance Report", "", 1, "C", false, 0, "")
	pdf.Ln(5)
	pdf.SetFont("Helvetica", "", 14)
	pdf.SetTextColor(122, 154, 186)
	pdf.CellFormat(190, 8, fmt.Sprintf("Framework: %s", report.Framework), "", 1, "C", false, 0, "")
	pdf.CellFormat(190, 8, fmt.Sprintf("Target: %s", report.Target), "", 1, "C", false, 0, "")
	pdf.CellFormat(190, 8, fmt.Sprintf("Date: %s", report.Date.Format("2006-01-02")), "", 1, "C", false, 0, "")

	pdf.Ln(20)
	pdf.SetFont("Helvetica", "B", 48)
	pdf.SetTextColor(0, 255, 136)
	pdf.CellFormat(190, 20, fmt.Sprintf("%.1f%%", report.OverallScore), "", 1, "C", false, 0, "")
	pdf.SetFont("Helvetica", "", 16)
	pdf.SetTextColor(255, 170, 0)
	pdf.CellFormat(190, 10, fmt.Sprintf("Risk Level: %s", report.RiskLevel), "", 1, "C", false, 0, "")

	pdf.Ln(10)
	pdf.SetFont("Helvetica", "I", 10)
	pdf.SetTextColor(90, 122, 154)
	pdf.CellFormat(190, 6, "Alfannan Enterprise Security Platform", "", 1, "C", false, 0, "")
	pdf.CellFormat(190, 6, "Al-Wahsh-Lab | Palestine", "", 1, "C", false, 0, "")

	// Executive Summary
	pdf.AddPage()
	pdf.SetTextColor(0, 212, 255)
	pdf.SetFont("Helvetica", "B", 20)
	pdf.CellFormat(190, 15, "Executive Summary", "", 1, "L", false, 0, "")
	pdf.SetDrawColor(0, 212, 255)
	pdf.Line(10, pdf.GetY(), 200, pdf.GetY())
	pdf.Ln(8)

	pdf.SetTextColor(224, 230, 240)
	pdf.SetFont("Helvetica", "", 11)
	if report.ExecutiveSummary != "" {
		pdf.MultiCell(190, 6, report.ExecutiveSummary, "", "L", false)
	} else {
		pdf.MultiCell(190, 6, fmt.Sprintf("This compliance assessment evaluates the security posture of %s against the %s framework. A total of %d controls were assessed, achieving an overall compliance score of %.1f%%.", report.Target, report.Framework, len(report.Requirements), report.OverallScore), "", "L", false)
	}

	// Score bar
	pdf.Ln(10)
	pdf.SetFont("Helvetica", "B", 14)
	pdf.SetTextColor(255, 170, 0)
	pdf.CellFormat(190, 10, fmt.Sprintf("Overall Compliance: %.1f%%", report.OverallScore), "", 1, "L", false, 0, "")
	pdf.SetFillColor(26, 42, 62)
	pdf.Rect(10, pdf.GetY(), 190, 12, "F")
	barColor := [3]int{255, 68, 102}
	if report.OverallScore >= 80 {
		barColor = [3]int{0, 255, 136}
	} else if report.OverallScore >= 60 {
		barColor = [3]int{255, 170, 0}
	}
	pdf.SetFillColor(barColor[0], barColor[1], barColor[2])
	pdf.Rect(10, pdf.GetY(), 190*report.OverallScore/100, 12, "F")
	pdf.Ln(16)

	// Summary stats
	pdf.SetTextColor(122, 154, 186)
	passed, failed := 0, 0
	for _, r := range report.Requirements {
		if r.Status == "compliant" || r.Status == "passed" {
			passed++
		} else if r.Status == "non_compliant" || r.Status == "failed" {
			failed++
		}
	}

	pdf.SetFont("Helvetica", "", 12)
	if report.Findings != nil {
		pdf.SetTextColor(0, 212, 255)
		pdf.SetFont("Helvetica", "B", 14)
		pdf.CellFormat(190, 10, "Key Findings", "", 1, "L", false, 0, "")
		pdf.SetTextColor(224, 230, 240)
		pdf.SetFont("Helvetica", "", 10)
		for i, f := range report.Findings {
			if i >= 10 {
				break
			}
			pdf.CellFormat(190, 6, fmt.Sprintf("- %s", f), "", 1, "L", false, 0, "")
		}
	}
	pdf.Ln(8)

	if report.Recommendations != nil {
		pdf.SetTextColor(0, 212, 255)
		pdf.SetFont("Helvetica", "B", 14)
		pdf.CellFormat(190, 10, "Recommendations", "", 1, "L", false, 0, "")
		pdf.SetTextColor(224, 230, 240)
		pdf.SetFont("Helvetica", "", 10)
		for i, r := range report.Recommendations {
			if i >= 10 {
				break
			}
			pdf.CellFormat(190, 6, fmt.Sprintf("- %s", r), "", 1, "L", false, 0, "")
		}
	}

	// Control Details
	pdf.AddPage()
	pdf.SetTextColor(0, 212, 255)
	pdf.SetFont("Helvetica", "B", 20)
	pdf.CellFormat(190, 15, "Control Assessment", "", 1, "L", false, 0, "")
	pdf.SetDrawColor(0, 212, 255)
	pdf.Line(10, pdf.GetY(), 200, pdf.GetY())
	pdf.Ln(8)

	pdf.SetFont("Helvetica", "B", 10)
	pdf.SetFillColor(26, 42, 62)
	pdf.SetTextColor(122, 154, 186)
	headers := []string{"Control ID", "Title", "Status", "Severity"}
	colW := []float64{25, 85, 35, 25}
	for i, h := range headers {
		pdf.CellFormat(colW[i], 8, h, "1", 0, "C", true, 0, "")
	}
	pdf.Ln(-1)

	pdf.SetFont("Helvetica", "", 8)
	pdf.SetTextColor(224, 230, 240)
	for i, r := range report.Requirements {
		if i >= 50 {
			pdf.SetTextColor(122, 154, 186)
			pdf.SetFont("Helvetica", "I", 9)
			pdf.CellFormat(190, 8, fmt.Sprintf("... and %d more controls", len(report.Requirements)-50), "", 1, "L", false, 0, "")
			break
		}
		row := []string{r.ControlID, r.Title, r.Status, r.Severity}
		for j, cell := range row {
			if j == 2 {
				if cell == "compliant" || cell == "passed" {
					pdf.SetTextColor(0, 255, 136)
				} else if cell == "non_compliant" || cell == "failed" {
					pdf.SetTextColor(255, 68, 102)
				} else {
					pdf.SetTextColor(255, 170, 0)
				}
			} else {
				pdf.SetTextColor(224, 230, 240)
			}
			pdf.CellFormat(colW[j], 6, cell, "1", 0, "L", false, 0, "")
		}
		pdf.Ln(-1)
	}

	// Footer
	pdf.SetFont("Helvetica", "I", 8)
	pdf.SetTextColor(90, 122, 154)
	pdf.Ln(10)
	pdf.CellFormat(190, 6, fmt.Sprintf("Generated by Alfannan Enterprise | %s | %s", time.Now().Format("2006-01-02 15:04"), report.Target), "", 1, "C", false, 0, "")

	return pdf.OutputFileAndClose(outputPath)
}

// ─── HTML Executive Dashboard ─────────────────────────────────

type DashboardReport struct {
	Target        string
	Date          string
	RiskScore     int
	RiskLevel     string
	Duration      string
	Compliance    map[string]float64
	FindingsBySeverity map[string]int
	FindingsByType     map[string]int
	TopVulns      []VulnEntry
	ComplianceScore float64
}

const ExecutiveDashboardHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Executive Dashboard - Alfannan</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4"></script>
<style>
*{margin:0;padding:0;box-sizing:border-box;font-family:'Segoe UI',system-ui,sans-serif}
body{background:#0a0e17;color:#e0e6f0;padding:30px}
.header{display:flex;justify-content:space-between;align-items:center;margin-bottom:30px}
.header h1{font-size:24px;background:linear-gradient(90deg,#00d4ff,#0099ff);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
.header .meta{color:#5a7a9a;font-size:13px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:16px;margin-bottom:24px}
.card{background:linear-gradient(135deg,#111d2b,#0f1825);border:1px solid #1a2a3e;border-radius:12px;padding:20px}
.card h3{font-size:13px;color:#7a9aba;margin-bottom:6px}
.card .value{font-size:30px;font-weight:700}
.card .value.green{color:#00ff88}
.card .value.blue{color:#00d4ff}
.card .value.red{color:#ff4466}
.card .value.yellow{color:#ffaa00}
.charts{display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-bottom:24px}
.charts .card{padding:20px}
.charts .card h3{font-size:14px;color:#7a9aba;margin-bottom:12px}
@media(max-width:768px){.charts{grid-template-columns:1fr} body{padding:16px}}
table{width:100%;border-collapse:collapse;font-size:13px}
th{text-align:left;color:#7a9aba;font-weight:600;padding:10px 8px;border-bottom:1px solid #1e3050}
td{padding:8px;border-bottom:1px solid #1a2a3e}
.badge{display:inline-block;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:600}
.badge.critical{background:#ff446620;color:#ff4466}
.badge.high{background:#ffaa0020;color:#ffaa00}
.badge.medium{background:#00d4ff20;color:#00d4ff}
.badge.low{background:#5a7a9a20;color:#5a7a9a}
</style>
</head>
<body>
<div class="header">
  <div>
    <h1>⬡ Executive Dashboard</h1>
    <div class="meta">{{.Target}} · {{.Date}} · Duration: {{.Duration}}</div>
  </div>
  <div style="text-align:right">
    <div style="font-size:36px;font-weight:700;color:{{if ge .RiskScore 80}}#ff4466{{else if ge .RiskScore 60}}#ffaa00{{else}}#00ff88{{end}}">{{.RiskScore}}/100</div>
    <div style="color:#5a7a9a;font-size:13px;text-transform:uppercase">{{.RiskLevel}}</div>
  </div>
</div>

<div class="grid">
  <div class="card"><h3>Compliance Score</h3><div class="value green">{{printf "%.1f" .ComplianceScore}}%</div></div>
  <div class="card"><h3>Critical Vulns</h3><div class="value red">{{index .FindingsBySeverity "critical"}}</div></div>
  <div class="card"><h3>High Vulns</h3><div class="value yellow">{{index .FindingsBySeverity "high"}}</div></div>
  <div class="card"><h3>Total Vulns</h3><div class="value blue">{{.FindingsBySeverity.total}}</div></div>
</div>

<div class="charts">
  <div class="card"><h3>Findings by Severity</h3><canvas id="sevChart" height="200"></canvas></div>
  <div class="card"><h3>Compliance by Framework</h3><canvas id="compChart" height="200"></canvas></div>
</div>

<h2 style="font-size:16px;color:#7a9aba;margin-bottom:12px">Top Vulnerabilities</h2>
<table>
<tr><th>Type</th><th>Severity</th><th>URL</th><th>Detail</th></tr>
{{range .TopVulns}}<tr><td>{{.Type}}</td><td><span class="badge {{.Severity}}">{{.Severity}}</span></td><td style="color:#4a6a8a;font-size:12px">{{.URL}}</td><td>{{.Detail}}</td></tr>{{end}}
</table>

<script>
new Chart(document.getElementById('sevChart'),{type:'doughnut',data:{labels:['Critical','High','Medium','Low'],datasets:[{data:[{{index .FindingsBySeverity "critical"}},{{index .FindingsBySeverity "high"}},{{index .FindingsBySeverity "medium"}},{{index .FindingsBySeverity "low"}}],backgroundColor:['#ff4466','#ffaa00','#00d4ff','#5a7a9a']}]},options:{plugins:{legend:{labels:{color:'#7a9aba'}}}}});
new Chart(document.getElementById('compChart'),{type:'bar',data:{labels:[{{range $k,$v := .Compliance}}"{{$k}}",{{end}}],datasets:[{label:'Compliance %',data:[{{range $k,$v := .Compliance}}{{$v}},{{end}}],backgroundColor:'#00d4ff'}]},options:{scales:{y:{beginAtZero:true,max:100,grid:{color:'#1a2a3e'},ticks:{color:'#5a7a9a'}},x:{grid:{display:false},ticks:{color:'#7a9aba'}}},plugins:{legend:{labels:{color:'#7a9aba'}}}}});
</script>
</body>
</html>`

func GenerateExecutiveDashboard(outputPath string, report *DashboardReport) error {
	if err := os.MkdirAll(filepath.Dir(outputPath), 0755); err != nil {
		return err
	}
	if report.FindingsBySeverity == nil {
		report.FindingsBySeverity = map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "total": 0}
	}
	if report.Compliance == nil {
		report.Compliance = map[string]float64{"PCI DSS": 0, "ISO 27001": 0, "HIPAA": 0, "NIST": 0}
	}
	total := report.FindingsBySeverity["critical"] + report.FindingsBySeverity["high"] + report.FindingsBySeverity["medium"] + report.FindingsBySeverity["low"]
	report.FindingsBySeverity["total"] = total

	tmpl := template.Must(template.New("dashboard").Parse(ExecutiveDashboardHTML))
	f, err := os.Create(outputPath)
	if err != nil {
		return err
	}
	defer f.Close()
	return tmpl.Execute(f, report)
}
