package report

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/jung-kurt/gofpdf"
)

type ComplianceItem struct {
	Ref         string
	Name        string
	Description string
	Status      string
	Framework   string
	Category    string
}

type ScanResult struct {
	Target              string
	Date                time.Time
	Duration            string
	RiskScore           int
	TotalVulns          int
	Vulns               []VulnEntry
	Ports               []string
	WAFs                []string
	Recommendations     []string
	Compliance          []ComplianceItem
	ComplianceFrameworks []string
}

func (r *ScanResult) GetComplianceByFramework(fw string) []ComplianceItem {
	items := []ComplianceItem{}
	for _, c := range r.Compliance {
		if c.Framework == fw {
			items = append(items, c)
		}
	}
	if len(items) == 0 {
		items = append(items, ComplianceItem{
			Ref:         "N/A",
			Name:        fw,
			Description: "Run a compliance scan to populate this section",
			Status:      "MANUAL",
			Framework:   fw,
		})
	}
	return items
}

type VulnEntry struct {
	Type       string
	Severity   string
	Detail     string
	URL        string
	Confidence int
	Mitigation string
	Port       int
}

func severityColor(severity string) (r, g, b int) {
	switch severity {
	case "Critical", "critical":
		return 139, 0, 0
	case "High", "high":
		return 255, 140, 0
	case "Medium", "medium":
		return 255, 215, 0
	case "Low", "low":
		return 0, 102, 204
	default:
		return 100, 100, 100
	}
}

func riskColor(score int) (r, g, b int) {
	switch {
	case score >= 80:
		return 139, 0, 0
	case score >= 60:
		return 255, 140, 0
	case score >= 40:
		return 255, 215, 0
	case score >= 20:
		return 0, 102, 204
	default:
		return 34, 139, 34
	}
}

func GeneratePDFReport(result *ScanResult, outputPath string) error {
	pdf := gofpdf.New("P", "mm", "A4", "")
	pdf.SetAutoPageBreak(true, 25)
	pdf.SetMargins(15, 15, 15)

	tr := pdf.UnicodeTranslatorFromDescriptor("")

	headerText := "Alfannan - Confidential Security Report"

	pdf.SetHeaderFunc(func() {
		pdf.SetFont("Helvetica", "I", 8)
		pdf.SetTextColor(100, 100, 100)
		pdf.CellFormat(0, 5, headerText, "", 1, "C", false, 0, "")
		pdf.Line(15, 12, 195, 12)
	})

	pdf.SetFooterFunc(func() {
		pdf.SetY(-15)
		pdf.SetFont("Helvetica", "I", 8)
		pdf.SetTextColor(128, 128, 128)
		pdf.CellFormat(0, 10, fmt.Sprintf("Page %d / {nb}", pdf.PageNo()), "", 0, "C", false, 0, "")
	})

	pdf.AliasNbPages("")

	pageW, _ := pdf.GetPageSize()
	margin := 15.0
	bodyW := pageW - 2*margin

	// === Cover Page ===
	pdf.AddPage()
	pdf.SetY(60)
	pdf.SetFont("Helvetica", "B", 28)
	pdf.SetTextColor(10, 10, 30)
	pdf.CellFormat(0, 15, tr("Alfannan"), "", 1, "C", false, 0, "")
	pdf.SetFont("Helvetica", "", 16)
	pdf.SetTextColor(60, 60, 80)
	pdf.CellFormat(0, 10, tr("Security Assessment Report"), "", 1, "C", false, 0, "")

	pdf.Ln(10)
	pdf.SetDrawColor(212, 175, 55)
	pdf.SetLineWidth(0.5)
	pdf.Line(60, pdf.GetY(), 150, pdf.GetY())

	pdf.Ln(10)
	pdf.SetFont("Helvetica", "", 12)
	pdf.SetTextColor(80, 80, 100)
	pdf.CellFormat(0, 8, tr("Target: ")+result.Target, "", 1, "C", false, 0, "")
	dateStr := result.Date.Format("January 2, 2006")
	pdf.CellFormat(0, 8, tr("Date: ")+dateStr, "", 1, "C", false, 0, "")
	pdf.CellFormat(0, 8, tr("Duration: ")+result.Duration, "", 1, "C", false, 0, "")

	pdf.Ln(15)
	pdf.SetFont("Helvetica", "I", 10)
	pdf.SetTextColor(120, 120, 140)
	pdf.CellFormat(0, 7, tr("Ahmed Ayman Fikry | Al-Wahsh-Lab"), "", 1, "C", false, 0, "")

	// === Summary Page ===
	pdf.AddPage()
	pdf.SetFont("Helvetica", "B", 18)
	pdf.SetTextColor(10, 10, 30)
	pdf.CellFormat(0, 12, tr("Executive Summary"), "", 1, "L", false, 0, "")
	pdf.SetDrawColor(212, 175, 55)
	pdf.SetLineWidth(0.5)
	pdf.Line(15, pdf.GetY()+1, 195, pdf.GetY()+1)
	pdf.Ln(8)

	riskR, riskG, riskB := riskColor(result.RiskScore)
	pdf.SetFillColor(240, 240, 248)
	pdf.SetFont("Helvetica", "", 10)

	summaryData := []struct {
		label string
		value string
		color []int
	}{
		{tr("Risk Score"), fmt.Sprintf("%d / 100", result.RiskScore), []int{riskR, riskG, riskB}},
		{tr("Vulnerabilities"), fmt.Sprintf("%d", result.TotalVulns), []int{50, 50, 70}},
		{tr("Open Ports"), fmt.Sprintf("%d", len(result.Ports)), []int{50, 50, 70}},
		{tr("WAF Detected"), fmt.Sprintf("%d", len(result.WAFs)), []int{50, 50, 70}},
		{tr("Scan Duration"), result.Duration, []int{50, 50, 70}},
	}

	for _, d := range summaryData {
		pdf.SetFillColor(240, 240, 248)
		pdf.Rect(15, pdf.GetY(), bodyW, 10, "F")
		pdf.SetFont("Helvetica", "B", 10)
		pdf.SetTextColor(60, 60, 80)
		pdf.CellFormat(70, 10, d.label, "", 0, "L", false, 0, "")
		pdf.SetFont("Helvetica", "B", 10)
		pdf.SetTextColor(d.color[0], d.color[1], d.color[2])
		pdf.CellFormat(0, 10, d.value, "", 1, "R", false, 0, "")
		pdf.Ln(1)
	}

	// Ports list
	if len(result.Ports) > 0 {
		pdf.Ln(5)
		pdf.SetFont("Helvetica", "B", 12)
		pdf.SetTextColor(10, 10, 30)
		pdf.CellFormat(0, 10, tr("Open Ports"), "", 1, "L", false, 0, "")
		pdf.SetFont("Helvetica", "", 9)
		pdf.SetTextColor(60, 60, 80)
		line := ""
		for i, p := range result.Ports {
			if i > 0 {
				line += ", "
			}
			line += p
		}
		pdf.MultiCell(bodyW, 5, tr(line), "", "L", false)
	}

	// WAFs list
	if len(result.WAFs) > 0 {
		pdf.Ln(3)
		pdf.SetFont("Helvetica", "B", 12)
		pdf.SetTextColor(10, 10, 30)
		pdf.CellFormat(0, 10, tr("Detected WAFs"), "", 1, "L", false, 0, "")
		pdf.SetFont("Helvetica", "", 9)
		pdf.SetTextColor(60, 60, 80)
		for _, w := range result.WAFs {
			pdf.CellFormat(0, 5, "- "+tr(w), "", 1, "L", false, 0, "")
		}
	}

	// === Vulnerabilities Page ===
	if len(result.Vulns) > 0 {
		for _, v := range result.Vulns {
			if pdf.GetY() > 240 {
				pdf.AddPage()
			}

			sevR, sevG, sevB := severityColor(v.Severity)

			// Severity bar
			pdf.SetFillColor(sevR, sevG, sevB)
			pdf.Rect(15, pdf.GetY(), bodyW, 6, "F")
			pdf.SetFont("Helvetica", "B", 9)
			pdf.SetTextColor(255, 255, 255)
			pdf.CellFormat(bodyW-2, 6, "  "+tr(v.Severity), "", 1, "L", false, 0, "")

			// Box background
			pdf.SetFillColor(248, 248, 255)
			pdf.Rect(15, pdf.GetY(), bodyW, 0.5, "F")

			pdf.SetFont("Helvetica", "B", 10)
			pdf.SetTextColor(30, 30, 50)
			pdf.CellFormat(0, 7, "  "+tr(v.Type), "", 1, "L", false, 0, "")

			pdf.SetX(17)
			pdf.SetFont("Helvetica", "", 9)
			pdf.SetTextColor(60, 60, 80)
			pdf.MultiCell(bodyW-4, 5, tr(v.Detail), "", "L", false)

			if v.URL != "" {
				pdf.SetX(17)
				pdf.SetFont("Helvetica", "", 8)
				pdf.SetTextColor(30, 100, 200)
				pdf.CellFormat(0, 5, tr("URL: ")+v.URL, "", 1, "L", false, 0, "")
			}

			if v.Confidence > 0 {
				pdf.SetX(17)
				pdf.SetFont("Helvetica", "", 8)
				pdf.SetTextColor(80, 80, 100)
				pdf.CellFormat(0, 5, fmt.Sprintf(tr("Confidence: %d%%"), v.Confidence), "", 1, "L", false, 0, "")
			}

			if v.Mitigation != "" {
				pdf.SetX(17)
				pdf.SetFont("Helvetica", "I", 8)
				pdf.SetTextColor(34, 139, 34)
				pdf.MultiCell(bodyW-4, 4, tr("Mitigation: ")+v.Mitigation, "", "L", false)
			}

			// Separator
			pdf.SetDrawColor(220, 220, 230)
			pdf.Line(15, pdf.GetY()+2, 195, pdf.GetY()+2)
			pdf.Ln(5)
		}
	}

	// === Recommendations Page ===
	if len(result.Recommendations) > 0 {
		if pdf.GetY() > 220 {
			pdf.AddPage()
		}
		pdf.SetFont("Helvetica", "B", 18)
		pdf.SetTextColor(10, 10, 30)
		pdf.CellFormat(0, 12, tr("Recommendations"), "", 1, "L", false, 0, "")
		pdf.SetDrawColor(212, 175, 55)
		pdf.SetLineWidth(0.5)
		pdf.Line(15, pdf.GetY()+1, 195, pdf.GetY()+1)
		pdf.Ln(8)

		for i, rec := range result.Recommendations {
			if pdf.GetY() > 250 {
				pdf.AddPage()
			}
			pdf.SetFont("Helvetica", "B", 10)
			pdf.SetTextColor(40, 40, 60)
			pdf.CellFormat(8, 7, fmt.Sprintf("%d.", i+1), "", 0, "L", false, 0, "")
			pdf.SetFont("Helvetica", "", 10)
			pdf.SetTextColor(60, 60, 80)
			pdf.MultiCell(bodyW-8, 5, tr(rec), "", "L", false)
			pdf.Ln(2)
		}
	}

	// === Compliance Section ===
	if len(result.Compliance) > 0 || len(result.ComplianceFrameworks) > 0 {
		pdf.AddPage()
		pdf.SetFont("Helvetica", "B", 18)
		pdf.SetTextColor(10, 10, 30)
		pdf.CellFormat(0, 12, tr("Compliance Assessment"), "", 1, "L", false, 0, "")
		pdf.SetDrawColor(212, 175, 55)
		pdf.SetLineWidth(0.5)
		pdf.Line(15, pdf.GetY()+1, 195, pdf.GetY()+1)
		pdf.Ln(8)

		frameworks := []string{}
		if len(result.ComplianceFrameworks) > 0 {
			frameworks = result.ComplianceFrameworks
		} else {
			frameworks = []string{"PCI DSS", "SWIFT CSCF", "PSD2", "Basel III", "PCI PIN"}
		}

		for _, fw := range frameworks {
			if pdf.GetY() > 250 {
				pdf.AddPage()
			}
			pdf.SetFont("Helvetica", "B", 13)
			pdf.SetTextColor(30, 30, 50)
			pdf.SetFillColor(235, 235, 245)
			pdf.Rect(15, pdf.GetY(), bodyW, 8, "F")
			pdf.CellFormat(0, 8, "  "+fw, "", 1, "L", false, 0, "")
			pdf.Ln(2)

			complianceItems := result.GetComplianceByFramework(fw)
			for _, item := range complianceItems {
				if pdf.GetY() > 260 {
					pdf.AddPage()
				}
				statusColor := []int{34, 139, 34}
				statusLabel := "PASS"
				if item.Status == "FAIL" {
					statusColor = []int{180, 30, 30}
					statusLabel = "FAIL"
				} else if item.Status == "WARN" {
					statusColor = []int{200, 150, 0}
					statusLabel = "WARN"
				} else if item.Status == "MANUAL" {
					statusColor = []int{100, 100, 120}
					statusLabel = "REVIEW"
				}

				pdf.SetFont("Helvetica", "B", 9)
				pdf.SetTextColor(50, 50, 70)
				pdf.CellFormat(30, 5, "  "+item.Ref, "", 0, "L", false, 0, "")
				pdf.SetFont("Helvetica", "", 9)
				pdf.SetTextColor(60, 60, 80)
				pdf.CellFormat(bodyW-50, 5, item.Name, "", 0, "L", false, 0, "")
				pdf.SetFont("Helvetica", "B", 9)
				pdf.SetTextColor(statusColor[0], statusColor[1], statusColor[2])
				pdf.CellFormat(20, 5, statusLabel, "", 1, "R", false, 0, "")

				pdf.SetX(17)
				pdf.SetFont("Helvetica", "I", 8)
				pdf.SetTextColor(100, 100, 120)
				pdf.MultiCell(bodyW-4, 4, item.Description, "", "L", false)
				pdf.Ln(2)
			}

			if len(complianceItems) == 0 {
				pdf.SetFont("Helvetica", "I", 9)
				pdf.SetTextColor(100, 100, 120)
				pdf.CellFormat(0, 6, "  No assessment data for "+fw, "", 1, "L", false, 0, "")
				pdf.Ln(2)
			}
		}

		// Compliance summary table
		pdf.Ln(5)
		pdf.SetFont("Helvetica", "B", 12)
		pdf.SetTextColor(10, 10, 30)
		pdf.CellFormat(0, 10, tr("Compliance Summary"), "", 1, "L", false, 0, "")

		totalCompliance := len(result.Compliance)
		passed := 0
		for _, c := range result.Compliance {
			if c.Status == "PASS" || c.Status == "PASSED" {
				passed++
			}
		}
		pct := 0.0
		if totalCompliance > 0 {
			pct = float64(passed) / float64(totalCompliance) * 100
		}
		cColor := []int{180, 30, 30}
		if pct >= 80 {
			cColor = []int{34, 139, 34}
		} else if pct >= 50 {
			cColor = []int{200, 150, 0}
		}
		pdf.SetFillColor(240, 240, 248)
		pdf.Rect(15, pdf.GetY(), bodyW, 10, "F")
		pdf.SetFont("Helvetica", "B", 10)
		pdf.SetTextColor(60, 60, 80)
		pdf.CellFormat(70, 10, "  Compliance Rate", "", 0, "L", false, 0, "")
		pdf.SetFont("Helvetica", "B", 12)
		pdf.SetTextColor(cColor[0], cColor[1], cColor[2])
		pdf.CellFormat(0, 10, fmt.Sprintf("%.0f%% (%d/%d)", pct, passed, totalCompliance), "", 1, "R", false, 0, "")
	}

	// === Closing Page ===
	pdf.AddPage()
	pdf.SetY(80)
	pdf.SetFont("Helvetica", "B", 18)
	pdf.SetTextColor(10, 10, 30)
	pdf.CellFormat(0, 12, tr("Closing Statement"), "", 1, "C", false, 0, "")
	pdf.SetDrawColor(212, 175, 55)
	pdf.SetLineWidth(0.5)
	pdf.Line(60, pdf.GetY()+1, 150, pdf.GetY()+1)
	pdf.Ln(10)

	pdf.SetFont("Helvetica", "", 10)
	pdf.SetTextColor(60, 60, 80)
	disclaimer := tr("This report is confidential and intended solely for the named recipient. The findings reflect the security posture at the time of assessment and may change over time. Unauthorized distribution or reproduction is prohibited.")
	pdf.MultiCell(bodyW, 6, disclaimer, "", "C", false)

	pdf.Ln(15)
	pdf.SetFont("Helvetica", "B", 11)
	pdf.SetTextColor(10, 10, 30)
	pdf.CellFormat(0, 7, tr("Ahmed Ayman Fikry"), "", 1, "C", false, 0, "")
	pdf.SetFont("Helvetica", "", 10)
	pdf.SetTextColor(100, 100, 120)
	pdf.CellFormat(0, 6, tr("Al-Wahsh-Lab | Palestine"), "", 1, "C", false, 0, "")
	pdf.CellFormat(0, 6, tr("Phone: +20 10 36795229"), "", 1, "C", false, 0, "")
	pdf.CellFormat(0, 6, tr("Email: ahmedaymanfikry@gmail.com"), "", 1, "C", false, 0, "")

	pdf.Ln(10)
	pdf.SetDrawColor(200, 200, 210)
	pdf.Line(40, pdf.GetY(), 170, pdf.GetY())
	pdf.Ln(5)
	pdf.SetFont("Helvetica", "I", 8)
	pdf.SetTextColor(150, 150, 160)
	pdf.MultiCell(bodyW, 4, tr("Generated by Alfannan Security Framework"), "", "C", false)

	// Save
	if err := os.MkdirAll(filepath.Dir(outputPath), 0755); err != nil {
		return fmt.Errorf("create output dir: %w", err)
	}

	if err := pdf.OutputFileAndClose(outputPath); err != nil {
		return fmt.Errorf("write pdf: %w", err)
	}

	return nil
}
