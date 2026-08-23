package report

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/jung-kurt/gofpdf"
)

type ExecutiveReport struct {
	CompanyName    string
	AssessmentDate time.Time
	Target         string
	RiskScore      int
	RiskLevel      string
	TotalVulns     int
	CriticalVulns  int
	HighVulns      int
	MediumVulns    int
	LowVulns       int
	CompliancePct  float64
	OpenPorts      int
	WAFsDetected   []string
	Summary        string
	KeyFindings    []ExecutiveFinding
	ComplianceGaps []string
	Recommendations []ExecutiveRecommendation
	Language       string
	AuthorName     string
	AuthorContact  string
	AuthorTitle    string
	CompanyLogo    string
}

type ExecutiveFinding struct {
	Title       string
	Severity    string
	Impact      string
	Likelihood  string
	Description string
	Department  string
}

type ExecutiveRecommendation struct {
	Priority    string
	Title       string
	Description string
	Timeline    string
	Department  string
}

func NewExecutiveReport(target string) *ExecutiveReport {
	return &ExecutiveReport{
		CompanyName:    "Client Organization",
		AssessmentDate: time.Now(),
		Target:         target,
		Language:       "en",
		AuthorName:     "Ahmed Ayman Fikry",
		AuthorContact:  "+20 10 36795229",
		AuthorTitle:    "Lead Security Engineer",
		Summary:        "Al-Fannan conducted a comprehensive security assessment of the target environment. The assessment included vulnerability scanning, exploitation testing, and compliance verification against industry standards.",
	}
}

func (er *ExecutiveReport) RiskSummary() string {
	if er.RiskLevel == "" {
		switch {
		case er.RiskScore >= 80:
			er.RiskLevel = "Critical"
		case er.RiskScore >= 60:
			er.RiskLevel = "High"
		case er.RiskScore >= 40:
			er.RiskLevel = "Medium"
		case er.RiskScore >= 20:
			er.RiskLevel = "Low"
		default:
			er.RiskLevel = "Informational"
		}
	}
	return er.RiskLevel
}

func (er *ExecutiveReport) GenerateBoardReport(outputPath string) error {
	pdf := gofpdf.New("P", "mm", "A4", "")
	pdf.SetAutoPageBreak(true, 25)
	pdf.SetMargins(15, 15, 15)

	tr := pdf.UnicodeTranslatorFromDescriptor("")
	isAr := er.Language == "ar"

	pdf.SetHeaderFunc(func() {
		pdf.SetFont("Helvetica", "I", 7)
		pdf.SetTextColor(120, 120, 140)
		pdf.CellFormat(0, 4, "Al-Fannan | Board-Level Security Report | Confidential", "", 1, "R", false, 0, "")
		pdf.SetDrawColor(200, 200, 210)
		pdf.Line(15, 10, 195, 10)
	})

	pdf.SetFooterFunc(func() {
		pdf.SetY(-15)
		pdf.SetFont("Helvetica", "I", 7)
		pdf.SetTextColor(120, 120, 140)
		pdf.CellFormat(0, 8, fmt.Sprintf("Page %d / {nb}", pdf.PageNo()), "", 0, "C", false, 0, "")
	})

	pdf.AliasNbPages("")

	pageW, _ := pdf.GetPageSize()
	margin := 15.0
	bodyW := pageW - 2*margin

	coverTitle := "Board-Level Security Assessment"
	if isAr {
		coverTitle = "تقرير أمني تنفيذي"
	}

	// === COVER PAGE ===
	pdf.AddPage()
	pdf.SetY(50)
	pdf.SetFont("Helvetica", "B", 26)
	pdf.SetTextColor(10, 10, 30)
	pdf.CellFormat(0, 15, tr("Al-Fannan"), "", 1, "C", false, 0, "")
	pdf.SetFont("Helvetica", "", 16)
	pdf.SetTextColor(60, 60, 80)
	pdf.CellFormat(0, 10, tr(coverTitle), "", 1, "C", false, 0, "")
	pdf.Ln(5)
	pdf.SetDrawColor(212, 175, 55)
	pdf.SetLineWidth(0.5)
	pdf.Line(50, pdf.GetY(), 160, pdf.GetY())
	pdf.Ln(10)

	pdf.SetFont("Helvetica", "", 11)
	pdf.SetTextColor(80, 80, 100)
	infoLines := []string{
		fmt.Sprintf("Target:   %s", er.Target),
		fmt.Sprintf("Date:     %s", er.AssessmentDate.Format("January 2, 2006")),
		fmt.Sprintf("Author:   %s", er.AuthorName),
		fmt.Sprintf("Contact:  %s", er.AuthorContact),
	}
	if isAr {
		infoLines = []string{
			fmt.Sprintf("الهدف:    %s", er.Target),
			fmt.Sprintf("التاريخ:  %s", er.AssessmentDate.Format("2 January 2006")),
			fmt.Sprintf("المعد:    %s", er.AuthorName),
			fmt.Sprintf("الاتصال:  %s", er.AuthorContact),
		}
	}
	for _, line := range infoLines {
		pdf.CellFormat(0, 7, tr(line), "", 1, "C", false, 0, "")
	}
	pdf.Ln(8)
	pdf.SetFont("Helvetica", "I", 9)
	pdf.SetTextColor(140, 140, 160)
	pdf.CellFormat(0, 6, "CONFIDENTIAL - FOR AUTHORIZED RECIPIENTS ONLY", "", 1, "C", false, 0, "")

	// === EXECUTIVE SUMMARY PAGE ===
	pdf.AddPage()
	setSectionHeader(pdf, tr(map[bool]string{true: "الملخص التنفيذي", false: "Executive Summary"}[isAr]))

	riskColor := riskColorFunc(er.RiskScore)
	pdf.SetFillColor(240, 240, 248)

	// Risk Score prominently displayed
	pdf.Ln(3)
	riskVal := fmt.Sprintf("%d/100", er.RiskScore)

	pdf.SetFillColor(riskColor[0], riskColor[1], riskColor[2])
	pdf.Rect(50, pdf.GetY()-5, 110, 25, "F")
	pdf.SetFont("Helvetica", "B", 22)
	pdf.SetTextColor(255, 255, 255)
	pdf.CellFormat(110, 14, tr(riskVal), "", 1, "C", false, 0, "")
	pdf.SetFont("Helvetica", "B", 12)
	pdf.SetTextColor(riskColor[0], riskColor[1], riskColor[2])
	pdf.CellFormat(0, 8, tr(er.RiskSummary()), "", 1, "C", false, 0, "")
	pdf.Ln(3)

	// Key metrics grid
	metrics := []struct {
		label string
		value string
		color []int
	}{
		{map[bool]string{true: "الثغرات الحرجة", false: "Critical"}[isAr], fmt.Sprintf("%d", er.CriticalVulns), []int{180, 30, 30}},
		{map[bool]string{true: "عالية", false: "High"}[isAr], fmt.Sprintf("%d", er.HighVulns), []int{220, 120, 0}},
		{map[bool]string{true: "متوسطة", false: "Medium"}[isAr], fmt.Sprintf("%d", er.MediumVulns), []int{200, 180, 0}},
		{map[bool]string{true: "منخفضة", false: "Low"}[isAr], fmt.Sprintf("%d", er.LowVulns), []int{0, 102, 204}},
		{map[bool]string{true: "الامتثال", false: "Compliance"}[isAr], fmt.Sprintf("%.0f%%", er.CompliancePct), []int{34, 139, 34}},
		{map[bool]string{true: "المنافذ المفتوحة", false: "Open Ports"}[isAr], fmt.Sprintf("%d", er.OpenPorts), []int{100, 100, 120}},
	}

	colW := (bodyW - 20) / 3
	xStart := margin
	pdf.Ln(5)
	for i, m := range metrics {
		if i%3 == 0 {
			pdf.SetX(xStart)
		} else {
			pdf.SetX(xStart + (float64(i%3) * (colW + 5)))
		}
		pdf.SetFillColor(m.color[0], m.color[1], m.color[2])
		pdf.Rect(pdf.GetX(), pdf.GetY(), colW, 25, "F")
		cy := pdf.GetY()
		pdf.SetFont("Helvetica", "B", 16)
		pdf.SetTextColor(255, 255, 255)
		pdf.CellFormat(colW, 12, m.value, "", 1, "C", false, 0, "")
		pdf.SetFont("Helvetica", "", 8)
		pdf.SetTextColor(240, 240, 250)
		pdf.SetY(cy + 13)
		pdf.CellFormat(colW, 10, tr(m.label), "", 1, "C", false, 0, "")
	}

	pdf.SetY(pdf.GetY() + 10)

	// Summary text
	pdf.SetFont("Helvetica", "", 10)
	pdf.SetTextColor(50, 50, 70)
	summary := er.Summary
	if isAr {
		summary = "قام ألفنان بإجراء تقييم أمني شامل للبيئة المستهدفة. شمل التقييم فحص الثغرات واختبار الاختراق والتحقق من الامتثال للمعايير الدولية."
	}
	pdf.MultiCell(bodyW, 5, tr(summary), "", "L", false)

	// === KEY FINDINGS PAGE ===
	if len(er.KeyFindings) > 0 {
		pdf.AddPage()
		setSectionHeader(pdf, tr(map[bool]string{true: "أهم النتائج", false: "Key Findings"}[isAr]))
		pdf.Ln(3)

		for idx, f := range er.KeyFindings {
			if pdf.GetY() > 250 {
				pdf.AddPage()
			}
			sevColor := findingSeverityColor(f.Severity)
			pdf.SetFillColor(sevColor[0], sevColor[1], sevColor[2])
			pdf.Rect(15, pdf.GetY(), 4, 20, "F")

			pdf.SetX(22)
			pdf.SetFont("Helvetica", "B", 11)
			pdf.SetTextColor(30, 30, 50)
			pdf.CellFormat(0, 6, fmt.Sprintf("%d. %s", idx+1, f.Title), "", 1, "L", false, 0, "")

			pdf.SetX(22)
			pdf.SetFont("Helvetica", "", 9)
			pdf.SetTextColor(60, 60, 80)
			sevLabel := f.Severity
			if isAr {
				sevMap := map[string]string{"Critical": "حرج", "High": "عالي", "Medium": "متوسط", "Low": "منخفض"}
				if v, ok := sevMap[f.Severity]; ok {
					sevLabel = v
				}
			}
			pdf.CellFormat(0, 5, fmt.Sprintf("%s | Impact: %s | Likelihood: %s",
				sevLabel, f.Impact, f.Likelihood), "", 1, "L", false, 0, "")

			pdf.SetX(22)
			pdf.SetFont("Helvetica", "I", 8)
			pdf.SetTextColor(100, 100, 120)
			pdf.MultiCell(bodyW-10, 4, f.Description, "", "L", false)
			pdf.Ln(4)
		}
	}

	// === COMPLIANCE GAPS PAGE ===
	if len(er.ComplianceGaps) > 0 {
		pdf.AddPage()
		setSectionHeader(pdf, tr(map[bool]string{true: "ثغرات الامتثال", false: "Compliance Gaps"}[isAr]))
		pdf.Ln(3)

		for _, gap := range er.ComplianceGaps {
			if pdf.GetY() > 260 {
				pdf.AddPage()
			}
			pdf.SetFont("Helvetica", "", 10)
			pdf.SetTextColor(180, 30, 30)
			pdf.CellFormat(5, 6, "✗", "", 0, "L", false, 0, "")
			pdf.SetFont("Helvetica", "", 10)
			pdf.SetTextColor(50, 50, 70)
			pdf.MultiCell(bodyW-8, 5, tr(gap), "", "L", false)
			pdf.Ln(2)
		}

		if er.CompliancePct > 0 {
			pdf.Ln(5)
			barColor := []int{34, 139, 34}
			barPct := er.CompliancePct
			if barPct < 50 {
				barColor = []int{180, 30, 30}
			} else if barPct < 80 {
				barColor = []int{200, 150, 0}
			}

			pdf.SetFillColor(230, 230, 240)
			pdf.Rect(15, pdf.GetY(), bodyW, 12, "F")
			pdf.SetFillColor(barColor[0], barColor[1], barColor[2])
			pdf.Rect(15, pdf.GetY(), bodyW*barPct/100, 12, "F")
			pdf.SetFont("Helvetica", "B", 10)
			pdf.SetTextColor(255, 255, 255)
			compLabel := "Compliance Rate"
			if isAr {
				compLabel = "نسبة الامتثال"
			}
			pdf.CellFormat(bodyW*barPct/100, 12, fmt.Sprintf("  %s: %.0f%%", tr(compLabel), barPct), "", 1, "L", false, 0, "")
		}
	}

	// === RECOMMENDATIONS PAGE ===
	if len(er.Recommendations) > 0 {
		pdf.AddPage()
		setSectionHeader(pdf, tr(map[bool]string{true: "التوصيات", false: "Recommendations"}[isAr]))
		pdf.Ln(3)

		recColors := map[string][]int{
			"Critical": {180, 30, 30},
			"High":     {220, 120, 0},
			"Medium":   {200, 180, 0},
			"Low":      {0, 102, 204},
		}

		for _, rec := range er.Recommendations {
			if pdf.GetY() > 250 {
				pdf.AddPage()
			}
			c := recColors[rec.Priority]
			if len(c) == 0 {
				c = []int{100, 100, 120}
			}
			pdf.SetFillColor(c[0], c[1], c[2])
			pdf.Rect(15, pdf.GetY(), bodyW, 8, "F")
			pdf.SetFont("Helvetica", "B", 9)
			pdf.SetTextColor(255, 255, 255)
			pdf.CellFormat(bodyW-2, 8, fmt.Sprintf("  %s | %s", rec.Priority, rec.Title), "", 1, "L", false, 0, "")

			pdf.SetX(17)
			pdf.SetFont("Helvetica", "", 9)
			pdf.SetTextColor(50, 50, 70)
			pdf.MultiCell(bodyW-4, 4, rec.Description, "", "L", false)

			if rec.Timeline != "" || rec.Department != "" {
				pdf.SetX(17)
				pdf.SetFont("Helvetica", "I", 8)
				pdf.SetTextColor(100, 100, 130)
				details := ""
				if rec.Timeline != "" {
					details = fmt.Sprintf("Timeline: %s", rec.Timeline)
				}
				if rec.Department != "" {
					if details != "" {
						details += " | "
					}
					details += fmt.Sprintf("Department: %s", rec.Department)
				}
				pdf.CellFormat(0, 5, details, "", 1, "L", false, 0, "")
			}
			pdf.Ln(3)
		}
	}

	// === CLOSING PAGE ===
	pdf.AddPage()
	pdf.SetY(80)
	pdf.SetFont("Helvetica", "B", 18)
	pdf.SetTextColor(10, 10, 30)
	closingTitle := "Conclusion & Next Steps"
	if isAr {
		closingTitle = "الخلاصة والخطوات التالية"
	}
	pdf.CellFormat(0, 12, tr(closingTitle), "", 1, "C", false, 0, "")
	pdf.SetDrawColor(212, 175, 55)
	pdf.SetLineWidth(0.5)
	pdf.Line(60, pdf.GetY()+1, 150, pdf.GetY()+1)
	pdf.Ln(10)

	pdf.SetFont("Helvetica", "", 10)
	pdf.SetTextColor(60, 60, 80)
	closingText := "This report provides a strategic overview of the security posture. Detailed technical findings are available in the accompanying Technical Report. We recommend scheduling a debrief session to review findings and develop a remediation roadmap."
	if isAr {
		closingText = "يقدم هذا التقرير نظرة استراتيجية عامة على الوضع الأمني. التفاصيل الفنية متوفرة في التقرير الفني المرفق. ننصح بتحديد جلسة مناقشة لمراجعة النتائج ووضع خطة معالجة."
	}
	pdf.MultiCell(bodyW, 6, tr(closingText), "", "C", false)

	pdf.Ln(15)
	pdf.SetFont("Helvetica", "B", 12)
	pdf.SetTextColor(10, 10, 30)
	pdf.CellFormat(0, 7, tr(er.AuthorName), "", 1, "C", false, 0, "")
	pdf.SetFont("Helvetica", "", 10)
	pdf.SetTextColor(100, 100, 120)
	pdf.CellFormat(0, 6, tr(er.AuthorTitle), "", 1, "C", false, 0, "")
	pdf.CellFormat(0, 6, tr(er.AuthorContact), "", 1, "C", false, 0, "")
	pdf.Ln(10)
	pdf.SetDrawColor(200, 200, 210)
	pdf.Line(40, pdf.GetY(), 170, pdf.GetY())
	pdf.Ln(5)
	pdf.SetFont("Helvetica", "I", 8)
	pdf.SetTextColor(150, 150, 160)
	pdf.MultiCell(bodyW, 4, tr("Generated by Al-Fannan Security Framework | Al-Wahsh-Lab | Palestine"), "", "C", false)

	if err := os.MkdirAll(filepath.Dir(outputPath), 0755); err != nil {
		return fmt.Errorf("create output dir: %w", err)
	}
	if err := pdf.OutputFileAndClose(outputPath); err != nil {
		return fmt.Errorf("write board report: %w", err)
	}
	return nil
}

func (er *ExecutiveReport) GenerateArabicBoardReport(outputPath string) error {
	er.Language = "ar"
	return er.GenerateBoardReport(outputPath)
}

func (er *ExecutiveReport) AddFindingFromVuln(v VulnEntry) {
	sev := v.Severity
	impact := "High"
	likelihood := "Medium"
	if sev == "Critical" {
		impact = "Critical"
		likelihood = "High"
	} else if sev == "Low" {
		impact = "Low"
		likelihood = "Low"
	}

	f := ExecutiveFinding{
		Title:       v.Type,
		Severity:    sev,
		Impact:      impact,
		Likelihood:  likelihood,
		Description: v.Detail,
		Department:  "IT Security",
	}
	er.KeyFindings = append(er.KeyFindings, f)

	switch sev {
	case "Critical":
		er.CriticalVulns++
	case "High":
		er.HighVulns++
	case "Medium":
		er.MediumVulns++
	default:
		er.LowVulns++
	}
	er.TotalVulns++
}

func (er *ExecutiveReport) FromScanResult(sr *ScanResult) {
	er.TotalVulns = sr.TotalVulns
	for _, v := range sr.Vulns {
		er.AddFindingFromVuln(v)
	}
	er.RiskScore = sr.RiskScore
	er.RiskSummary()
	er.OpenPorts = len(sr.Ports)
	if len(sr.WAFs) > 0 {
		er.WAFsDetected = sr.WAFs
	}

	passed := 0
	for _, c := range sr.Compliance {
		if c.Status == "PASS" || c.Status == "PASSED" {
			passed++
		}
	}
	if len(sr.Compliance) > 0 {
		er.CompliancePct = float64(passed) / float64(len(sr.Compliance)) * 100
	}

	for _, c := range sr.Compliance {
		if c.Status == "FAIL" {
			er.ComplianceGaps = append(er.ComplianceGaps,
				fmt.Sprintf("[%s] %s - %s", c.Framework, c.Ref, c.Description))
		}
	}

	for i, rec := range sr.Recommendations {
		priority := "Medium"
		if i < len(sr.Vulns)/3 {
			priority = "High"
		}
		er.Recommendations = append(er.Recommendations, ExecutiveRecommendation{
			Priority:    priority,
			Title:       fmt.Sprintf("Recommendation %d", i+1),
			Description: rec,
			Timeline:    "Next sprint",
			Department:  "Security Team",
		})
	}
}

func setSectionHeader(pdf *gofpdf.Fpdf, title string) {
	pdf.SetFont("Helvetica", "B", 18)
	pdf.SetTextColor(10, 10, 30)
	pdf.CellFormat(0, 12, title, "", 1, "L", false, 0, "")
	pdf.SetDrawColor(212, 175, 55)
	pdf.SetLineWidth(0.5)
	pdf.Line(15, pdf.GetY()+1, 195, pdf.GetY()+1)
	pdf.Ln(5)
}

func findingSeverityColor(sev string) []int {
	switch sev {
	case "Critical":
		return []int{180, 30, 30}
	case "High":
		return []int{220, 120, 0}
	case "Medium":
		return []int{200, 180, 0}
	case "Low":
		return []int{0, 102, 204}
	default:
		return []int{100, 100, 120}
	}
}

func riskColorFunc(score int) []int {
	switch {
	case score >= 80:
		return []int{139, 0, 0}
	case score >= 60:
		return []int{255, 140, 0}
	case score >= 40:
		return []int{200, 180, 0}
	case score >= 20:
		return []int{0, 102, 204}
	default:
		return []int{34, 139, 34}
	}
}
