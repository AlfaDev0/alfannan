package scanner

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"alfannan/core"
)

type MobileScanReport struct {
	Results           []MobileResult `json:"results"`
	RiskScore         int            `json:"risk_score"`
	RiskLevel         string         `json:"risk_level"`
	TotalEndpoints    int            `json:"total_endpoints"`
	CertificatePinning int           `json:"certificate_pinning"`
	InsecureStorage   int            `json:"insecure_storage"`
	HardcodedSecrets  int            `json:"hardcoded_secrets"`
	RootDetection     string         `json:"root_detection"`
	Debuggable        bool           `json:"debuggable"`
	BackupAllowed     bool           `json:"backup_allowed"`
}

type MobileResult struct {
	Type       string `json:"type"`
	Detail     string `json:"detail"`
	Severity   string `json:"severity"`
	Confidence int    `json:"confidence"`
	Endpoint   string `json:"endpoint,omitempty"`
}

var mobileAPIEndpoints = []string{
	"/api/mobile", "/api/v1/mobile", "/api/v2/mobile", "/mobile",
	"/app", "/api/app", "/api/v1/app",
	"/ios", "/android", "/api/ios", "/api/android",
	"/api/push", "/api/notifications", "/api/device",
	"/api/register", "/api/register-device",
	"/api/token/refresh", "/api/refresh-token",
	"/.well-known/apple-app-site-association",
	"/.well-known/assetlinks.json",
}

var mobileSensitivePatterns = []struct {
	pattern  string
	name     string
	severity string
}{
	{`(?i)(firebase|fcm)_?(api|key|token|server|sender)\s*[:=]\s*["']?[A-Za-z0-9_-]{20,}["']?`, "Firebase API Key", "critical"},
	{`(?i)google_api_key\s*[:=]\s*["']?[A-Za-z0-9_-]{30,}["']?`, "Google API Key", "critical"},
	{`(?i)gcm_sender_id\s*[:=]\s*["']?\d{10,}["']?`, "GCM Sender ID", "high"},
	{`(?i)(apple|apns)_?(push|key|cert|p8|p12)\s*[:=]`, "Apple Push Certificate", "critical"},
	{`(?i)(branch|adjust|appsflyer|amplitude|mixpanel|segment)_?(key|token|secret)\s*[:=]`, "Analytics SDK Key", "high"},
	{`(?i)certificate_pinning\s*[:=]\s*false`, "Certificate Pinning Disabled", "high"},
	{`(?i)allow_arbitrary_loads\s*[:=]\s*true`, "ATS Disabled (iOS)", "high"},
	{`(?i)NSAppTransportSecurity`, "ATS Config Present", "low"},
	{`(?i)allowBackup\s*[:=]\s*true`, "Backup Enabled (Android)", "medium"},
	{`(?i)debuggable\s*[:=]\s*true`, "Debuggable (Android)", "high"},
	{`(?i)(android|ios)_?version_(name|code)\s*[:=]`, "App Version Leak", "low"},
}

func AnalyzeMobileSecurity(target string) *MobileScanReport {
	report := &MobileScanReport{}
	client := core.NewHTTPClient(core.CFG.Timeout)
	baseURL := strings.TrimSuffix(target, "/")

	for _, ep := range mobileAPIEndpoints {
		u := baseURL + ep
		req, _ := http.NewRequest("GET", u, nil)
		req.Header.Set("User-Agent", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)")
		req.Header.Set("Accept", "application/json")
		resp, body, err := client.Do(req)
		if err != nil {
			continue
		}
		bodyStr := string(body)
		_ = resp
		_ = bodyStr

		if resp.StatusCode == 200 || resp.StatusCode == 201 || resp.StatusCode == 403 {
			report.Results = append(report.Results, MobileResult{
				Type: "Mobile API Endpoint", Detail: fmt.Sprintf("Mobile API endpoint accessible: %s (HTTP %d)", ep, resp.StatusCode),
				Severity: "high", Confidence: 90, Endpoint: ep,
			})
			report.TotalEndpoints++
		} else if resp.StatusCode == 401 || resp.StatusCode == 404 {
			report.Results = append(report.Results, MobileResult{
				Type: "Mobile API Endpoint", Detail: fmt.Sprintf("Mobile API endpoint: %s (HTTP %d)", ep, resp.StatusCode),
				Severity: "low", Confidence: 70, Endpoint: ep,
			})
			report.TotalEndpoints++
		}

		for _, sp := range mobileSensitivePatterns {
			re := regexp.MustCompile(sp.pattern)
			if matches := re.FindAllString(bodyStr, -1); len(matches) > 0 {
				sev := sp.severity
				if sev == "critical" {
					report.HardcodedSecrets++
				}
				report.Results = append(report.Results, MobileResult{
					Type: sp.name, Detail: fmt.Sprintf("Found in %s: %s", ep, matches[0]),
					Severity: sev, Confidence: 85, Endpoint: ep,
				})
			}
		}
	}

	for _, sp := range mobileSensitivePatterns {
		switch sp.pattern {
		case `(?i)certificate_pinning\s*[:=]\s*false`:
			report.CertificatePinning = 0
		case `(?i)allowBackup\s*[:=]\s*true`:
			if report.TotalEndpoints > 0 {
				report.BackupAllowed = true
			}
		case `(?i)debuggable\s*[:=]\s*true`:
			if report.TotalEndpoints > 0 {
				report.Debuggable = true
			}
		}
	}

	report.RiskScore = 0
	for _, r := range report.Results {
		switch r.Severity {
		case "critical":
			report.RiskScore += 25
		case "high":
			report.RiskScore += 15
		case "medium":
			report.RiskScore += 8
		case "low":
			report.RiskScore += 3
		}
	}
	if report.RiskScore >= 40 {
		report.RiskLevel = "critical"
	} else if report.RiskScore >= 20 {
		report.RiskLevel = "high"
	} else if report.RiskScore >= 8 {
		report.RiskLevel = "medium"
	} else {
		report.RiskLevel = "low"
	}

	return report
}
