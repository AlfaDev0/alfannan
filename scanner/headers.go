package scanner

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

type HeaderResult struct {
	URL      string `json:"url"`
	Header   string `json:"header"`
	Present  bool   `json:"present"`
	Value    string `json:"value,omitempty"`
	Severity string `json:"severity,omitempty"`
	Issue    string `json:"issue,omitempty"`
}

type HeadersReport struct {
	URL     string         `json:"url"`
	Score   int            `json:"score"`
	Results []HeaderResult `json:"results"`
	Grade   string         `json:"grade"`
}

var securityHeaders = []struct {
	Name     string
	Severity string
	Good     string
	Issue    string
}{
	{"Strict-Transport-Security", "high", "max-age=", "Missing HSTS header"},
	{"Content-Security-Policy", "high", "default-src", "Missing CSP header"},
	{"X-Frame-Options", "high", "DENY", "Missing X-Frame-Options (clickjacking)"},
	{"X-Content-Type-Options", "high", "nosniff", "Missing X-Content-Type-Options"},
	{"X-XSS-Protection", "medium", "1;", "Missing X-XSS-Protection"},
	{"Referrer-Policy", "medium", "strict", "Missing Referrer-Policy"},
	{"Permissions-Policy", "medium", "camera", "Missing Permissions-Policy"},
	{"Cache-Control", "medium", "no-store", "Missing Cache-Control (caching allowed)"},
	{"Pragma", "low", "no-cache", "Missing Pragma header"},
	{"Set-Cookie", "medium", "HttpOnly", "Cookies may lack Secure/HttpOnly flags"},
	{"X-Powered-By", "low", "", "Server info disclosure"},
	{"Server", "low", "", "Server version disclosure"},
	{"X-AspNet-Version", "low", "", "ASP.NET version disclosure"},
	{"X-AspNetMvc-Version", "low", "", "ASP.NET MVC version disclosure"},
}

func CheckSecurityHeaders(host string, timeout int) *HeadersReport {
	url := fmt.Sprintf("https://%s/", host)
	client := &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 2 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")

	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	report := &HeadersReport{URL: url}
	score := 100

	for _, sh := range securityHeaders {
		result := HeaderResult{
			URL:      url,
			Header:   sh.Name,
			Severity: sh.Severity,
			Issue:    sh.Issue,
		}

		values, ok := resp.Header[sh.Name]
		if !ok || len(values) == 0 {
			result.Present = false
			report.Results = append(report.Results, result)
			switch sh.Severity {
			case "high":
				score -= 15
			case "medium":
				score -= 8
			case "low":
				score -= 3
			}
			continue
		}

		val := strings.Join(values, "; ")
		result.Present = true
		result.Value = val

		if sh.Good != "" && !strings.Contains(strings.ToLower(val), strings.ToLower(sh.Good)) {
			result.Issue = fmt.Sprintf("Weak %s value: %s", sh.Name, val)
			switch sh.Severity {
			case "high":
				score -= 10
			case "medium":
				score -= 5
			case "low":
				score -= 2
			}
		}

		if sh.Name == "Server" || sh.Name == "X-Powered-By" || sh.Name == "X-AspNet-Version" || sh.Name == "X-AspNetMvc-Version" {
			if val != "" {
				result.Issue = fmt.Sprintf("Information disclosure: %s: %s", sh.Name, val)
				score -= 3
			}
		}

		report.Results = append(report.Results, result)
	}

	if resp.Header.Get("Set-Cookie") != "" {
		cookie := resp.Header.Get("Set-Cookie")
		if !strings.Contains(strings.ToLower(cookie), "httponly") {
			report.Results = append(report.Results, HeaderResult{
				URL: url, Header: "Cookie: HttpOnly", Present: false,
				Severity: "high", Issue: "Cookie missing HttpOnly flag",
			})
			score -= 10
		}
		if !strings.Contains(strings.ToLower(cookie), "secure") {
			report.Results = append(report.Results, HeaderResult{
				URL: url, Header: "Cookie: Secure", Present: false,
				Severity: "high", Issue: "Cookie missing Secure flag",
			})
			score -= 10
		}
		if !strings.Contains(strings.ToLower(cookie), "samesite") {
			report.Results = append(report.Results, HeaderResult{
				URL: url, Header: "Cookie: SameSite", Present: false,
				Severity: "medium", Issue: "Cookie missing SameSite flag",
			})
			score -= 5
		}
	}

	if score < 0 {
		score = 0
	}
	report.Score = score
	switch {
	case score >= 80:
		report.Grade = "A"
	case score >= 60:
		report.Grade = "B"
	case score >= 40:
		report.Grade = "C"
	case score >= 20:
		report.Grade = "D"
	default:
		report.Grade = "F"
	}

	return report
}
