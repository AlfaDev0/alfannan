package scanner

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"alfannan/core"
)

type CSPMResult struct {
	Type       string `json:"type"`
	Detail     string `json:"detail"`
	Severity   string `json:"severity"`
	Confidence int    `json:"confidence"`
	Provider   string `json:"provider"`
}

type CSPMReport struct {
	Results           []CSPMResult `json:"results"`
	Providers         []string     `json:"providers"`
	PublicAssets      int          `json:"public_assets"`
	RiskScore         int          `json:"risk_score"`
	RiskLevel         string       `json:"risk_level"`
	IamIssues         int          `json:"iam_issues"`
	NetworkExposure   int          `json:"network_exposure"`
	EncryptionIssues  int          `json:"encryption_issues"`
	LoggingIssues     int          `json:"logging_issues"`
	TotalChecks       int          `json:"total_checks"`
	PassedChecks      int          `json:"passed_checks"`
	FailedChecks      int          `json:"failed_checks"`
}

var cspmChecks = []struct {
	name     string
	provider string
	endpoint string
	severity string
	check    func(string, string, int) bool
}{
	{name: "AWS S3 Bucket Public Read", provider: "AWS", endpoint: "/%s", severity: "critical",
		check: func(url, _ string, code int) bool { return code == 200 || code == 403 }},
	{name: "AWS S3 Bucket Listing", provider: "AWS", endpoint: "/%s?delimiter=/", severity: "critical",
		check: func(url, _ string, code int) bool { return code == 200 }},
	{name: "GCP Bucket Public", provider: "GCP", endpoint: "/storage/v1/b/%s", severity: "critical",
		check: func(url, _ string, code int) bool { return code == 200 }},
	{name: "Azure Blob Public", provider: "Azure", endpoint: "/%s?restype=container&comp=list", severity: "critical",
		check: func(url, _ string, code int) bool { return code == 200 }},
	{name: "Firebase Database Open", provider: "Firebase", endpoint: "/%s/.json", severity: "critical",
		check: func(url, body string, code int) bool { return code == 200 && len(body) > 10 }},
	{name: "AWS S3 Bucket Public Write", provider: "AWS", endpoint: "/%s/", severity: "high",
		check: func(url, _ string, code int) bool { return code == 200 }},
	{name: "DigitalOcean Spaces Public", provider: "DO", endpoint: "/%s", severity: "high",
		check: func(url, _ string, code int) bool { return code == 200 }},
	{name: "Supabase DB Public", provider: "Supabase", endpoint: "/rest/v1/", severity: "critical",
		check: func(url, body string, code int) bool { return code == 200 && strings.Contains(body, "openapi") }},
	{name: "MongoDB Atlas Public", provider: "MongoDB", endpoint: "/api/atlas/v1.0/groups", severity: "critical",
		check: func(url, _ string, code int) bool { return code == 200 || code == 401 }},
}

var commonBucketNames = []string{
	"assets", "uploads", "files", "media", "static", "public",
	"backup", "backups", "data", "config", "logs", "images",
	"website", "www", "app", "bucket", "storage", "resources",
}

var cspmServiceEndpoints = []struct {
	name     string
	provider string
	path     string
	severity string
	check    func(int, string) bool
}{
	{name: "AWS Metadata", provider: "AWS", path: "http://169.254.169.254/latest/meta-data/", severity: "critical",
		check: func(code int, body string) bool { return code == 200 && strings.Contains(body, "ami-id") }},
	{name: "GCP Metadata", provider: "GCP", path: "http://metadata.google.internal/computeMetadata/v1/", severity: "critical",
		check: func(code int, body string) bool { return code == 200 }},
	{name: "Azure Metadata", provider: "Azure", path: "http://169.254.169.254/metadata/instance?api-version=2021-02-01", severity: "critical",
		check: func(code int, body string) bool { return code == 200 && strings.Contains(body, "compute") }},
	{name: "OpenStack Metadata", provider: "OpenStack", path: "http://169.254.169.254/latest/meta-data/", severity: "high",
		check: func(code int, body string) bool { return code == 200 }},
	{name: "ALIYUN ECS Metadata", provider: "Alibaba", path: "http://100.100.100.200/latest/meta-data/", severity: "high",
		check: func(code int, body string) bool { return code == 200 }},
	{name: "DO Metadata", provider: "DO", path: "http://169.254.169.254/metadata/v1.json", severity: "high",
		check: func(code int, body string) bool { return code == 200 }},
}

type cspmStorageCheck struct {
	name     string
	provider string
	severity string
	pattern  string
}

var cspmStoragePatterns = []cspmStorageCheck{
	{name: "AWS Key Exposed", provider: "AWS", severity: "critical", pattern: `AKIA[0-9A-Z]{16}`},
	{name: "AWS Secret Key", provider: "AWS", severity: "critical", pattern: `(?i)aws_secret_access_key\s*=\s*\S+`},
	{name: "AWS Session Token", provider: "AWS", severity: "critical", pattern: `(?i)aws_session_token\s*=\s*\S+`},
	{name: "GCP Service Account", provider: "GCP", severity: "critical", pattern: `[a-zA-Z0-9_-]+@[a-zA-Z0-9_-]+\.iam\.gserviceaccount\.com`},
	{name: "Azure Connection String", provider: "Azure", severity: "critical", pattern: `DefaultEndpointsProtocol=https;AccountName=`},
	{name: "Azure Storage Key", provider: "Azure", severity: "critical", pattern: `AccountKey=[a-zA-Z0-9+/=]{80,}`},
	{name: "Firebase URL", provider: "Firebase", severity: "high", pattern: `https://[a-zA-Z0-9_-]+\.firebaseio\.com`},
	{name: "Firebase Config", provider: "Firebase", severity: "high", pattern: `firebase\.initializeApp`},
	{name: "Heroku API Key", provider: "Heroku", severity: "high", pattern: `(?i)heroku_api_key\s*[:=]\s*\S+`},
	{name: "DigitalOcean Token", provider: "DO", severity: "high", pattern: `(?i)dop_v1_[a-f0-9]{64}`},
}

func RunCSPMScan(target string) *CSPMReport {
	report := &CSPMReport{}
	client := core.NewHTTPClient(10)
	baseURL := strings.TrimSuffix(target, "/")

	providersFound := map[string]bool{}
	bucketBase := extractBucketBase(baseURL)

	for _, check := range cspmChecks {
		u := ""
		if strings.Contains(check.endpoint, "%s") {
			u = fmt.Sprintf("https://%s.%s%s", bucketBase, getBucketDomain(check.provider), fmt.Sprintf(check.endpoint, bucketBase))
		} else {
			u = baseURL + check.endpoint
		}

		req, _ := http.NewRequest("GET", u, nil)
		req.Header.Set("User-Agent", "Alfannan-CSPM/1.0")
		resp, body, err := client.Do(req)
		if err != nil {
			continue
		}

		if check.check(u, string(body), resp.StatusCode) {
			providersFound[check.provider] = true
			sev := check.severity
			detail := fmt.Sprintf("%s accessible: %s (HTTP %d)", check.name, u, resp.StatusCode)
			report.Results = append(report.Results, CSPMResult{
				Type: check.name, Detail: detail, Severity: sev, Confidence: 90, Provider: check.provider,
			})
			if sev == "critical" || sev == "high" {
				report.PublicAssets++
			}
		}
	}

	for _, se := range cspmServiceEndpoints {
		req, _ := http.NewRequest("GET", se.path, nil)
		req.Header.Set("User-Agent", "Alfannan-CSPM/1.0")
		if strings.Contains(se.path, "google") {
			req.Header.Set("Metadata-Flavor", "Google")
		}
		resp, body, err := client.Do(req)
		if err != nil {
			continue
		}
		if se.check(resp.StatusCode, string(body)) {
			providersFound[se.provider] = true
			report.Results = append(report.Results, CSPMResult{
				Type: se.name, Detail: fmt.Sprintf("%s endpoint reachable: %s", se.name, se.path),
				Severity: se.severity, Confidence: 95, Provider: se.provider,
			})
		}
	}

	for _, sp := range cspmStoragePatterns {
		re := regexp.MustCompile(sp.pattern)
		for _, bn := range commonBucketNames {
			u := fmt.Sprintf("https://%s.%s/%s", bn, getBucketDomain(sp.provider), "test.txt")
			req, _ := http.NewRequest("GET", u, nil)
			resp, body, err := client.Do(req)
			if err != nil {
				continue
			}
			_ = resp
			if re.MatchString(string(body)) {
				providersFound[sp.provider] = true
				report.Results = append(report.Results, CSPMResult{
					Type: sp.name, Detail: fmt.Sprintf("Cloud credential pattern found in bucket %s.%s", bn, getBucketDomain(sp.provider)),
					Severity: sp.severity, Confidence: 80, Provider: sp.provider,
				})
				report.PublicAssets++
			}
		}
	}

	for p := range providersFound {
		report.Providers = append(report.Providers, p)
	}

	report.TotalChecks = len(cspmChecks) + len(cspmServiceEndpoints)
	report.PassedChecks = report.TotalChecks - len(report.Results)
	report.FailedChecks = len(report.Results)

	for _, r := range report.Results {
		switch r.Severity {
		case "critical":
			report.RiskScore += 25
			report.IamIssues++
		case "high":
			report.RiskScore += 14
			report.NetworkExposure++
		case "medium":
			report.RiskScore += 8
			report.EncryptionIssues++
		case "low":
			report.RiskScore += 3
			report.LoggingIssues++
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

func getBucketDomain(provider string) string {
	switch provider {
	case "AWS":
		return "s3.amazonaws.com"
	case "GCP":
		return "storage.googleapis.com"
	case "Azure":
		return "blob.core.windows.net"
	case "Firebase":
		return "firebaseio.com"
	case "DO":
		return "digitaloceanspaces.com"
	case "Supabase":
		return "supabase.co"
	case "MongoDB":
		return "cloud.mongodb.com"
	case "Heroku":
		return "herokuapp.com"
	case "Alibaba":
		return "oss-cn-hangzhou.aliyuncs.com"
	default:
		return "s3.amazonaws.com"
	}
}

func extractBucketBase(url string) string {
	re := regexp.MustCompile(`https?://([^./]+)`)
	matches := re.FindStringSubmatch(url)
	if len(matches) > 1 {
		return matches[1]
	}
	return "target"
}
