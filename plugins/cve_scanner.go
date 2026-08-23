package plugins

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"
	"alfannan/framework"
)

type CVEScanner struct {
	status framework.ModuleStatus
}

func init() {
	framework.GlobalRegistry.Register(&CVEScanner{})
}

func (m *CVEScanner) Info() framework.ModuleInfo {
	return framework.ModuleInfo{
		ID:          "cve-scanner",
		Name:        "CVE Vulnerability Scanner",
		Version:     "1.0.0",
		Author:      "Qaher Team",
		Description: "فحص الثغرات المعروفة (CVE) عبر البصمات - إصدارات HTTP، بنر الخدمات",
		Type:        framework.TypeScanner,
		Tags:        []string{"cve", "vulnerability", "banner", "version", "scan"},
		Platforms:   []string{"linux", "windows", "darwin"},
		License:     "UNLICENSE",
	}
}

func (m *CVEScanner) Init(ctx context.Context) error {
	m.status = framework.StatusActive
	return nil
}

func (m *CVEScanner) Run(ctx context.Context, opts map[string]interface{}, auth *framework.AuthContext) (*framework.Result, error) {
	target, _ := opts["target"].(string)
	if target == "" {
		return nil, fmt.Errorf("target is required")
	}

	var findings []string
	client := &http.Client{Timeout: 10 * time.Second}

	cveChecks := []struct {
		pattern *regexp.Regexp
		cveID   string
		desc    string
	}{
		{regexp.MustCompile(`Apache/([0-9]+\.[0-9]+\.[0-9]+)`), "CVE-2021-41773", "Apache HTTP Server path traversal"},
		{regexp.MustCompile(`Apache/(2\.4\.4[0-9]|2\.4\.3[0-9]|2\.4\.49|2\.4\.50)`), "CVE-2021-42013", "Apache HTTP Server path traversal (revised)"},
		{regexp.MustCompile(`nginx/(1\.20\.[01]|1\.21\.[0-3])`), "CVE-2021-23017", "nginx DNS resolver vulnerability"},
		{regexp.MustCompile(`OpenSSL/(1\.0\.1[a-z]|1\.0\.2[a-e])`), "CVE-2014-0160", "Heartbleed - OpenSSL heartbeat read overflow"},
		{regexp.MustCompile(`PHP/(5\.[0-4]\.|7\.[0-3]\.|8\.0\.[0-9]|8\.1\.[0-2])`), "CVE-2019-11043", "PHP-FPM fastcgi path traversal"},
		{regexp.MustCompile(`Apache Tomcat/([0-7]\.|8\.0\.|8\.5\.[0-9]|9\.0\.[0-9])`), "CVE-2020-1938", "Apache Tomcat AJP file read"},
		{regexp.MustCompile(`IIS/(7\.0|7\.5|8\.0|8\.5)`), "CVE-2017-7269", "IIS 6.0 WebDAV buffer overflow"},
		{regexp.MustCompile(`Jenkins/(2\.[0-2][0-9][0-9]|2\.23[0-9])`), "CVE-2024-23897", "Jenkins CLI arbitrary file read"},
		{regexp.MustCompile(`Drupal/(7\.[0-9]+|8\.[0-9]+|9\.[0-1])`), "CVE-2019-6340", "Drupal remote code execution"},
		{regexp.MustCompile(`WordPress/([0-4]\.|5\.[0-2]\.)`), "CVE-2021-29447", "WordPress XXE vulnerability"},
	}

	resp, err := client.Get(target)
	if err == nil {
		server := resp.Header.Get("Server")
		xPowered := resp.Header.Get("X-Powered-By")
		xAspNet := resp.Header.Get("X-AspNet-Version")
		bodyBytes := make([]byte, 4096)
		n, _ := resp.Body.Read(bodyBytes)
		resp.Body.Close()
		banner := server + " " + xPowered + " " + xAspNet + " " + string(bodyBytes[:n])

		for _, check := range cveChecks {
			if check.pattern.MatchString(banner) {
				findings = append(findings, fmt.Sprintf("Potential %s: %s (%s)", check.cveID, check.desc, check.pattern.FindString(banner)))
			}
		}

		if resp.TLS != nil {
			for _, cert := range resp.TLS.PeerCertificates {
				for _, issuer := range cert.Issuer.Organization {
					if strings.Contains(strings.ToLower(issuer), "let's encrypt") {
						findings = append(findings, "TLS certificate issued by Let's Encrypt (valid, note for reporting)")
					}
				}
			}
		}

		if server != "" {
			findings = append(findings, fmt.Sprintf("Server banner: %s", server))
		}
		if xPowered != "" {
			findings = append(findings, fmt.Sprintf("X-Powered-By: %s", xPowered))
		}
	} else {
		findings = append(findings, fmt.Sprintf("Could not connect to target: %v", err))
	}

	if len(findings) == 0 {
		findings = append(findings, "No CVEs matched based on banner information")
	}

	return &framework.Result{
		Status: "success",
		Data:   map[string]interface{}{"target": target, "findings": findings},
		Output: findings,
	}, nil
}

func (m *CVEScanner) Stop(ctx context.Context) error {
	m.status = framework.StatusInactive
	return nil
}

func (m *CVEScanner) Status() framework.ModuleStatus {
	return m.status
}

func (m *CVEScanner) Options() []framework.Option {
	return []framework.Option{
		{Name: "target", Type: "string", Description: "Target URL (e.g. https://example.com)", Required: true},
		{Name: "check_cves", Type: "bool", Default: true, Description: "Check known CVE patterns"},
		{Name: "banner_grab", Type: "bool", Default: true, Description: "Grab and analyze service banners"},
		{Name: "depth", Type: "string", Default: "standard", Description: "Scan depth (light/standard/deep)"},
	}
}

func (m *CVEScanner) Validate(opts map[string]interface{}) error {
	if _, ok := opts["target"]; !ok {
		return fmt.Errorf("target is required")
	}
	return nil
}
