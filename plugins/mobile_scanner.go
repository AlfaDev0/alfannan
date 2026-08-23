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

type MobileScanner struct {
	status framework.ModuleStatus
}

func init() {
	framework.GlobalRegistry.Register(&MobileScanner{})
}

func (m *MobileScanner) Info() framework.ModuleInfo {
	return framework.ModuleInfo{
		ID:          "mobile-scanner",
		Name:        "Mobile Security Analyzer",
		Version:     "1.0.0",
		Author:      "Qaher Team",
		Description: "تحليل أمني للتطبيقات المحمولة - API endpoints, insecure storage, cert pinning",
		Type:        framework.TypeScanner,
		Tags:        []string{"mobile", "android", "ios", "api", "certificate"},
		Platforms:   []string{"linux", "windows", "darwin"},
		License:     "UNLICENSE",
	}
}

func (m *MobileScanner) Init(ctx context.Context) error {
	m.status = framework.StatusActive
	return nil
}

func (m *MobileScanner) Run(ctx context.Context, opts map[string]interface{}, auth *framework.AuthContext) (*framework.Result, error) {
	target, _ := opts["target"].(string)
	if target == "" {
		return nil, fmt.Errorf("target is required")
	}

	var findings []string
	client := &http.Client{Timeout: 8 * time.Second}

	apiPatterns := []string{
		`https?://api\.[a-zA-Z0-9.-]+`,
		`https?://[a-zA-Z0-9.-]+\.execute-api\.[a-zA-Z0-9.-]+`,
		`https?://[a-zA-Z0-9.-]+\.cloudfront\.net`,
		`https?://[a-zA-Z0-9.-]+/api/`,
		`https?://[a-zA-Z0-9.-]+/v[0-9]/`,
		`https?://[a-zA-Z0-9.-]+/graphql`,
	}
	apiRe := regexp.MustCompile(strings.Join(apiPatterns, "|"))

	resp, err := client.Get(target)
	if err == nil {
		body := make([]byte, 1024*512)
		n, _ := resp.Body.Read(body)
		resp.Body.Close()
		content := string(body[:n])

		matches := apiRe.FindAllString(content, -10)
		seen := make(map[string]bool)
		for _, m := range matches {
			if !seen[m] {
				findings = append(findings, fmt.Sprintf("Potential API endpoint found: %s", m))
				seen[m] = true
			}
		}

		hasPlist := strings.Contains(content, "<?xml") && strings.Contains(content, "<plist")
		if hasPlist {
			findings = append(findings, "iOS plist detected - may contain API keys and configuration")
		}
	}

	insecureStoragePatterns := []string{
		`NSUserDefaults`, `SharedPreferences`,
		`SQLiteDatabase`, `CoreData`,
		`AsyncStorage`, `localStorage`,
		`keychain`, `keystore`,
		`AES`, `ECB`, `CBC`,
		`base64`, `Base64`,
		`password\s*=`, `secret\s*=`, `token\s*=`,
		`api_key`, `ApiKey`, `API_KEY`,
		`aws_secret`, `AWS_SECRET`,
	}
	insecureRe := regexp.MustCompile(strings.Join(insecureStoragePatterns, "|"))
	storageMatches := insecureRe.FindAllString(target, -1)
	if len(storageMatches) > 0 {
		findings = append(findings, fmt.Sprintf("Insecure storage patterns detected: %v", storageMatches))
	}

	if strings.HasPrefix(target, "https://") || strings.HasPrefix(target, "http://") {
		// Check certificate pinning via observable headers
		resp, err = client.Get(target)
		if err == nil {
			hpkp := resp.Header.Get("Public-Key-Pins")
			_ = resp.Header.Get("Public-Key-Pins-Report-Only")
			if hpkp != "" {
				findings = append(findings, fmt.Sprintf("HPKP header present (certificate pinning): %s", hpkp))
			}
			expectCT := resp.Header.Get("Expect-CT")
			if expectCT != "" {
				findings = append(findings, fmt.Sprintf("Expect-CT header present: %s", expectCT))
			}
			if hpkp == "" && expectCT == "" {
				findings = append(findings, "No certificate pinning headers detected (HPKP/Expect-CT missing)")
			}
			resp.Body.Close()
		}
	}

	if len(findings) == 0 {
		findings = append(findings, "No mobile security issues found in the provided target")
	}

	return &framework.Result{
		Status: "success",
		Data:   map[string]interface{}{"target": target, "findings": findings},
		Output: findings,
	}, nil
}

func (m *MobileScanner) Stop(ctx context.Context) error {
	m.status = framework.StatusInactive
	return nil
}

func (m *MobileScanner) Status() framework.ModuleStatus {
	return m.status
}

func (m *MobileScanner) Options() []framework.Option {
	return []framework.Option{
		{Name: "target", Type: "string", Description: "Target URL, APK path, or IPA path", Required: true},
		{Name: "extract_apis", Type: "bool", Default: true, Description: "Extract API endpoints from configs"},
		{Name: "check_storage", Type: "bool", Default: true, Description: "Check for insecure storage patterns"},
		{Name: "check_cert_pinning", Type: "bool", Default: true, Description: "Check certificate pinning"},
	}
}

func (m *MobileScanner) Validate(opts map[string]interface{}) error {
	if _, ok := opts["target"]; !ok {
		return fmt.Errorf("target is required")
	}
	return nil
}
