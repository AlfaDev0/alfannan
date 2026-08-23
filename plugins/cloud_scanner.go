package plugins

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"
	"alfannan/framework"
)

type CloudScanner struct {
	status framework.ModuleStatus
}

func init() {
	framework.GlobalRegistry.Register(&CloudScanner{})
}

func (m *CloudScanner) Info() framework.ModuleInfo {
	return framework.ModuleInfo{
		ID:          "cloud-scanner",
		Name:        "Cloud Security Scanner",
		Version:     "1.0.0",
		Author:      "Qaher Team",
		Description: "يسح ضوئيًا للخدمات السحابية - AWS/GCP/Azure metadata & S3 enumeration",
		Type:        framework.TypeCloud,
		Tags:        []string{"cloud", "aws", "gcp", "azure", "ssrf", "s3"},
		Platforms:   []string{"linux", "windows", "darwin"},
		License:     "UNLICENSE",
	}
}

func (m *CloudScanner) Init(ctx context.Context) error {
	m.status = framework.StatusActive
	return nil
}

func (m *CloudScanner) Run(ctx context.Context, opts map[string]interface{}, auth *framework.AuthContext) (*framework.Result, error) {
	target, _ := opts["target"].(string)
	if target == "" {
		return nil, fmt.Errorf("target is required")
	}

	var findings []string
	client := &http.Client{Timeout: 5 * time.Second}

	metadataEndpoints := []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://metadata.google.internal/computeMetadata/v1/",
		"http://169.254.169.254/metadata/instance?api-version=2021-02-01",
	}

	for _, ep := range metadataEndpoints {
		req, err := http.NewRequestWithContext(ctx, "GET", ep, nil)
		if err != nil {
			continue
		}
		if strings.Contains(ep, "google") {
			req.Header.Set("Metadata-Flavor", "Google")
		}
		resp, err := client.Do(req)
		if err == nil && resp.StatusCode == 200 {
			findings = append(findings, fmt.Sprintf("Metadata endpoint accessible: %s", ep))
			resp.Body.Close()
		}
	}

	s3Buckets := []string{
		fmt.Sprintf("https://%s.s3.amazonaws.com", target),
		fmt.Sprintf("https://%s.s3.us-east-1.amazonaws.com", target),
	}
	for _, url := range s3Buckets {
		resp, err := client.Get(url)
		if err == nil {
			if resp.StatusCode == 200 || resp.StatusCode == 403 {
				findings = append(findings, fmt.Sprintf("S3 bucket accessible: %s (HTTP %d)", url, resp.StatusCode))
			}
			resp.Body.Close()
		}
	}

	if len(findings) == 0 {
		findings = append(findings, "No cloud metadata or S3 endpoints found accessible")
	}

	return &framework.Result{
		Status: "success",
		Data:   map[string]interface{}{"target": target, "findings": findings},
		Output: findings,
	}, nil
}

func (m *CloudScanner) Stop(ctx context.Context) error {
	m.status = framework.StatusInactive
	return nil
}

func (m *CloudScanner) Status() framework.ModuleStatus {
	return m.status
}

func (m *CloudScanner) Options() []framework.Option {
	return []framework.Option{
		{Name: "target", Type: "string", Description: "Target domain or IP", Required: true},
		{Name: "check_s3", Type: "bool", Default: true, Description: "Check S3 bucket permissions"},
		{Name: "check_metadata", Type: "bool", Default: true, Description: "Check cloud metadata endpoints"},
	}
}

func (m *CloudScanner) Validate(opts map[string]interface{}) error {
	if _, ok := opts["target"]; !ok {
		return fmt.Errorf("target is required")
	}
	return nil
}
