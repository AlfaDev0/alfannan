package plugins

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"alfannan/framework"
)

type APIScanner struct {
	status framework.ModuleStatus
}

func init() {
	framework.GlobalRegistry.Register(&APIScanner{})
}

func (m *APIScanner) Info() framework.ModuleInfo {
	return framework.ModuleInfo{
		ID:          "api-scanner",
		Name:        "API Security Scanner",
		Version:     "1.0.0",
		Author:      "Qaher Team",
		Description: "فحص أمني لواجهات API - fuzzing endpoints, rate limiting, auth bypass",
		Type:        framework.TypeScanner,
		Tags:        []string{"api", "rest", "fuzzing", "auth", "rate-limit"},
		Platforms:   []string{"linux", "windows", "darwin"},
		License:     "UNLICENSE",
	}
}

func (m *APIScanner) Init(ctx context.Context) error {
	m.status = framework.StatusActive
	return nil
}

func (m *APIScanner) Run(ctx context.Context, opts map[string]interface{}, auth *framework.AuthContext) (*framework.Result, error) {
	baseURL, _ := opts["target"].(string)
	if baseURL == "" {
		return nil, fmt.Errorf("target is required")
	}
	baseURL = strings.TrimRight(baseURL, "/")

	var findings []string
	client := &http.Client{Timeout: 8 * time.Second}

	apiPaths := []string{
		"/api", "/api/v1", "/api/v2", "/v1", "/v2",
		"/swagger.json", "/openapi.json", "/api-docs",
		"/graphql", "/docs", "/redoc",
		"/.well-known/openid-configuration",
		"/health", "/healthz", "/ready",
	}
	authBypassTests := []string{
		"../../../../etc/passwd",
		"..%2f..%2f..%2f..%2fetc/passwd",
		"/admin", "/admin/", "/administrator",
		"//admin//", "/.%00/", "/%2e%2e/",
	}
	methods := []string{"GET", "POST", "PUT", "DELETE", "PATCH"}

	for _, path := range apiPaths {
		url := baseURL + path
		req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err == nil {
			if resp.StatusCode != 404 && resp.StatusCode != 0 {
				findings = append(findings, fmt.Sprintf("Endpoint discovered: %s (HTTP %d)", url, resp.StatusCode))
				if resp.StatusCode == 200 || resp.StatusCode == 401 {
					bodyBytes, _ := io.ReadAll(resp.Body)
					bodyStr := string(bodyBytes)
					if strings.Contains(bodyStr, "swagger") || strings.Contains(bodyStr, "openapi") {
						findings = append(findings, fmt.Sprintf("API documentation found at %s", url))
					}
				}
			}
			resp.Body.Close()
		}
	}

	for _, bypass := range authBypassTests {
		url := baseURL + bypass
		for _, method := range methods {
			req, err := http.NewRequestWithContext(ctx, method, url, nil)
			if err != nil {
				continue
			}
			resp, err := client.Do(req)
			if err == nil && resp.StatusCode != 404 && resp.StatusCode != 403 {
				findings = append(findings, fmt.Sprintf("Auth bypass test: %s %s (HTTP %d)", method, url, resp.StatusCode))
			}
			if err == nil {
				resp.Body.Close()
			}
		}
	}

	rateLimitTestURL := baseURL
	rateLimited := false
	for i := 0; i < 20; i++ {
		req, _ := http.NewRequestWithContext(ctx, "GET", rateLimitTestURL, nil)
		resp, err := client.Do(req)
		if err == nil {
			if resp.StatusCode == 429 || resp.StatusCode == 503 {
				findings = append(findings, fmt.Sprintf("Rate limiting detected after %d requests (HTTP %d)", i+1, resp.StatusCode))
				rateLimited = true
			}
			resp.Body.Close()
		}
		if rateLimited {
			break
		}
	}
	if !rateLimited {
		findings = append(findings, "No rate limiting detected after 20 rapid requests (potential abuse vector)")
	}

	if len(findings) == 0 {
		findings = append(findings, "No API endpoints or issues discovered")
	}

	return &framework.Result{
		Status: "success",
		Data:   map[string]interface{}{"target": baseURL, "findings": findings},
		Output: findings,
	}, nil
}

func (m *APIScanner) Stop(ctx context.Context) error {
	m.status = framework.StatusInactive
	return nil
}

func (m *APIScanner) Status() framework.ModuleStatus {
	return m.status
}

func (m *APIScanner) Options() []framework.Option {
	return []framework.Option{
		{Name: "target", Type: "string", Description: "Base API URL (e.g. https://api.example.com)", Required: true},
		{Name: "fuzz_endpoints", Type: "bool", Default: true, Description: "Fuzz common API endpoints"},
		{Name: "check_rate_limit", Type: "bool", Default: true, Description: "Check rate limiting"},
		{Name: "check_auth_bypass", Type: "bool", Default: true, Description: "Test auth bypass techniques"},
	}
}

func (m *APIScanner) Validate(opts map[string]interface{}) error {
	if _, ok := opts["target"]; !ok {
		return fmt.Errorf("target is required")
	}
	return nil
}
