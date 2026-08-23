package core

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

type CIIntegrationType string

const (
	CIGitHub   CIIntegrationType = "github"
	CIGitLab   CIIntegrationType = "gitlab"
	CIJenkins  CIIntegrationType = "jenkins"
	CIAzureDev CIIntegrationType = "azure_devops"
)

type CIIntegration struct {
	Type       CIIntegrationType `json:"type"`
	Endpoint   string            `json:"endpoint"`
	Token      string            `json:"token"`
	Project    string            `json:"project"`
	Enabled    bool              `json:"enabled"`
}

type CIScanResult struct {
	ScanID     string    `json:"scan_id"`
	Target     string    `json:"target"`
	Status     string    `json:"status"`
	Findings   int       `json:"findings"`
	Critical   int       `json:"critical"`
	High       int       `json:"high"`
	Medium     int       `json:"medium"`
	Low        int       `json:"low"`
	Summary    string    `json:"summary"`
	Passed     bool      `json:"passed"`
	Timestamp  time.Time `json:"timestamp"`
}

type CIManager struct {
	mu       sync.RWMutex
	configs  map[CIIntegrationType]*CIIntegration
	client   *http.Client
}

var GlobalCI *CIManager

func init() {
	GlobalCI = &CIManager{
		configs: make(map[CIIntegrationType]*CIIntegration),
		client:  &http.Client{Timeout: 30 * time.Second},
	}
}

func (cim *CIManager) Register(cfg CIIntegration) {
	cim.mu.Lock()
	cim.configs[cfg.Type] = &cfg
	cim.mu.Unlock()
	fmt.Printf("  %sCI %s configured: %s%s\n", Green, cfg.Type, cfg.Endpoint, Reset)
}

func (cim *CIManager) ReportResult(result CIScanResult) {
	cim.mu.RLock()
	defer cim.mu.RUnlock()

	for _, cfg := range cim.configs {
		if !cfg.Enabled {
			continue
		}
		switch cfg.Type {
		case CIGitHub:
			cim.reportGitHub(cfg, result)
		case CIGitLab:
			cim.reportGitLab(cfg, result)
		case CIJenkins:
			cim.reportJenkins(cfg, result)
		case CIAzureDev:
			cim.reportAzureDev(cfg, result)
		}
	}
}

func (cim *CIManager) reportGitHub(cfg *CIIntegration, result CIScanResult) {
	owner, repo := parseGitHubProject(cfg.Project)

	// Create check run
	checkPayload := map[string]interface{}{
		"name":       "Alfannan Security Scan",
		"head_sha":   os.Getenv("GITHUB_SHA"),
		"status":     "completed",
		"conclusion": map[bool]string{true: "success", false: "failure"}[result.Passed],
		"output": map[string]interface{}{
			"title":   fmt.Sprintf("Alfannan: %d findings", result.Findings),
			"summary": result.Summary,
			"text": fmt.Sprintf("Critical: %d\nHigh: %d\nMedium: %d\nLow: %d\n",
				result.Critical, result.High, result.Medium, result.Low),
		},
	}

	data, _ := json.Marshal(checkPayload)
	req, _ := http.NewRequest("POST",
		fmt.Sprintf("https://api.github.com/repos/%s/%s/check-runs", owner, repo),
		bytes.NewBuffer(data))
	req.Header.Set("Authorization", "Bearer "+cfg.Token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/vnd.github.v3+json")
	resp, err := cim.client.Do(req)
	if err == nil {
		resp.Body.Close()
	}

	// Create issue if critical findings
	if result.Critical > 0 {
		issuePayload := map[string]interface{}{
			"title": fmt.Sprintf("Critical security findings: %d critical vulnerabilities", result.Critical),
			"body":  fmt.Sprintf("Alfannan scan detected %d critical issues in %s.\n\n%s", result.Critical, result.Target, result.Summary),
			"labels": []string{"security", "critical"},
		}
		issueData, _ := json.Marshal(issuePayload)
		req2, _ := http.NewRequest("POST",
			fmt.Sprintf("https://api.github.com/repos/%s/%s/issues", owner, repo),
			bytes.NewBuffer(issueData))
		req2.Header.Set("Authorization", "Bearer "+cfg.Token)
		req2.Header.Set("Content-Type", "application/json")
		resp2, _ := cim.client.Do(req2)
		if resp2 != nil {
			resp2.Body.Close()
		}
	}
}

func (cim *CIManager) reportGitLab(cfg *CIIntegration, result CIScanResult) {
	payload := map[string]interface{}{
		"id":     cfg.Project,
		"status": map[bool]string{true: "passed", false: "failed"}[result.Passed],
		"name":   "alfannan_security",
		"description": fmt.Sprintf("Findings: %d (C:%d H:%d M:%d L:%d)",
			result.Findings, result.Critical, result.High, result.Medium, result.Low),
	}

	data, _ := json.Marshal(payload)
	req, _ := http.NewRequest("POST",
		fmt.Sprintf("%s/api/v4/projects/%s/statuses/%s", cfg.Endpoint, cfg.Project, os.Getenv("CI_COMMIT_SHA")),
		bytes.NewBuffer(data))
	req.Header.Set("PRIVATE-TOKEN", cfg.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := cim.client.Do(req)
	if err == nil {
		resp.Body.Close()
	}
}

func (cim *CIManager) reportJenkins(cfg *CIIntegration, result CIScanResult) {
	payload := map[string]interface{}{
		"scan_id":   result.ScanID,
		"target":    result.Target,
		"status":    result.Status,
		"findings":  result.Findings,
		"critical":  result.Critical,
		"high":      result.High,
		"medium":    result.Medium,
		"low":       result.Low,
		"passed":    result.Passed,
		"summary":   result.Summary,
		"timestamp": result.Timestamp,
	}

	data, _ := json.Marshal(payload)
	req, _ := http.NewRequest("POST",
		cfg.Endpoint+"/job/alfannan-security/scan-result",
		bytes.NewBuffer(data))
	req.Header.Set("Authorization", "Bearer "+cfg.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := cim.client.Do(req)
	if err == nil {
		resp.Body.Close()
	}
}

func (cim *CIManager) reportAzureDev(cfg *CIIntegration, result CIScanResult) {
	org, project := parseAzureProject(cfg.Project)
	payload := map[string]interface{}{
		"name":       "Alfannan.Security",
		"result":     map[bool]string{true: "succeeded", false: "failed"}[result.Passed],
		"state":      "completed",
		"description": fmt.Sprintf("Found %d vulnerabilities", result.Findings),
	}

	data, _ := json.Marshal(payload)
	req, _ := http.NewRequest("POST",
		fmt.Sprintf("https://dev.azure.com/%s/%s/_apis/build/status?api-version=7.0", org, project),
		bytes.NewBuffer(data))
	req.Header.Set("Authorization", "Basic "+cfg.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := cim.client.Do(req)
	if err == nil {
		resp.Body.Close()
	}
}

func (cim *CIManager) CreateGitHubAction(target string) string {
	return fmt.Sprintf(`name: Alfannan Security Scan
on: [push, pull_request]
jobs:
  security-scan:
    runs-on: ubuntu-latest
    steps:
    - uses: actions/checkout@v4
    - name: Alfannan Security Scan
      run: |
        curl -sL https://alfannan.local/scan -d '{"target": "%s"}' | tee result.json
    - name: Upload Results
      uses: actions/upload-artifact@v4
      with:
        name: alfannan-results
        path: result.json
`, target)
}

func (cim *CIManager) CreateGitLabCI(target string) string {
	return fmt.Sprintf(`stages:
  - security

alfannan-scan:
  stage: security
  image: alfannan/security:latest
  script:
    - alfannan scan %s --format json -o result.json
  artifacts:
    paths:
      - result.json
`, target)
}

func (cim *CIManager) Jenkinsfile(target string) string {
	return fmt.Sprintf(`pipeline {
    agent any
    stages {
        stage('Security Scan') {
            steps {
                sh 'alfannan scan %s --format json -o result.json'
            }
        }
        stage('Report') {
            steps {
                archiveArtifacts artifacts: 'result.json'
            }
        }
    }
    post {
        always {
            junit 'result.json'
        }
    }
}
`, target)
}

func parseGitHubProject(project string) (string, string) {
	parts := strings.SplitN(project, "/", 2)
	if len(parts) == 2 {
		return parts[0], parts[1]
	}
	return project, project
}

func parseAzureProject(project string) (string, string) {
	parts := strings.SplitN(project, "/", 2)
	if len(parts) == 2 {
		return parts[0], parts[1]
	}
	return project, "default"
}

func InitGitHubIntegration(token, project string) {
	GlobalCI.Register(CIIntegration{
		Type: CIGitHub, Endpoint: "https://api.github.com",
		Token: token, Project: project, Enabled: true,
	})
}

func InitGitLabIntegration(endpoint, token, project string) {
	GlobalCI.Register(CIIntegration{
		Type: CIGitLab, Endpoint: endpoint,
		Token: token, Project: project, Enabled: true,
	})
}

func InitJenkinsIntegration(endpoint, token string) {
	GlobalCI.Register(CIIntegration{
		Type: CIJenkins, Endpoint: endpoint,
		Token: token, Enabled: true,
	})
}

func CIScanComplete(scanID, target string, findings int, critical, high, medium, low int, passed bool) {
	result := CIScanResult{
		ScanID:    scanID,
		Target:    target,
		Status:    "completed",
		Findings:  findings,
		Critical:  critical,
		High:      high,
		Medium:    medium,
		Low:       low,
		Summary:   fmt.Sprintf("Alfannan scan: %d findings (%d critical)", findings, critical),
		Passed:    passed,
		Timestamp: time.Now(),
	}
	GlobalCI.ReportResult(result)
}

func GenerateCIConfigs(target string) map[string]string {
	return map[string]string{
		"github_actions.yml": GlobalCI.CreateGitHubAction(target),
		".gitlab-ci.yml":     GlobalCI.CreateGitLabCI(target),
		"Jenkinsfile":        GlobalCI.Jenkinsfile(target),
	}
}

func PrintCIStatus() {
	GlobalCI.mu.RLock()
	defer GlobalCI.mu.RUnlock()

	fmt.Printf("\n  %sCI/CD Integration Status%s\n", Bold+Cyan, Reset)
	fmt.Printf("  %s\n", strings.Repeat("═", 40))
	for _, cfg := range GlobalCI.configs {
		status := Green + "enabled" + Reset
		if !cfg.Enabled {
			status = Red + "disabled" + Reset
		}
		fmt.Printf("  %s%-15s%s %s %s\n", Cyan, cfg.Type, Reset, status, BrightBlack+cfg.Project+Reset)
	}
	if len(GlobalCI.configs) == 0 {
		fmt.Printf("  %sNo CI integrations configured%s\n", BrightBlack, Reset)
	}
	fmt.Println()
}
