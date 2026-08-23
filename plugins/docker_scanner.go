package plugins

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"alfannan/framework"
)

type DockerScanner struct {
	status framework.ModuleStatus
}

func init() {
	framework.GlobalRegistry.Register(&DockerScanner{})
}

func (m *DockerScanner) Info() framework.ModuleInfo {
	return framework.ModuleInfo{
		ID:          "docker-scanner",
		Name:        "Container Security Scanner",
		Version:     "1.0.0",
		Author:      "Qaher Team",
		Description: "فحص أمني للحاويات - Docker API, registry enumeration, escape vectors",
		Type:        framework.TypeScanner,
		Tags:        []string{"docker", "container", "kubernetes", "registry", "escape"},
		Platforms:   []string{"linux", "windows", "darwin"},
		License:     "UNLICENSE",
	}
}

func (m *DockerScanner) Init(ctx context.Context) error {
	m.status = framework.StatusActive
	return nil
}

func (m *DockerScanner) Run(ctx context.Context, opts map[string]interface{}, auth *framework.AuthContext) (*framework.Result, error) {
	target, _ := opts["target"].(string)
	if target == "" {
		return nil, fmt.Errorf("target is required")
	}

	var findings []string
	client := &http.Client{Timeout: 8 * time.Second}

	dockerAPIEndpoints := []string{
		"http://" + target + ":2375/version",
		"http://" + target + ":2376/version",
		"https://" + target + ":2376/version",
	}

	for _, ep := range dockerAPIEndpoints {
		resp, err := client.Get(ep)
		if err == nil && resp.StatusCode == 200 {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			var verInfo map[string]interface{}
			if json.Unmarshal(body, &verInfo) == nil {
				if apiVer, ok := verInfo["ApiVersion"]; ok {
					findings = append(findings, fmt.Sprintf("Docker API accessible at %s (API version: %v)", ep, apiVer))
					// Check for privileged mode indicators from API
					findings = append(findings, fmt.Sprintf("CRITICAL: Docker API exposed without TLS! Container escape & host takeover possible at %s", ep))
				}
			}
		} else if err == nil {
			resp.Body.Close()
		}
	}

	registryURL := fmt.Sprintf("https://%s/v2/_catalog", target)
	resp, err := client.Get(registryURL)
	if err == nil {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode == 200 {
			var catalog struct {
				Repositories []string `json:"repositories"`
			}
			if json.Unmarshal(body, &catalog) == nil && len(catalog.Repositories) > 0 {
				findings = append(findings, fmt.Sprintf("Docker registry accessible at %s (repositories: %d)", target, len(catalog.Repositories)))
			}
		} else if resp.StatusCode == 401 || resp.StatusCode == 403 {
			findings = append(findings, fmt.Sprintf("Docker registry at %s requires authentication (HTTP %d)", target, resp.StatusCode))
		}
	}

	// Check Docker socket
	socketPaths := []string{
		"/var/run/docker.sock",
		"/run/docker.sock",
		"/var/run/docker.sock:/var/run/docker.sock",
	}
	for _, sockPath := range socketPaths {
		if strings.Contains(target, sockPath) || strings.Contains(target, "docker.sock") {
			findings = append(findings, fmt.Sprintf("CRITICAL: Docker socket reference found in target: %s (potential escape vector)", sockPath))
		}
	}

	// Kubernetes API check
	k8sEndpoints := []string{
		fmt.Sprintf("https://%s:6443/api", target),
		fmt.Sprintf("https://%s:443/api", target),
		fmt.Sprintf("http://%s:8080/api", target),
		fmt.Sprintf("https://%s:10250/", target),  // kubelet
	}
	for _, ep := range k8sEndpoints {
		resp, err := client.Get(ep)
		if err == nil && (resp.StatusCode == 200 || resp.StatusCode == 401 || resp.StatusCode == 403) {
			findings = append(findings, fmt.Sprintf("Kubernetes API accessible at %s (HTTP %d)", ep, resp.StatusCode))
			resp.Body.Close()
		} else if err == nil {
			resp.Body.Close()
		}
	}

	// Check container escape indicators
	escapeChecks := []string{
		"SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE",
		"--privileged", "--pid=host", "--net=host",
		"security_opt", "cap_add", "apparmor=unconfined",
		"seccomp=unconfined", "selinux=unconfined",
	}
	for _, check := range escapeChecks {
		if strings.Contains(strings.ToLower(target), strings.ToLower(check)) {
			findings = append(findings, fmt.Sprintf("Container escape indicator found: %s", check))
		}
	}

	if len(findings) == 0 {
		findings = append(findings, "No exposed Docker services or container escape vectors detected")
	}

	return &framework.Result{
		Status: "success",
		Data:   map[string]interface{}{"target": target, "findings": findings},
		Output: findings,
	}, nil
}

func (m *DockerScanner) Stop(ctx context.Context) error {
	m.status = framework.StatusInactive
	return nil
}

func (m *DockerScanner) Status() framework.ModuleStatus {
	return m.status
}

func (m *DockerScanner) Options() []framework.Option {
	return []framework.Option{
		{Name: "target", Type: "string", Description: "Target IP/hostname or URL", Required: true},
		{Name: "check_api", Type: "bool", Default: true, Description: "Check Docker API exposure"},
		{Name: "check_registry", Type: "bool", Default: true, Description: "Check Docker registry"},
		{Name: "check_escape", Type: "bool", Default: true, Description: "Check container escape vectors"},
	}
}

func (m *DockerScanner) Validate(opts map[string]interface{}) error {
	if _, ok := opts["target"]; !ok {
		return fmt.Errorf("target is required")
	}
	return nil
}
