package scanner

import (
	"fmt"
	"net/http"
	"strings"

	"alfannan/core"
)

type ContainerVuln struct {
	Endpoint string `json:"endpoint"`
	Type     string `json:"type"`
	Detail   string `json:"detail"`
	Severity string `json:"severity"`
}

func DetectContainerVulns(target string) []ContainerVuln {
	var vulns []ContainerVuln
	client := core.NewHTTPClient(10)

	// Docker Registry API
	dockerPaths := []string{
		"/v2/_catalog",
		"/v2/tags/list",
		"/v2/manifests/latest",
		"/_ping",
	}

	for _, path := range dockerPaths {
		u := strings.TrimSuffix(target, "/") + path
		req, _ := http.NewRequest("GET", u, nil)
		req.Header.Set("Accept", "application/json")

		resp, body, err := client.Do(req)
		if err != nil {
			continue
		}
		resp.Body.Close()

		bodyStr := string(body)
		if resp.StatusCode == 200 {
			vulnType := "docker_registry_accessible"
			severity := "high"

			if strings.Contains(bodyStr, "repositories") || strings.Contains(bodyStr, "tags") || strings.Contains(bodyStr, "name") {
				vulnType = "docker_registry_listing"
				severity = "critical"
			}

			vulns = append(vulns, ContainerVuln{
				Endpoint: u,
				Type:     vulnType,
				Detail:   fmt.Sprintf("Docker registry API accessible: %s", path),
				Severity: severity,
			})
		}
	}

	// Kubernetes API
	kubePaths := []string{
		"/api/v1",
		"/api/v1/namespaces",
		"/api/v1/pods",
		"/api/v1/services",
		"/api/v1/secrets",
		"/api/v1/configmaps",
		"/apis/apps/v1/deployments",
		"/apis/rbac.authorization.k8s.io/v1/roles",
		"/apis/rbac.authorization.k8s.io/v1/clusterroles",
		"/healthz",
		"/readyz",
		"/livez",
		"/openapi/v2",
		"/swagger.json",
		"/swaggerapi",
		"/version",
		"/api",
		"/apis",
	}

	for _, path := range kubePaths {
		u := strings.TrimSuffix(target, "/") + path
		req, _ := http.NewRequest("GET", u, nil)

		resp, body, err := client.Do(req)
		if err != nil {
			continue
		}
		resp.Body.Close()

		bodyStr := string(body)
		if resp.StatusCode == 200 {
			vulnType := "kubernetes_api_accessible"
			severity := "critical"

			if strings.Contains(bodyStr, "kind") && strings.Contains(bodyStr, "apiVersion") {
				vulnType = "kubernetes_api_data"
				severity = "critical"
			}

			if strings.Contains(bodyStr, "secrets") || strings.Contains(bodyStr, "configmaps") {
				vulnType = "kubernetes_secrets_exposed"
				severity = "critical"
			}

			vulns = append(vulns, ContainerVuln{
				Endpoint: u,
				Type:     vulnType,
				Detail:   fmt.Sprintf("Kubernetes API accessible: %s (%d)", path, resp.StatusCode),
				Severity: severity,
			})
		}

		if resp.StatusCode == 403 || resp.StatusCode == 401 {
			vulns = append(vulns, ContainerVuln{
				Endpoint: u,
				Type:     "kubernetes_api_requires_auth",
				Detail:   fmt.Sprintf("Kubernetes API requires auth at: %s (%d)", path, resp.StatusCode),
				Severity: "medium",
			})
		}
	}

	// Container runtime sockets (SSRF potential)
	socketPaths := []string{
		"/var/run/docker.sock",
		"/var/run/containerd/containerd.sock",
		"/run/docker.sock",
		"/run/containerd/containerd.sock",
		"/run/crio/crio.sock",
	}

	for _, sp := range socketPaths {
		u := strings.TrimSuffix(target, "/") + sp
		req, _ := http.NewRequest("GET", u, nil)
		resp, _, err := client.Do(req)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 || resp.StatusCode == 301 || resp.StatusCode == 302 {
				vulns = append(vulns, ContainerVuln{
					Endpoint: u,
					Type:     "container_socket_exposed",
					Detail:   fmt.Sprintf("Container runtime socket exposed: %s (%d)", sp, resp.StatusCode),
					Severity: "critical",
				})
			}
		}
	}

	// Docker daemon API
	dockerDaemonPaths := []string{
		"/containers/json",
		"/images/json",
		"/info",
		"/version",
		"/containers/json?all=true",
	}

	for _, path := range dockerDaemonPaths {
		u := strings.TrimSuffix(target, "/") + path
		req, _ := http.NewRequest("GET", u, nil)
		req.Header.Set("Accept", "application/json")

		resp, body, err := client.Do(req)
		if err != nil {
			continue
		}
		resp.Body.Close()

		bodyStr := string(body)
		if resp.StatusCode == 200 && len(bodyStr) > 0 {
			vulns = append(vulns, ContainerVuln{
				Endpoint: u,
				Type:     "docker_daemon_api",
				Detail:   fmt.Sprintf("Docker daemon API accessible: %s", path),
				Severity: "critical",
			})

			if strings.Contains(bodyStr, "Containers") || strings.Contains(bodyStr, "containers") {
				vulns = append(vulns, ContainerVuln{
					Endpoint: u,
					Type:     "docker_container_listing",
					Detail:   "Docker containers listing accessible",
					Severity: "critical",
				})
			}
		}
	}

	// Dockerfile / container config exposure
	containerConfigPaths := []string{
		"/Dockerfile", "/docker-compose.yml",
		"/.dockerignore", "/docker-compose.yaml",
		"/Dockerfile.prod", "/Dockerfile.dev",
		"/k8s/deployment.yaml", "/k8s/service.yaml",
		"/kubernetes/deployment.yaml",
		"/helm/values.yaml", "/chart/values.yaml",
		"/.helm/values.yaml",
	}

	for _, path := range containerConfigPaths {
		u := strings.TrimSuffix(target, "/") + path
		req, _ := http.NewRequest("GET", u, nil)
		resp, body, err := client.Do(req)
		if err != nil {
			continue
		}
		resp.Body.Close()

		bodyStr := string(body)
		if resp.StatusCode == 200 && len(bodyStr) > 0 && len(bodyStr) < 100000 {
			if strings.Contains(bodyStr, "FROM ") ||
				strings.Contains(bodyStr, "RUN ") ||
				strings.Contains(bodyStr, "COPY ") ||
				strings.Contains(bodyStr, "ENV ") ||
				strings.Contains(bodyStr, "EXPOSE ") ||
				strings.Contains(bodyStr, "CMD ") ||
				strings.Contains(bodyStr, "ENTRYPOINT ") ||
				strings.Contains(bodyStr, "apiVersion") {
				vulns = append(vulns, ContainerVuln{
					Endpoint: u,
					Type:     "container_config_exposed",
					Detail:   fmt.Sprintf("Container configuration file exposed: %s", path),
					Severity: "high",
				})
			}
		}
	}

	return vulns
}
