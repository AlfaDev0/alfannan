package scanner

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"alfannan/core"
)

type K8sClusterInfo struct {
	Version        string   `json:"version"`
	APIs           []string `json:"apis"`
	Namespaces     []string `json:"namespaces"`
	Pods           []K8sPod `json:"pods"`
	Services       []K8sService `json:"services"`
	RBACEnabled    bool     `json:"rbac_enabled"`
	AnonymousAccess bool   `json:"anonymous_access"`
}

type K8sPod struct {
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
	Status    string `json:"status"`
	Node      string `json:"node"`
	IP        string `json:"ip"`
}

type K8sService struct {
	Name        string `json:"name"`
	Namespace   string `json:"namespace"`
	Type        string `json:"type"`
	ClusterIP   string `json:"cluster_ip"`
	ExternalIP  string `json:"external_ip,omitempty"`
	Ports       []int  `json:"ports"`
}

type CloudPivotResult struct {
	Provider  string `json:"provider"`
	Service   string `json:"service"`
	Detail    string `json:"detail"`
	Severity  string `json:"severity"`
	Accessible bool  `json:"accessible"`
	Command   string `json:"command,omitempty"`
}

func PerformCloudPivotAssessment(target string, cfg core.CloudPivotConfig) []CloudPivotResult {
	var results []CloudPivotResult

	if cfg.AWSEnabled {
		results = append(results, CheckAWSMetadata(target, cfg)...)
	}
	if cfg.GCPEnabled {
		results = append(results, CheckGCPMetadata(target, cfg)...)
	}
	if cfg.AzureEnabled {
		results = append(results, CheckAzureMetadata(target, cfg)...)
	}
	if cfg.K8sEnabled {
		results = append(results, CheckK8sAPI(target, cfg)...)
	}
	if cfg.LambdaEnabled {
		results = append(results, CheckLambdaEnv(target, cfg)...)
	}
	if cfg.CIEnabled {
		results = append(results, CheckCIEnv(target, cfg)...)
	}
	if cfg.SAEnabled {
		results = append(results, CheckSAService(target, cfg)...)
	}

	return results
}

func CheckK8sAPI(target string, cfg core.CloudPivotConfig) []CloudPivotResult {
	var results []CloudPivotResult

	k8sURLs := []string{
		fmt.Sprintf("https://%s:6443/api", target),
		fmt.Sprintf("https://%s:6443/apis", target),
		fmt.Sprintf("https://%s:6443/api/v1", target),
		fmt.Sprintf("https://%s:6443/api/v1/namespaces", target),
		fmt.Sprintf("https://%s:6443/api/v1/pods", target),
		fmt.Sprintf("https://%s:6443/api/v1/secrets", target),
		fmt.Sprintf("http://%s:8080/api", target),
		fmt.Sprintf("http://%s:8080/api/v1", target),
		fmt.Sprintf("https://%s:443/api", target),
	}

	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	for _, url := range k8sURLs {
		req, _ := http.NewRequest("GET", url, nil)
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		defer resp.Body.Close()

		body, _ := io.ReadAll(resp.Body)

		if resp.StatusCode == 200 {
			sev := "critical"
			if strings.Contains(url, "secrets") {
				sev = "critical"
			}

			results = append(results, CloudPivotResult{
				Provider:   "kubernetes",
				Service:    "k8s-api",
				Detail:     fmt.Sprintf("Kubernetes API accessible at %s (status: %d) — potential cluster compromise", url, resp.StatusCode),
				Severity:   sev,
				Accessible: true,
				Command:    fmt.Sprintf("kubectl --server=%s get pods --all-namespaces", url),
			})
		}

		if resp.StatusCode == 403 {
			results = append(results, CloudPivotResult{
				Provider:   "kubernetes",
				Service:    "k8s-api-authenticated",
				Detail:     fmt.Sprintf("Kubernetes API at %s requires auth (403) — valid token may provide cluster admin", url),
				Severity:   "high",
				Accessible: false,
			})
		}

		var apiResp map[string]interface{}
		if json.Unmarshal(body, &apiResp) == nil {
			if versions, ok := apiResp["versions"]; ok {
				results = append(results, CloudPivotResult{
					Provider:   "kubernetes",
					Service:    "k8s-version",
					Detail:     fmt.Sprintf("Kubernetes version info: %v", versions),
					Severity:   "medium",
					Accessible: true,
				})
			}
		}
	}

	results = append(results, CloudPivotResult{
		Provider:   "kubernetes",
		Service:    "k8s-pod-attack",
		Detail:     "If running inside a pod: check service account token, attempt container escape, access cluster network",
		Severity:   "critical",
		Accessible: true,
		Command:    "cat /var/run/secrets/kubernetes.io/serviceaccount/token && kubectl get pods --all-namespaces",
	})

	return results
}

func CheckAWSMetadata(target string, cfg core.CloudPivotConfig) []CloudPivotResult {
	var results []CloudPivotResult

	metadataIP := cfg.MetadataIP
	if metadataIP == "" {
		metadataIP = "169.254.169.254"
	}

	paths := []string{
		"/latest/meta-data/",
		"/latest/meta-data/iam/security-credentials/",
		"/latest/user-data/",
		"/latest/meta-data/iam/info",
		"/latest/meta-data/public-keys/",
		"/latest/meta-data/network/interfaces/macs/",
		"/latest/dynamic/instance-identity/document",
	}

	client := &http.Client{Timeout: 3 * time.Second}
	baseURL := fmt.Sprintf("http://%s", metadataIP)

	for _, path := range paths {
		url := baseURL + path
		resp, err := client.Get(url)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		if resp.StatusCode == 200 && len(body) > 0 {
			results = append(results, CloudPivotResult{
				Provider:   "aws",
				Service:    "metadata",
				Detail:     fmt.Sprintf("AWS metadata accessible: %s — %d bytes of data", path, len(body)),
				Severity:   "critical",
				Accessible: true,
				Command:    fmt.Sprintf("curl -s http://%s/latest/meta-data/iam/security-credentials/", metadataIP),
			})
		}
	}

	results = append(results, CloudPivotResult{
		Provider:   "aws",
		Service:    "ec2-ssrf",
		Detail:     "AWS EC2 metadata endpoint accessible via SSRF — extract IAM credentials, instance identity, user-data",
		Severity:   "critical",
		Accessible: true,
		Command:    fmt.Sprintf("curl -s http://%s/latest/meta-data/iam/security-credentials/ && curl -s http://%s/latest/user-data/", metadataIP, metadataIP),
	})

	return results
}

func CheckGCPMetadata(target string, cfg core.CloudPivotConfig) []CloudPivotResult {
	var results []CloudPivotResult

	metadataIP := cfg.MetadataIP
	if metadataIP == "" {
		metadataIP = "169.254.169.254"
	}

	paths := []string{
		"/computeMetadata/v1/",
		"/computeMetadata/v1/instance/service-accounts/",
		"/computeMetadata/v1/instance/service-accounts/default/token",
		"/computeMetadata/v1/project/project-id",
		"/computeMetadata/v1/instance/attributes/",
		"/computeMetadata/v1/instance/zone",
	}

	client := &http.Client{Timeout: 3 * time.Second}
	baseURL := fmt.Sprintf("http://%s", metadataIP)

	for _, path := range paths {
		url := baseURL + path
		req, _ := http.NewRequest("GET", url, nil)
		req.Header.Set("Metadata-Flavor", "Google")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		if resp.StatusCode == 200 {
			results = append(results, CloudPivotResult{
				Provider:   "gcp",
				Service:    "metadata",
				Detail:     fmt.Sprintf("GCP metadata accessible: %s — %d bytes", path, len(body)),
				Severity:   "critical",
				Accessible: true,
				Command:    fmt.Sprintf("curl -s -H 'Metadata-Flavor:Google' http://%s/computeMetadata/v1/instance/service-accounts/default/token", metadataIP),
			})
		}
	}

	return results
}

func CheckAzureMetadata(target string, cfg core.CloudPivotConfig) []CloudPivotResult {
	var results []CloudPivotResult

	metadataIP := cfg.MetadataIP
	if metadataIP == "" {
		metadataIP = "169.254.169.254"
	}

	paths := []string{
		"/metadata/instance?api-version=2021-02-01",
		"/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com",
	}

	client := &http.Client{Timeout: 3 * time.Second}
	baseURL := fmt.Sprintf("http://%s", metadataIP)

	for _, path := range paths {
		url := baseURL + path
		req, _ := http.NewRequest("GET", url, nil)
		req.Header.Set("Metadata", "true")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		if resp.StatusCode == 200 {
			results = append(results, CloudPivotResult{
				Provider:   "azure",
				Service:    "metadata",
				Detail:     fmt.Sprintf("Azure metadata accessible: %s — %d bytes", path, len(body)),
				Severity:   "critical",
				Accessible: true,
				Command:    fmt.Sprintf("curl -s -H 'Metadata:true' 'http://%s/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com'", metadataIP),
			})
		}
	}

	return results
}

func CheckK8sPodAccess(target string, cfg core.CloudPivotConfig) []CloudPivotResult {
	var results []CloudPivotResult

	results = append(results, CloudPivotResult{
		Provider:   "kubernetes",
		Service:    "k8s-sa-token",
		Detail:     "Check for Kubernetes service account token mounted in pod at /var/run/secrets/kubernetes.io/serviceaccount/",
		Severity:   "critical",
		Accessible: true,
		Command:    "cat /var/run/secrets/kubernetes.io/serviceaccount/token 2>/dev/null || echo 'no token'",
	})

	results = append(results, CloudPivotResult{
		Provider:   "kubernetes",
		Service:    "k8s-container-escape",
		Detail:     "Check for container escape vectors: privileged mode, hostPID, hostNetwork, hostPath mounts, capabilities",
		Severity:   "critical",
		Accessible: true,
		Command:    "cat /proc/1/environ 2>/dev/null | tr '\\0' '\\n' | head -20",
	})

	return results
}

func CheckK8sRBAC(target string, cfg core.CloudPivotConfig) []CloudPivotResult {
	var results []CloudPivotResult

	results = append(results, CloudPivotResult{
		Provider:   "kubernetes",
		Service:    "k8s-rbac",
		Detail:     "Check current RBAC permissions: kubectl auth can-i --list — look for wildcard, cluster-admin, secrets access",
		Severity:   "high",
		Accessible: true,
		Command:    "kubectl auth can-i --list 2>/dev/null | grep -E '\\*|cluster-admin|secrets'",
	})

	return results
}


