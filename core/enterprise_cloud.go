package core

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
)

// ─── Kubernetes Admission Controller ─────────────────────────

type K8sAdmissionReview struct {
	APIVersion string            `json:"apiVersion"`
	Kind       string            `json:"kind"`
	Request    *K8sAdmissionReq  `json:"request,omitempty"`
	Response   *K8sAdmissionResp `json:"response,omitempty"`
}

type K8sAdmissionReq struct {
	UID       string          `json:"uid"`
	Operation string          `json:"operation"` // CREATE, UPDATE, DELETE
	Namespace string          `json:"namespace"`
	Name      string          `json:"name"`
	Object    json.RawMessage `json:"object"`
}

type K8sAdmissionResp struct {
	UID     string          `json:"uid"`
	Allowed bool            `json:"allowed"`
	Status  *K8sStatus      `json:"status,omitempty"`
	Patch   json.RawMessage `json:"patch,omitempty"`
}

type K8sStatus struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type K8sPodSpec struct {
	Containers []K8sContainer `json:"containers"`
	HostNetwork bool          `json:"hostNetwork"`
	HostPID     bool          `json:"hostPID"`
	HostIPC     bool          `json:"hostIPC"`
}

type K8sContainer struct {
	Name  string   `json:"name"`
	Image string   `json:"image"`
	Ports []K8sPort `json:"ports,omitempty"`
	SecurityContext *K8sSecurityContext `json:"securityContext,omitempty"`
}

type K8sPort struct {
	ContainerPort int `json:"containerPort"`
}

type K8sSecurityContext struct {
	Privileged               *bool `json:"privileged,omitempty"`
	AllowPrivilegeEscalation *bool `json:"allowPrivilegeEscalation,omitempty"`
	RunAsRoot                *bool `json:"runAsRoot,omitempty"`
}

type K8sPolicyRule struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Category    string `json:"category"` // "security", "compliance", "best-practice"
	Severity    string `json:"severity"`
	Check       func(spec *K8sPodSpec) (bool, string) `json:"-"`
}

type K8sAdmissionController struct {
	mu      sync.RWMutex
	rules   []K8sPolicyRule
	enabled bool
}

var GlobalK8sAdmission *K8sAdmissionController

func InitK8sAdmissionController() {
	GlobalK8sAdmission = &K8sAdmissionController{
		enabled: true,
	}
	GlobalK8sAdmission.registerDefaultRules()
}

func (k *K8sAdmissionController) registerDefaultRules() {
	k.rules = []K8sPolicyRule{
		{
			ID: "k8s-001", Name: "Privileged Container",
			Description: "Containers should not run in privileged mode",
			Category: "security", Severity: "critical",
			Check: func(spec *K8sPodSpec) (bool, string) {
				for _, c := range spec.Containers {
					if c.SecurityContext != nil && c.SecurityContext.Privileged != nil && *c.SecurityContext.Privileged {
						return false, fmt.Sprintf("Container %s is privileged", c.Name)
					}
				}
				return true, ""
			},
		},
		{
			ID: "k8s-002", Name: "Privilege Escalation",
			Description: "Containers should not allow privilege escalation",
			Category: "security", Severity: "high",
			Check: func(spec *K8sPodSpec) (bool, string) {
				for _, c := range spec.Containers {
					if c.SecurityContext != nil && c.SecurityContext.AllowPrivilegeEscalation != nil && *c.SecurityContext.AllowPrivilegeEscalation {
						return false, fmt.Sprintf("Container %s allows privilege escalation", c.Name)
					}
				}
				return true, ""
			},
		},
		{
			ID: "k8s-003", Name: "Running as Root",
			Description: "Containers should not run as root",
			Category: "security", Severity: "high",
			Check: func(spec *K8sPodSpec) (bool, string) {
				for _, c := range spec.Containers {
					if c.SecurityContext != nil && c.SecurityContext.RunAsRoot != nil && *c.SecurityContext.RunAsRoot {
						return false, fmt.Sprintf("Container %s runs as root", c.Name)
					}
				}
				return true, ""
			},
		},
		{
			ID: "k8s-004", Name: "Host Network Access",
			Description: "Pods should not use host network namespace",
			Category: "security", Severity: "critical",
			Check: func(spec *K8sPodSpec) (bool, string) {
				if spec.HostNetwork {
					return false, "Pod uses host network"
				}
				return true, ""
			},
		},
		{
			ID: "k8s-005", Name: "Host PID Access",
			Description: "Pods should not use host PID namespace",
			Category: "security", Severity: "high",
			Check: func(spec *K8sPodSpec) (bool, string) {
				if spec.HostPID {
					return false, "Pod uses host PID namespace"
				}
				return true, ""
			},
		},
		{
			ID: "k8s-006", Name: "Latest Image Tag",
			Description: "Containers should use fixed image tags, not 'latest'",
			Category: "best-practice", Severity: "medium",
			Check: func(spec *K8sPodSpec) (bool, string) {
				for _, c := range spec.Containers {
					if strings.HasSuffix(c.Image, ":latest") || !strings.Contains(c.Image, ":") {
						return false, fmt.Sprintf("Container %s uses tag '%s'", c.Name, c.Image)
					}
				}
				return true, ""
			},
		},
		{
			ID: "k8s-007", Name: "Exposed Ports",
			Description: "Containers should explicitly declare ports",
			Category: "best-practice", Severity: "low",
			Check: func(spec *K8sPodSpec) (bool, string) {
				for _, c := range spec.Containers {
					if len(c.Ports) == 0 {
						return false, fmt.Sprintf("Container %s has no declared ports", c.Name)
					}
				}
				return true, ""
			},
		},
	}
}

func (k *K8sAdmissionController) AddRule(rule K8sPolicyRule) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.rules = append(k.rules, rule)
}

func (k *K8sAdmissionController) Review(review *K8sAdmissionReview) *K8sAdmissionReview {
	k.mu.RLock()
	defer k.mu.RUnlock()

	if review.Request == nil {
		return &K8sAdmissionReview{
			APIVersion: review.APIVersion,
			Kind:       review.Kind,
			Response: &K8sAdmissionResp{
				UID:     review.Request.UID,
				Allowed: true,
			},
		}
	}

	// Parse the pod spec from the raw object
	var pod struct {
		Spec K8sPodSpec `json:"spec"`
	}
	if err := json.Unmarshal(review.Request.Object, &pod); err != nil {
		return &K8sAdmissionReview{
			APIVersion: review.APIVersion,
			Kind:       review.Kind,
			Response: &K8sAdmissionResp{
				UID:     review.Request.UID,
				Allowed: true,
			},
		}
	}

	var violations []string
	for _, rule := range k.rules {
		pass, msg := rule.Check(&pod.Spec)
		if !pass {
			violations = append(violations, fmt.Sprintf("[%s][%s] %s: %s", rule.Severity, rule.ID, rule.Name, msg))
		}
	}

	if len(violations) > 0 {
		return &K8sAdmissionReview{
			APIVersion: review.APIVersion,
			Kind:       review.Kind,
			Response: &K8sAdmissionResp{
				UID:     review.Request.UID,
				Allowed: false,
				Status: &K8sStatus{
					Code:    403,
					Message: fmt.Sprintf("Alfannan: Pod violates %d policy rules:\n%s", len(violations), strings.Join(violations, "\n")),
				},
			},
		}
	}

	return &K8sAdmissionReview{
		APIVersion: review.APIVersion,
		Kind:       review.Kind,
		Response: &K8sAdmissionResp{
			UID:     review.Request.UID,
			Allowed: true,
		},
	}
}

func (k *K8sAdmissionController) HandleAdmissionWebhook(w http.ResponseWriter, r *http.Request) {
	var review K8sAdmissionReview
	if err := json.NewDecoder(r.Body).Decode(&review); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	result := GlobalK8sAdmission.Review(&review)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(result)
}

// ─── Terraform / IaC Scanner ─────────────────────────────────

type IaCSourceType string

const (
	IaCTerraform IaCSourceType = "terraform"
	IaCCloudFormation IaCSourceType = "cloudformation"
	IaCKubernetes IaCSourceType = "kubernetes"
	IaCDocker IaCSourceType = "docker"
)

type IaCFinding struct {
	Source      IaCSourceType `json:"source"`
	File        string        `json:"file"`
	Line        int           `json:"line"`
	RuleID      string        `json:"rule_id"`
	Severity    string        `json:"severity"`
	Title       string        `json:"title"`
	Description string        `json:"description"`
	Remediation string        `json:"remediation"`
}

type IaCRule struct {
	ID          string            `json:"id"`
	Title       string            `json:"title"`
	Description string            `json:"description"`
	Severity    string            `json:"severity"`
	Category    string            `json:"category"`
	Patterns    []string          `json:"patterns"`
	Remediation string            `json:"remediation"`
	Sources     []IaCSourceType   `json:"sources"`
}

type IaCScanner struct {
	mu    sync.RWMutex
	rules []IaCRule
}

var GlobalIaCScanner *IaCScanner

func InitIaCScanner() {
	GlobalIaCScanner = &IaCScanner{}
	GlobalIaCScanner.registerDefaultRules()
}

func (s *IaCScanner) registerDefaultRules() {
	s.rules = []IaCRule{
		{
			ID: "iac-001", Title: "S3 Bucket Public Access",
			Description: "S3 buckets should block public access",
			Severity: "critical", Category: "cloud-security",
			Patterns: []string{`acl\s*=\s*"public-read"`, `acl\s*=\s*"public-read-write"`},
			Remediation: "Set acl = \"private\" and add block_public_access = true",
			Sources: []IaCSourceType{IaCTerraform, IaCCloudFormation},
		},
		{
			ID: "iac-002", Title: "Security Group Ingress 0.0.0.0/0",
			Description: "Security groups should not allow all inbound traffic",
			Severity: "critical", Category: "cloud-security",
			Patterns: []string{`cidr_blocks\s*=\s*\["0.0.0.0/0"\]`, `cidr_ipv4\s*=\s*"0.0.0.0/0"`},
			Remediation: "Restrict cidr_blocks to specific IP ranges instead of 0.0.0.0/0",
			Sources: []IaCSourceType{IaCTerraform, IaCCloudFormation},
		},
		{
			ID: "iac-003", Title: "Unencrypted RDS Instance",
			Description: "RDS instances should have storage encryption enabled",
			Severity: "high", Category: "cloud-security",
			Patterns: []string{`storage_encrypted\s*=\s*false`},
			Remediation: "Set storage_encrypted = true and specify kms_key_id",
			Sources: []IaCSourceType{IaCTerraform, IaCCloudFormation},
		},
		{
			ID: "iac-004", Title: "Container Privileged Mode",
			Description: "Containers should not run in privileged mode",
			Severity: "critical", Category: "container-security",
			Patterns: []string{`privileged\s*=\s*true`, `privileged:\s*true`},
			Remediation: "Remove privileged: true or set to false",
			Sources: []IaCSourceType{IaCTerraform, IaCKubernetes, IaCDocker},
		},
		{
			ID: "iac-005", Title: "Hardcoded Secrets",
			Description: "Avoid hardcoding passwords and secrets in IaC",
			Severity: "critical", Category: "security",
			Patterns: []string{`password\s*=`, `secret_key\s*=`, `api_token\s*=`, `access_key\s*=`},
			Remediation: "Use environment variables or secret management (AWS Secrets Manager, Vault)",
			Sources: []IaCSourceType{IaCTerraform, IaCCloudFormation},
		},
		{
			ID: "iac-006", Title: "Missing Tags",
			Description: "Resources should have required tags (Environment, Owner, CostCenter)",
			Severity: "low", Category: "governance",
			Patterns: []string{`resource\s+"aws_`},
			Remediation: "Add tags block with Environment, Owner, and CostCenter tags",
			Sources: []IaCSourceType{IaCTerraform, IaCCloudFormation},
		},
		{
			ID: "iac-007", Title: "EBS Volume Not Encrypted",
			Description: "EBS volumes should be encrypted at rest",
			Severity: "high", Category: "cloud-security",
			Patterns: []string{`encrypted\s*=\s*false`},
			Remediation: "Set encrypted = true or remove the line (default is true in modern providers)",
			Sources: []IaCSourceType{IaCTerraform},
		},
		{
			ID: "iac-008", Title: "IAM Policy Wildcard Action",
			Description: "IAM policies should not use * as action",
			Severity: "critical", Category: "iam-security",
			Patterns: []string{`Action\s*=\s*\["\*"\]`, `actions\s*=\s*\["\*"\]`},
			Remediation: "Specify exact actions needed (ec2:Describe*, s3:GetObject, etc.)",
			Sources: []IaCSourceType{IaCTerraform, IaCCloudFormation},
		},
		{
			ID: "iac-009", Title: "Public EC2 Instance",
			Description: "EC2 instances should not have public IPs",
			Severity: "high", Category: "cloud-security",
			Patterns: []string{`associate_public_ip_address\s*=\s*true`},
			Remediation: "Set associate_public_ip_address = false and use a NAT/ALB for outbound",
			Sources: []IaCSourceType{IaCTerraform},
		},
		{
			ID: "iac-010", Title: "Root EBS Volume Not Encrypted",
			Description: "EC2 root volumes should be encrypted",
			Severity: "high", Category: "cloud-security",
			Patterns: []string{`root_block_device\s*\{[^}]*encrypted\s*=\s*false`},
			Remediation: "Add encrypted = true in root_block_device block",
			Sources: []IaCSourceType{IaCTerraform},
		},
		{
			ID: "iac-011", Title: "Docker Socket Mount",
			Description: "Do not mount the Docker socket in containers",
			Severity: "critical", Category: "container-security",
			Patterns: []string{`/var/run/docker.sock`},
			Remediation: "Remove Docker socket volume mount from container spec",
			Sources: []IaCSourceType{IaCTerraform, IaCKubernetes, IaCDocker},
		},
		{
			ID: "iac-012", Title: "Kubernetes HostPath Volume",
			Description: "HostPath volumes bypass Kubernetes security",
			Severity: "high", Category: "container-security",
			Patterns: []string{`hostPath:`, `host_path`},
			Remediation: "Use persistent volumes or CSI drivers instead of hostPath",
			Sources: []IaCSourceType{IaCKubernetes, IaCTerraform},
		},
		{
			ID: "iac-013", Title: "Unrestricted Outbound Traffic",
			Description: "Security groups should restrict outbound traffic",
			Severity: "medium", Category: "cloud-security",
			Patterns: []string{`egress\s*\{[^}]*cidr_blocks\s*=\s*\["0.0.0.0/0"\]`, `to_port\s*=\s*0`},
			Remediation: "Restrict egress rules to specific ports and IP ranges",
			Sources: []IaCSourceType{IaCTerraform, IaCCloudFormation},
		},
		{
			ID: "iac-014", Title: "No Resource Limits",
			Description: "Containers should have resource limits",
			Severity: "medium", Category: "container-security",
			Patterns: []string{`resources\s*:\s*\n\s*limits:`, `resources\s*\{`},
			Remediation: "Add resources.limits.cpu and resources.limits.memory to container spec",
			Sources: []IaCSourceType{IaCKubernetes},
		},
		{
			ID: "iac-015", Title: "Public Azure Blob Container",
			Description: "Azure blob containers should not be public",
			Severity: "critical", Category: "cloud-security",
			Patterns: []string{`container_access_type\s*=\s*"blob"`, `container_access_type\s*=\s*"container"`},
			Remediation: "Set container_access_type = \"private\"",
			Sources: []IaCSourceType{IaCTerraform},
		},
	}
}

func (s *IaCScanner) ScanFile(content string, source IaCSourceType, filePath string) []IaCFinding {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var findings []IaCFinding
	lines := strings.Split(content, "\n")

	for _, rule := range s.rules {
		// Check if rule applies to this source type
		applies := false
		for _, src := range rule.Sources {
			if src == source {
				applies = true
				break
			}
		}
		if !applies {
			continue
		}

		for lineNum, line := range lines {
			for _, pattern := range rule.Patterns {
				if strings.Contains(line, strings.Trim(pattern, `"`)) || matchesPattern(line, pattern) {
					findings = append(findings, IaCFinding{
						Source:      source,
						File:        filePath,
						Line:        lineNum + 1,
						RuleID:      rule.ID,
						Severity:    rule.Severity,
						Title:       rule.Title,
						Description: rule.Description,
						Remediation: rule.Remediation,
					})
				}
			}
		}
	}
	return findings
}

func matchesPattern(line, pattern string) bool {
	// Simple pattern matching - in production, use regex
	// For now, check if pattern parts appear in the line
	pattern = strings.ReplaceAll(pattern, `\s*`, "")
	pattern = strings.ReplaceAll(pattern, `=`, "")
	pattern = strings.ReplaceAll(pattern, `"`, "")
	pattern = strings.ReplaceAll(pattern, `\[`, "")
	pattern = strings.ReplaceAll(pattern, `\]`, "")
	line = strings.ReplaceAll(line, " ", "")
	line = strings.ReplaceAll(line, `"`, "")
	return strings.Contains(line, pattern)
}

// ─── API Handlers ─────────────────────────────────────────────

func (ea *EnterpriseAPI) registerEnterpriseCloudRoutes() {
	ea.mux.HandleFunc("/api/v1/k8s/admit", GlobalK8sAdmission.HandleAdmissionWebhook)
	ea.mux.HandleFunc("/api/v1/k8s/rules", ea.handleK8sRules)
	ea.mux.HandleFunc("/api/v1/iac/scan", ea.handleIaCScan)
	ea.mux.HandleFunc("/api/v1/iac/rules", ea.handleIaCRules)
}

func (ea *EnterpriseAPI) handleK8sRules(w http.ResponseWriter, r *http.Request) {
	_, err := ea.authenticate(r)
	if err != nil {
		ea.writeError(w, 401, "Unauthorized")
		return
	}
	GlobalK8sAdmission.mu.RLock()
	rules := GlobalK8sAdmission.rules
	GlobalK8sAdmission.mu.RUnlock()

	type ruleSummary struct {
		ID          string `json:"id"`
		Name        string `json:"name"`
		Description string `json:"description"`
		Category    string `json:"category"`
		Severity    string `json:"severity"`
	}
	var out []ruleSummary
	for _, r := range rules {
		out = append(out, ruleSummary{r.ID, r.Name, r.Description, r.Category, r.Severity})
	}
	ea.writeJSON(w, out)
}

func (ea *EnterpriseAPI) handleIaCScan(w http.ResponseWriter, r *http.Request) {
	_, err := ea.authenticate(r)
	if err != nil {
		ea.writeError(w, 401, "Unauthorized")
		return
	}
	if r.Method != "POST" {
		ea.writeError(w, 405, "Method not allowed")
		return
	}
	var req struct {
		Content  string        `json:"content"`
		Source   IaCSourceType `json:"source"`
		FilePath string        `json:"file_path"`
	}
	json.NewDecoder(r.Body).Decode(&req)
	if req.Content == "" {
		ea.writeError(w, 400, "content is required")
		return
	}
	if req.Source == "" {
		req.Source = IaCTerraform
	}
	findings := GlobalIaCScanner.ScanFile(req.Content, req.Source, req.FilePath)
	ea.writeJSON(w, findings)
}

func (ea *EnterpriseAPI) handleIaCRules(w http.ResponseWriter, r *http.Request) {
	_, err := ea.authenticate(r)
	if err != nil {
		ea.writeError(w, 401, "Unauthorized")
		return
	}
	GlobalIaCScanner.mu.RLock()
	rules := GlobalIaCScanner.rules
	GlobalIaCScanner.mu.RUnlock()
	ea.writeJSON(w, rules)
}
