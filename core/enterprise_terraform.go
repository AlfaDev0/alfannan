package core

import (
	"encoding/json"
	"fmt"
	"time"
)

type TerraformProvider struct {
	Name         string
	Version      string
	ResourceType string
}

type TerraformResource struct {
	Type       string                 `json:"type"`
	Name       string                 `json:"name"`
	Config     map[string]interface{} `json:"config"`
	DependsOn  []string               `json:"depends_on,omitempty"`
	Count      int                    `json:"count,omitempty"`
	Provider   string                 `json:"provider"`
}

type TerraformState struct {
	Version          int                    `json:"version"`
	TerraformVersion string                 `json:"terraform_version"`
	Serial           int64                  `json:"serial"`
	Lineage          string                 `json:"lineage"`
	Outputs          map[string]interface{} `json:"outputs"`
	Resources        []TerraformResource    `json:"resources"`
}

func NewTerraformProvider() *TerraformProvider {
	return &TerraformProvider{
		Name:         "alfannan",
		Version:      "1.0.0",
		ResourceType: "alfannan_scan",
	}
}

type ScanResource struct {
	ID          string   `json:"id"`
	Target      string   `json:"target"`
	ScanType    string   `json:"scan_type"`
	Deep        bool     `json:"deep"`
	Modules     []string `json:"modules,omitempty"`
	Schedule    string   `json:"schedule,omitempty"`
	WebhookURL  string   `json:"webhook_url,omitempty"`
	Tags        []string `json:"tags,omitempty"`
}

func HCLGenerateProvider() string {
	return fmt.Sprintf(`terraform {
  required_providers {
    alfannan = {
      source  = "alwahshlab/alfannan"
      version = "~> 1.0"
    }
  }
}

provider "alfannan" {
  endpoint = var.alfannan_endpoint
  api_key  = var.alfannan_api_key
  insecure = var.alfannan_insecure
}
`)
}

func HCLGenerateScanResource(name string, res *ScanResource) string {
	return fmt.Sprintf(`resource "alfannan_scan" "%s" {
  target   = "%s"
  type     = "%s"
  deep     = %v
  modules  = %s
  schedule = "%s"
  tags     = %s
}
`, name, res.Target, res.ScanType, res.Deep,
		jsonStringSlice(res.Modules),
		res.Schedule,
		jsonStringSlice(res.Tags))
}

func HCLGenerateVariables() string {
	return `variable "alfannan_endpoint" {
  description = "Alfannan Enterprise API endpoint"
  type        = string
  default     = "http://localhost:8080"
}

variable "alfannan_api_key" {
  description = "Alfannan API key"
  type        = string
  sensitive   = true
}

variable "alfannan_insecure" {
  description = "Skip TLS verification"
  type        = bool
  default     = false
}
`
}

func HCLGenerateOutput(name, description, value string) string {
	return fmt.Sprintf(`output "%s" {
  description = "%s"
  value       = %s
}
`, name, description, value)
}

func (tp *TerraformProvider) GenerateMainTF(scans []ScanResource) string {
	hcl := HCLGenerateProvider()
	hcl += "\n" + HCLGenerateVariables() + "\n"

	for i, scan := range scans {
		name := fmt.Sprintf("scan_%d", i+1)
		hcl += HCLGenerateScanResource(name, &scan) + "\n"
	}

	return hcl
}

func jsonStringSlice(s []string) string {
	if s == nil {
		return "[]"
	}
	data, _ := json.Marshal(s)
	return string(data)
}

type TerraformDeployment struct {
	Provider  *TerraformProvider
	Scans     []ScanResource
	State     *TerraformState
	CreatedAt time.Time
}

func NewTerraformDeployment(scans []ScanResource) *TerraformDeployment {
	return &TerraformDeployment{
		Provider:  NewTerraformProvider(),
		Scans:     scans,
		State:     &TerraformState{Version: 4, Serial: 1, Lineage: generateID()},
		CreatedAt: time.Now(),
	}
}


