package scanner

import (
	"fmt"
	"net/http"
	"strings"

	"alfannan/core"
)

type CloudVuln struct {
	Endpoint string `json:"endpoint"`
	Provider string `json:"provider"`
	Type     string `json:"type"`
	Detail   string `json:"detail"`
	Severity string `json:"severity"`
}

func DetectCloudVulns(target string) []CloudVuln {
	var vulns []CloudVuln
	client := core.NewHTTPClient(10)
	metaClient := core.NewHTTPClient(1) // short timeout for metadata endpoints

	// AWS metadata endpoint (IMDSv1)
	awsEndpoints := []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://169.254.169.254/latest/user-data/",
		"http://169.254.169.254/latest/meta-data/iam/security-credentials/",
		"http://169.254.169.254/latest/meta-data/iam/security-credentials/admin",
		"http://169.254.169.254/latest/dynamic/instance-identity/document",
		"http://169.254.169.254/latest/meta-data/hostname",
		"http://169.254.169.254/latest/meta-data/public-keys/0/openssh-key",
		"http://169.254.169.254/latest/meta-data/network/interfaces/macs/",
		"http://169.254.169.254/latest/meta-data/placement/availability-zone",
	}

	// GCP metadata endpoint
	gcpEndpoints := []string{
		"http://metadata.google.internal/computeMetadata/v1/",
		"http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
		"http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity?audience=https://www.googleapis.com/",
		"http://metadata.google.internal/computeMetadata/v1/project/project-id",
		"http://metadata.google.internal/computeMetadata/v1/zone",
		"http://metadata.google.internal/computeMetadata/v1/instance/attributes/ssh-keys",
	}

	// Azure metadata endpoint
	azureEndpoints := []string{
		"http://169.254.169.254/metadata/instance?api-version=2021-02-01",
		"http://169.254.169.254/metadata/instance/compute?api-version=2021-02-01",
		"http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/",
	}

	// Test AWS endpoints (short timeout — metadata is local)
	for _, ep := range awsEndpoints {
		vuln := testCloudEndpoint(ep, "AWS", metaClient, nil)
		if vuln != nil {
			vulns = append(vulns, *vuln)
		}
	}

	// Test GCP endpoints (short timeout — metadata is local)
	for _, ep := range gcpEndpoints {
		gcpHeaders := map[string]string{"Metadata-Flavor": "Google"}
		vuln := testCloudEndpoint(ep, "GCP", metaClient, gcpHeaders)
		if vuln != nil {
			vulns = append(vulns, *vuln)
		}
	}

	// Test Azure endpoints (short timeout — metadata is local)
	for _, ep := range azureEndpoints {
		azureHeaders := map[string]string{"Metadata": "true"}
		vuln := testCloudEndpoint(ep, "Azure", metaClient, azureHeaders)
		if vuln != nil {
			vulns = append(vulns, *vuln)
		}
	}

	// Server-Side Request Forgery to cloud metadata
	vulns = append(vulns, testSSRFCloudMetadata(target, client)...)

	// Check for cloud provider configuration exposure
	vulns = append(vulns, detectCloudConfigExposure(target, client)...)

	return vulns
}

func testCloudEndpoint(url string, provider string, client *core.HTTPClient, headers map[string]string) *CloudVuln {
	req, _ := http.NewRequest("GET", url, nil)
	if headers != nil {
		for k, v := range headers {
			req.Header.Set(k, v)
		}
	}

	resp, body, err := client.Do(req)
	if err != nil {
		return nil
	}
	resp.Body.Close()

	bodyStr := string(body)
	if resp.StatusCode == 200 && len(bodyStr) > 0 && !strings.Contains(bodyStr, "404") && !strings.Contains(bodyStr, "Not Found") {
		severity := "high"
		vulnType := "cloud_metadata_accessible"

		if strings.Contains(bodyStr, "SecretAccessKey") || strings.Contains(bodyStr, "access_token") || strings.Contains(bodyStr, "private_key") {
			severity = "critical"
			vulnType = "cloud_credential_leak"
		}

		return &CloudVuln{
			Endpoint: url,
			Provider: provider,
			Type:     vulnType,
			Detail:   fmt.Sprintf("Cloud metadata accessible: %s - %s", url, bodyStr[:min(len(bodyStr), 200)]),
			Severity: severity,
		}
	}

	return nil
}

func testSSRFCloudMetadata(target string, client *core.HTTPClient) []CloudVuln {
	var vulns []CloudVuln

	ssrfPaths := []string{
		"?url=http://169.254.169.254/latest/meta-data/",
		"?file=http://169.254.169.254/latest/meta-data/",
		"?page=http://169.254.169.254/latest/meta-data/",
		"?redirect=http://169.254.169.254/latest/meta-data/",
		"?site=http://169.254.169.254/latest/meta-data/",
		"?host=http://169.254.169.254/latest/meta-data/",
		"?path=http://169.254.169.254/latest/meta-data/",
		"?image=http://169.254.169.254/latest/meta-data/",
		"?load=http://169.254.169.254/latest/meta-data/",
		"?fetch=http://169.254.169.254/latest/meta-data/",
	}

	for _, sp := range ssrfPaths {
		u := strings.TrimSuffix(target, "/") + sp
		req, _ := http.NewRequest("GET", u, nil)
		resp, body, err := client.Do(req)
		if err != nil {
			continue
		}
		resp.Body.Close()

		bodyStr := string(body)
		if strings.Contains(bodyStr, "ami-id") || strings.Contains(bodyStr, "iam/security-credentials") || strings.Contains(bodyStr, "instance-id") {
			vulns = append(vulns, CloudVuln{
				Endpoint: u,
				Provider: "AWS",
				Type:     "ssrf_to_cloud_metadata",
				Detail:   fmt.Sprintf("SSRF to AWS metadata endpoint via %s returned cloud data", sp),
				Severity: "critical",
			})
		}
	}

	return vulns
}

func detectCloudConfigExposure(target string, client *core.HTTPClient) []CloudVuln {
	var vulns []CloudVuln

	cloudConfigPaths := []string{
		"/.aws/credentials", "/.aws/config",
		"/credentials", "/.aws.json", "/aws.json",
		"/aws_credentials", "/aws.yml", "/aws.yaml",
		"/.gcp/credentials", "/gcp.json",
		"/application_default_credentials.json",
		"/.azure/credentials", "/azure.json", "/azure.yml",
		"/.cloud/credentials", "/cloud.json",
		"/.env", "/env", "/.env.production",
		"/docker-compose.yml", "/docker-compose.yaml",
		"/terraform.tfvars", "/terraform.tfvars.json",
		"/.terraform/terraform.tfstate",
	}

	for _, path := range cloudConfigPaths {
		u := strings.TrimSuffix(target, "/") + path
		req, _ := http.NewRequest("GET", u, nil)
		resp, body, err := client.Do(req)
		if err != nil {
			continue
		}
		resp.Body.Close()

		bodyStr := string(body)
		if resp.StatusCode == 200 && len(bodyStr) > 0 && len(bodyStr) < 100000 {
			if strings.Contains(bodyStr, "aws_access_key_id") ||
				strings.Contains(bodyStr, "secret_access_key") ||
				strings.Contains(bodyStr, "client_email") ||
				strings.Contains(bodyStr, "private_key") ||
				strings.Contains(bodyStr, "AZURE_CLIENT") ||
				strings.Contains(bodyStr, "subscription_id") ||
				strings.Contains(bodyStr, "tenant_id") ||
				strings.Contains(bodyStr, "access_key") {
				vulns = append(vulns, CloudVuln{
					Endpoint: u,
					Provider: "Unknown",
					Type:     "cloud_config_exposure",
					Detail:   fmt.Sprintf("Cloud configuration file exposed at %s", path),
					Severity: "critical",
				})
			}
		}
	}

	return vulns
}


