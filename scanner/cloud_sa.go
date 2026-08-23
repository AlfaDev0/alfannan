package scanner

import (
	"fmt"
	"strings"

	"alfannan/core"
)

type SAResult struct {
	Domain      string `json:"domain"`
	Provider    string `json:"provider"`
	APIEndpoint string `json:"api_endpoint"`
	Version     string `json:"version"`
	Accessible  bool   `json:"accessible"`
	AuthType    string `json:"auth_type"`
}

func CheckSAService(target string, cfg core.CloudPivotConfig) []CloudPivotResult {
	var results []CloudPivotResult

	saPlatforms := []struct {
		name    string
		domains []string
		check   func(string, core.CloudPivotConfig) []CloudPivotResult
	}{
		{"salesforce", []string{"salesforce.com", "my.salesforce.com", "cloudforce.com"}, CheckSalesforce},
		{"servicenow", []string{"service-now.com", "servicenow.com"}, CheckServiceNow},
		{"workday", []string{"workday.com", "myworkday.com"}, CheckWorkday},
		{"sap", []string{"sapcloudplatform.com", "sap.com"}, CheckSAP},
		{"okta", []string{"okta.com", "oktapreview.com"}, CheckOkta},
		{"slack", []string{"slack.com"}, CheckSlack},
		{"github", []string{"github.com", "githubapp.com"}, CheckGitHubSA},
		{"jira", []string{"atlassian.net", "jira.com"}, CheckJira},
		{"confluence", []string{"atlassian.net"}, CheckConfluence},
		{"zoom", []string{"zoom.us"}, CheckZoom},
		{"aws-sa", []string{"awsapps.com", "amazonaws.com"}, CheckAWSSA},
		{"microsoft", []string{"microsoftonline.com", "azure.com", "office.com", "sharepoint.com"}, CheckMicrosoftSA},
	}

	for _, platform := range saPlatforms {
		for _, domain := range platform.domains {
			if strings.Contains(target, domain) || strings.Contains(cfg.SADomains[0], domain) {
				results = append(results, platform.check(target, cfg)...)
			}
		}
	}

	if len(results) == 0 {
		results = append(results, CloudPivotResult{
			Provider:   "sa",
			Service:    "sa-oauth-detection",
			Detail:     "Check for OAuth tokens to SaaS platforms in environment variables, config files, and browser storage",
			Severity:   "high",
			Accessible: true,
			Command:    fmt.Sprintf("env | grep -i -E 'token|secret|key|oauth|sid|session|jwt|access'"),
		})
	}

	return results
}

func CheckSalesforce(target string, cfg core.CloudPivotConfig) []CloudPivotResult {
	var results []CloudPivotResult

	results = append(results, CloudPivotResult{
		Provider:   "sa",
		Service:    "salesforce-api",
		Detail:     fmt.Sprintf("Salesforce instance detected — check for exposed API endpoints, OAuth tokens, and Apex classes at %s", target),
		Severity:   "high",
		Accessible: false,
		Command:    fmt.Sprintf("curl -s https://%s/services/data/v56.0/sobjects/", target),
	})

	results = append(results, CloudPivotResult{
		Provider:   "sa",
		Service:    "salesforce-oauth",
		Detail:     "Salesforce OAuth2 token endpoints available — check for client credentials and refresh tokens",
		Severity:   "critical",
		Accessible: false,
		Command:    fmt.Sprintf("curl -s https://login.salesforce.com/services/oauth2/token -d 'grant_type=client_credentials&client_id=...&client_secret=...'"),
	})

	return results
}

func CheckServiceNow(target string, cfg core.CloudPivotConfig) []CloudPivotResult {
	var results []CloudPivotResult

	results = append(results, CloudPivotResult{
		Provider:   "sa",
		Service:    "servicenow-api",
		Detail:     fmt.Sprintf("ServiceNow instance detected at %s — check for exposed tables, scripts, and credentials", target),
		Severity:   "high",
		Accessible: false,
		Command:    fmt.Sprintf("curl -s -u 'admin:admin' 'https://%s/api/now/table/sys_user?sysparm_limit=1'", target),
	})

	results = append(results, CloudPivotResult{
		Provider:   "sa",
		Service:    "servicenow-credentials",
		Detail:     "ServiceNow stored credentials check — sys_properties, sys_auth_profile, sys_service_creds tables",
		Severity:   "critical",
		Accessible: false,
		Command:    fmt.Sprintf("curl -s -u 'user:pass' 'https://%s/api/now/table/sys_properties'", target),
	})

	return results
}

func CheckWorkday(target string, cfg core.CloudPivotConfig) []CloudPivotResult {
	var results []CloudPivotResult

	results = append(results, CloudPivotResult{
		Provider:   "sa",
		Service:    "workday-api",
		Detail:     fmt.Sprintf("Workday tenant detected at %s — check for API access via ISU (Integration System User)", target),
		Severity:   "high",
		Accessible: false,
		Command:    fmt.Sprintf("curl -s -H 'Authorization: Basic <creds>' 'https://%s/ccx/service/customreport2/<tenant>/<report>'", target),
	})

	return results
}

func CheckSAP(target string, cfg core.CloudPivotConfig) []CloudPivotResult {
	var results []CloudPivotResult

	results = append(results, CloudPivotResult{
		Provider:   "sa",
		Service:    "sap-cloud-api",
		Detail:     fmt.Sprintf("SAP Cloud Platform detected at %s — check for exposed OData, RFC, and ICM endpoints", target),
		Severity:   "high",
		Accessible: false,
		Command:    fmt.Sprintf("curl -s 'https://%s/sap/public/ping'", target),
	})

	return results
}

func CheckOkta(target string, cfg core.CloudPivotConfig) []CloudPivotResult {
	var results []CloudPivotResult

	results = append(results, CloudPivotResult{
		Provider:   "sa",
		Service:    "okta-api",
		Detail:     fmt.Sprintf("Okta instance detected at %s — check for API tokens, SAML/SSO configuration", target),
		Severity:   "high",
		Accessible: false,
		Command:    fmt.Sprintf("curl -s -H 'Authorization: SSWS <token>' 'https://%s/api/v1/users'", target),
	})

	return results
}

func CheckSlack(target string, cfg core.CloudPivotConfig) []CloudPivotResult {
	var results []CloudPivotResult

	results = append(results, CloudPivotResult{
		Provider:   "sa",
		Service:    "slack-api",
		Detail:     "Slack tokens may be exposed in environment, config files, or version control",
		Severity:   "critical",
		Accessible: true,
		Command:    "env | grep -i SLACK && grep -r 'xoxb-' /var/log/ 2>/dev/null | head -5",
	})

	return results
}

func CheckGitHubSA(target string, cfg core.CloudPivotConfig) []CloudPivotResult {
	var results []CloudPivotResult

	results = append(results, CloudPivotResult{
		Provider:   "sa",
		Service:    "github-api",
		Detail:     "GitHub tokens may be exposed — check for GITHUB_TOKEN, GH_TOKEN, and personal access tokens",
		Severity:   "critical",
		Accessible: true,
		Command:    "env | grep -i -E 'GITHUB|GH_TOKEN' && curl -s -H 'Authorization: token <token>' https://api.github.com/user",
	})

	return results
}

func CheckJira(target string, cfg core.CloudPivotConfig) []CloudPivotResult {
	var results []CloudPivotResult

	results = append(results, CloudPivotResult{
		Provider:   "sa",
		Service:    "jira-api",
		Detail:     fmt.Sprintf("Jira instance detected — check for exposed API, project data, and credentials at %s", target),
		Severity:   "high",
		Accessible: false,
		Command:    fmt.Sprintf("curl -s -u 'user:pass' 'https://%s/rest/api/2/project'", target),
	})

	return results
}

func CheckConfluence(target string, cfg core.CloudPivotConfig) []CloudPivotResult {
	var results []CloudPivotResult

	results = append(results, CloudPivotResult{
		Provider:   "sa",
		Service:    "confluence-api",
		Detail:     fmt.Sprintf("Confluence instance detected — check for exposed pages, attachments, and credentials at %s", target),
		Severity:   "high",
		Accessible: false,
		Command:    fmt.Sprintf("curl -s -u 'user:pass' 'https://%s/rest/api/content?limit=1'", target),
	})

	return results
}

func CheckZoom(target string, cfg core.CloudPivotConfig) []CloudPivotResult {
	var results []CloudPivotResult

	results = append(results, CloudPivotResult{
		Provider:   "sa",
		Service:    "zoom-api",
		Detail:     "Zoom JWT tokens may be exposed — check for ZOOM_API_KEY, ZOOM_API_SECRET, and meeting credentials",
		Severity:   "high",
		Accessible: true,
		Command:    "env | grep -i ZOOM",
	})

	return results
}

func CheckAWSSA(target string, cfg core.CloudPivotConfig) []CloudPivotResult {
	var results []CloudPivotResult

	results = append(results, CloudPivotResult{
		Provider:   "sa",
		Service:    "aws-saas",
		Detail:     fmt.Sprintf("AWS SaaS instance detected at %s — check for IAM roles, S3 buckets, and API keys", target),
		Severity:   "high",
		Accessible: false,
		Command:    fmt.Sprintf("aws s3 ls --endpoint-url https://%s", target),
	})

	return results
}

func CheckMicrosoftSA(target string, cfg core.CloudPivotConfig) []CloudPivotResult {
	var results []CloudPivotResult

	results = append(results, CloudPivotResult{
		Provider:   "sa",
		Service:    "microsoft-365",
		Detail:     fmt.Sprintf("Microsoft 365/Azure instance detected at %s — check for OAuth tokens, service principals, and App Registrations", target),
		Severity:   "critical",
		Accessible: false,
		Command:    fmt.Sprintf("curl -s -H 'Authorization: Bearer <token>' 'https://graph.microsoft.com/v1.0/me'"),
	})

	results = append(results, CloudPivotResult{
		Provider:   "sa",
		Service:    "microsoft-graph",
		Detail:     "Microsoft Graph API access — potential for email reading, file download, user enumeration, and privilege escalation",
		Severity:   "critical",
		Accessible: false,
		Command:    "curl -s -H 'Authorization: Bearer <token>' 'https://graph.microsoft.com/v1.0/users?$select=userPrincipalName,displayName'",
	})

	return results
}


