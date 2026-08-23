package scanner

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

type OpenAPIEndpoint struct {
	Path       string            `json:"path"`
	Method     string            `json:"method"`
	Summary    string            `json:"summary,omitempty"`
	Parameters []OpenAPIParam    `json:"parameters,omitempty"`
	AuthType   string            `json:"auth_type,omitempty"`
	RequestBodies []string       `json:"request_bodies,omitempty"`
}

type OpenAPIParam struct {
	Name     string `json:"name"`
	In       string `json:"in"`
	Required bool   `json:"required"`
	Type     string `json:"type,omitempty"`
}

type OpenAPIVuln struct {
	Endpoint   string `json:"endpoint"`
	Method     string `json:"method"`
	Issue      string `json:"issue"`
	Severity   string `json:"severity"`
	Detail     string `json:"detail"`
	Confidence int    `json:"confidence"`
}

type OpenAPIScanReport struct {
	SpecURL        string             `json:"spec_url"`
	SpecVersion    string             `json:"spec_version"`
	Title          string             `json:"title"`
	Version        string             `json:"version"`
	Endpoints      []OpenAPIEndpoint  `json:"endpoints"`
	Vulns          []OpenAPIVuln      `json:"vulns"`
	TotalEndpoints int                `json:"total_endpoints"`
	AuthEndpoints  int                `json:"auth_endpoints"`
	RiskScore      int                `json:"risk_score"`
	RiskLevel      string             `json:"risk_level"`
}

var openAPIPaths = []string{
	"/openapi.json",
	"/openapi.yaml",
	"/openapi.yml",
	"/swagger.json",
	"/swagger.yaml",
	"/swagger.yml",
	"/api/openapi.json",
	"/api/swagger.json",
	"/api/v1/openapi.json",
	"/api/v2/openapi.json",
	"/api-docs",
	"/api-docs.json",
	"/api-docs.yaml",
	"/docs/json",
	"/docs/openapi.json",
	"/v1/api-docs",
	"/v2/api-docs",
	"/v3/api-docs",
}

func AnalyzeOpenAPI(target string) *OpenAPIScanReport {
	report := &OpenAPIScanReport{}
	client := &http.Client{Timeout: 10 * time.Second}

	specURL, specContent := discoverOpenAPISpec(target, client)
	if specURL == "" {
		return report
	}
	report.SpecURL = specURL

	endpoints := parseOpenAPISpec(specContent)
	report.Endpoints = endpoints
	report.TotalEndpoints = len(endpoints)
	report.SpecVersion = extractSpecVersion(specContent)
	report.Title = extractSpecTitle(specContent)
	report.Version = extractAPIVersion(specContent)

	report.Vulns = analyzeEndpointsForVulns(endpoints, specContent)
	for _, ep := range endpoints {
		if ep.AuthType != "" {
			report.AuthEndpoints++
		}
	}

	riskScore := 0
	for _, v := range report.Vulns {
		switch v.Severity {
		case "critical":
			riskScore += 30
		case "high":
			riskScore += 18
		case "medium":
			riskScore += 10
		case "low":
			riskScore += 4
		}
	}
	report.RiskScore = riskScore
	if riskScore >= 40 {
		report.RiskLevel = "critical"
	} else if riskScore >= 20 {
		report.RiskLevel = "high"
	} else if riskScore >= 8 {
		report.RiskLevel = "medium"
	} else {
		report.RiskLevel = "low"
	}

	return report
}

func discoverOpenAPISpec(target string, client *http.Client) (string, string) {
	for _, path := range openAPIPaths {
		u := target + path
		req, _ := http.NewRequest("GET", u, nil)
		req.Header.Set("User-Agent", "Mozilla/5.0")
		req.Header.Set("Accept", "application/json, application/yaml, text/yaml")

		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1048576))
		resp.Body.Close()

		if resp.StatusCode == 200 && len(body) > 50 {
			bodyStr := string(body)
			if strings.Contains(bodyStr, "openapi") || strings.Contains(bodyStr, "swagger") ||
				strings.Contains(bodyStr, "paths") || strings.Contains(bodyStr, "info") {
				return u, bodyStr
			}
		}
	}

	req, _ := http.NewRequest("GET", target, nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := client.Do(req)
	if err == nil {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 524288))
		resp.Body.Close()
		html := string(body)

		linkRe := regexp.MustCompile(`["']([^"']*(?:openapi|swagger)[^"']*(?:json|yaml|yml))["']`)
		for _, m := range linkRe.FindAllStringSubmatch(html, -1) {
			specURL := m[1]
			if strings.HasPrefix(specURL, "/") {
				for i := 0; i < 3; i++ {
					idx := strings.Index(target, "/")
					if idx == -1 {
						break
					}
					target = target[:idx]
				}
				specURL = target + specURL
			} else if !strings.HasPrefix(specURL, "http") {
				specURL = target + "/" + specURL
			}
			specReq, _ := http.NewRequest("GET", specURL, nil)
			specReq.Header.Set("User-Agent", "Mozilla/5.0")
			specResp, specErr := client.Do(specReq)
			if specErr == nil {
				specBody, _ := io.ReadAll(io.LimitReader(specResp.Body, 1048576))
				specResp.Body.Close()
				if len(specBody) > 50 {
					return specURL, string(specBody)
				}
			}
		}
	}

	return "", ""
}

func parseOpenAPISpec(content string) []OpenAPIEndpoint {
	var endpoints []OpenAPIEndpoint

	if strings.TrimSpace(content)[0] == '{' {
		endpoints = parseOpenAPIJSON(content)
	} else {
		endpoints = parseOpenAPIYAMLSimple(content)
	}

	return endpoints
}

func parseOpenAPIJSON(content string) []OpenAPIEndpoint {
	var endpoints []OpenAPIEndpoint
	var spec map[string]interface{}

	if err := json.Unmarshal([]byte(content), &spec); err != nil {
		return endpoints
	}

	paths, ok := spec["paths"].(map[string]interface{})
	if !ok {
		return endpoints
	}

	for path, pathItem := range paths {
		methods, ok := pathItem.(map[string]interface{})
		if !ok {
			continue
		}

		for method, details := range methods {
			method = strings.ToUpper(method)
			if method == "PARAMETERS" || method == "SERVERS" {
				continue
			}

			ep := OpenAPIEndpoint{
				Path:   path,
				Method: method,
			}

			detMap, ok := details.(map[string]interface{})
			if ok {
				if summary, ok := detMap["summary"].(string); ok {
					ep.Summary = summary
				}

				if params, ok := detMap["parameters"].([]interface{}); ok {
					for _, p := range params {
						pm, ok := p.(map[string]interface{})
						if !ok {
							continue
						}
						param := OpenAPIParam{}
						if name, ok := pm["name"].(string); ok {
							param.Name = name
						}
						if in, ok := pm["in"].(string); ok {
							param.In = in
						}
						if required, ok := pm["required"].(bool); ok {
							param.Required = required
						}
						if schema, ok := pm["schema"].(map[string]interface{}); ok {
							if t, ok := schema["type"].(string); ok {
								param.Type = t
							}
						}
						ep.Parameters = append(ep.Parameters, param)
					}
				}

				if sec, ok := detMap["security"].([]interface{}); ok && len(sec) > 0 {
					ep.AuthType = extractAuthType(sec)
				}

				if rb, ok := detMap["requestBody"].(map[string]interface{}); ok {
					if content, ok := rb["content"].(map[string]interface{}); ok {
						for ct := range content {
							ep.RequestBodies = append(ep.RequestBodies, ct)
						}
					}
				}
			}

			endpoints = append(endpoints, ep)
		}
	}

	return endpoints
}

func parseOpenAPIYAMLSimple(content string) []OpenAPIEndpoint {
	var endpoints []OpenAPIEndpoint

	pathRe := regexp.MustCompile(`^\s{2}(/[a-zA-Z0-9_\-/.{}]+):`)
	methodRe := regexp.MustCompile(`^\s{4}(get|post|put|delete|patch|options|head):`)

	lines := strings.Split(content, "\n")
	var currentPath string
	for _, line := range lines {
		if m := pathRe.FindStringSubmatch(line); len(m) > 1 {
			currentPath = m[1]
			continue
		}
		if currentPath != "" {
			if m := methodRe.FindStringSubmatch(line); len(m) > 1 {
				endpoints = append(endpoints, OpenAPIEndpoint{
					Path:   currentPath,
					Method: strings.ToUpper(m[1]),
				})
			}
		}
	}

	return endpoints
}

func analyzeEndpointsForVulns(endpoints []OpenAPIEndpoint, specContent string) []OpenAPIVuln {
	var vulns []OpenAPIVuln

	endpointSet := make(map[string]OpenAPIEndpoint)
	for _, ep := range endpoints {
		key := ep.Method + ":" + ep.Path
		endpointSet[key] = ep
	}

	for _, ep := range endpoints {
		if ep.Method == "GET" && strings.Contains(strings.ToLower(ep.Path), "admin") {
			if !hasAuthForEndpoint(ep, endpointSet) {
				vulns = append(vulns, OpenAPIVuln{
					Endpoint:   ep.Path,
					Method:     ep.Method,
					Issue:      "Admin Endpoint Without Auth",
					Severity:   "critical",
					Detail:     fmt.Sprintf("Admin endpoint %s %s has no security requirement defined", ep.Method, ep.Path),
					Confidence: 90,
				})
			}
		}
	}

	for _, ep := range endpoints {
		if ep.Method == "GET" && strings.Contains(strings.ToLower(ep.Path), "user") {
			for _, param := range ep.Parameters {
				if strings.EqualFold(param.Name, "id") && !param.Required {
					vulns = append(vulns, OpenAPIVuln{
						Endpoint:   ep.Path,
						Method:     ep.Method,
						Issue:      "Optional ID Parameter - Possible IDOR",
						Severity:   "high",
						Detail:     fmt.Sprintf("User endpoint %s has optional 'id' param - potential Insecure Direct Object Reference", ep.Path),
						Confidence: 65,
					})
				}
			}
		}
	}

	for _, ep := range endpoints {
		for _, param := range ep.Parameters {
			if param.Type == "string" && strings.Contains(strings.ToLower(param.Name), "callback") {
				vulns = append(vulns, OpenAPIVuln{
					Endpoint:   ep.Path,
					Method:     ep.Method,
					Issue:      "JSONP Callback Parameter",
					Severity:   "medium",
					Detail:     fmt.Sprintf("Callback parameter '%s' may allow JSONP injection/CORS bypass", param.Name),
					Confidence: 60,
				})
			}
			if param.Type == "file" || strings.Contains(strings.ToLower(param.Name), "file") {
				vulns = append(vulns, OpenAPIVuln{
					Endpoint:   ep.Path,
					Method:     ep.Method,
					Issue:      "File Upload Endpoint",
					Severity:   "high",
					Detail:     fmt.Sprintf("File upload parameter '%s' - check for unrestricted file upload", param.Name),
					Confidence: 75,
				})
			}
		}
	}

	if strings.Contains(specContent, "api_key") || strings.Contains(specContent, "ApiKey") {
		vulns = append(vulns, OpenAPIVuln{
			Endpoint:   "spec",
			Method:     "N/A",
			Issue:      "API Key Authentication Used",
			Severity:   "medium",
			Detail:     "API specification uses API key auth - check for key leakage in client-side code",
			Confidence: 70,
		})
	}

	if strings.Contains(specContent, "basic") && strings.Contains(specContent, "BasicAuth") {
		vulns = append(vulns, OpenAPIVuln{
			Endpoint:   "spec",
			Method:     "N/A",
			Issue:      "Basic Authentication Used",
			Severity:   "medium",
			Detail:     "API uses Basic Auth - credentials sent in plaintext (base64 encoded) on every request",
			Confidence: 80,
		})
	}

	if strings.Contains(specContent, "oauth2") || strings.Contains(specContent, "OAuth2") {
		vulns = append(vulns, OpenAPIVuln{
			Endpoint:   "spec",
			Method:     "N/A",
			Issue:      "OAuth 2.0 Authentication Used",
			Severity:   "low",
			Detail:     "API uses OAuth 2.0 - verify token leakage protection and scope restrictions",
			Confidence: 70,
		})
	}

	totalEndpoints := len(endpoints)
	if totalEndpoints > 50 {
		vulns = append(vulns, OpenAPIVuln{
			Endpoint:   "spec",
			Method:     "N/A",
			Issue:      "Large API Surface",
			Severity:   "medium",
			Detail:     fmt.Sprintf("Spec exposes %d endpoints - large attack surface increases risk of unsecured endpoints", totalEndpoints),
			Confidence: 80,
		})
	}

	endpointsWithoutAuth := 0
	for _, ep := range endpoints {
		if !hasAuthForEndpoint(ep, endpointSet) {
			endpointsWithoutAuth++
		}
	}
	if totalEndpoints > 0 {
		pct := endpointsWithoutAuth * 100 / totalEndpoints
		if pct > 50 {
			vulns = append(vulns, OpenAPIVuln{
				Endpoint:   "spec",
				Method:     "N/A",
				Issue:      "Majority of Endpoints Lack Auth",
				Severity:   "critical",
				Detail:     fmt.Sprintf("%d%% of endpoints (%d/%d) have no security requirements defined", pct, endpointsWithoutAuth, totalEndpoints),
				Confidence: 85,
			})
		}
	}

	for _, ep := range endpoints {
		for _, param := range ep.Parameters {
			if param.In == "query" {
				for _, xss := range xssTestStrings {
					if strings.Contains(strings.ToLower(param.Name), xss) {
						continue
					}
				}
				if !param.Required {
					vulns = append(vulns, OpenAPIVuln{
						Endpoint:   ep.Path,
						Method:     ep.Method,
						Issue:      "Optional Query Parameter - Fuzzing Target",
						Severity:   "low",
						Detail:     fmt.Sprintf("Optional query param '%s' on %s - good fuzzing candidate", param.Name, ep.Path),
						Confidence: 70,
					})
				}
			}
			if param.In == "path" && !param.Required {
				vulns = append(vulns, OpenAPIVuln{
					Endpoint:   ep.Path,
					Method:     ep.Method,
					Issue:      "Optional Path Parameter",
					Severity:   "medium",
					Detail:     fmt.Sprintf("Path param '%s' is optional but defined in path %s - may bypass access controls", param.Name, ep.Path),
					Confidence: 60,
				})
			}
		}
	}

	return vulns
}

func hasAuthForEndpoint(ep OpenAPIEndpoint, endpointSet map[string]OpenAPIEndpoint) bool {
	if ep.AuthType != "" {
		return true
	}

	globalSecRe := regexp.MustCompile(`security:\s*\[`)
	if globalSecRe.MatchString(ep.Summary) {
		return true
	}

	return false
}

func extractAuthType(sec []interface{}) string {
	for _, s := range sec {
		sm, ok := s.(map[string]interface{})
		if !ok {
			continue
		}
		for name := range sm {
			return fmt.Sprintf("Security: %s", name)
		}
	}
	return ""
}

func extractSpecVersion(content string) string {
	var spec map[string]interface{}
	if err := json.Unmarshal([]byte(content), &spec); err != nil {
		return ""
	}
	if v, ok := spec["openapi"].(string); ok {
		return "OpenAPI " + v
	}
	if v, ok := spec["swagger"].(string); ok {
		return "Swagger " + v
	}
	return ""
}

func extractSpecTitle(content string) string {
	var spec map[string]interface{}
	if err := json.Unmarshal([]byte(content), &spec); err != nil {
		return ""
	}
	info, ok := spec["info"].(map[string]interface{})
	if !ok {
		return ""
	}
	if title, ok := info["title"].(string); ok {
		return title
	}
	return ""
}

func extractAPIVersion(content string) string {
	var spec map[string]interface{}
	if err := json.Unmarshal([]byte(content), &spec); err != nil {
		return ""
	}
	info, ok := spec["info"].(map[string]interface{})
	if !ok {
		return ""
	}
	if v, ok := info["version"].(string); ok {
		return v
	}
	return ""
}

var xssTestStrings = []string{
	"search", "query", "name", "callback", "redirect", "url", "path", "file",
}
