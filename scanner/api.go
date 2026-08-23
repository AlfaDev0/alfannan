package scanner

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

type APIResult struct {
	URL     string `json:"url"`
	Type    string `json:"type"`
	Found   bool   `json:"found"`
	Content string `json:"content,omitempty"`
}

func DiscoverAPIs(host string, timeout int) []APIResult {
	var results []APIResult

	endpoints := []struct {
		path string
		name string
	}{
		{"/swagger.json", "Swagger JSON"},
		{"/swagger.yaml", "Swagger YAML"},
		{"/swagger.yml", "Swagger YML"},
		{"/swagger-ui.html", "Swagger UI"},
		{"/swagger-ui/", "Swagger UI"},
		{"/swagger", "Swagger"},
		{"/api-docs", "API Docs"},
		{"/api/docs", "API Docs"},
		{"/api/doc", "API Doc"},
		{"/docs/", "Docs"},
		{"/docs", "Docs"},
		{"/openapi.json", "OpenAPI JSON"},
		{"/openapi.yaml", "OpenAPI YAML"},
		{"/openapi.yml", "OpenAPI YML"},
		{"/api/swagger.json", "API Swagger"},
		{"/api/swagger.yaml", "API Swagger"},
		{"/api/v1/swagger.json", "API v1 Swagger"},
		{"/api/v2/swagger.json", "API v2 Swagger"},
		{"/v1/swagger.json", "v1 Swagger"},
		{"/v2/swagger.json", "v2 Swagger"},
		{"/api/v1/api-docs", "API v1 Docs"},
		{"/api/v2/api-docs", "API v2 Docs"},
		{"/v1/api-docs", "v1 API Docs"},
		{"/v2/api-docs", "v2 API Docs"},
		{"/api.json", "API JSON"},
		{"/api.yaml", "API YAML"},
		{"/api.yml", "API YML"},
		{"/graphql", "GraphQL"},
		{"/graphiql", "GraphiQL"},
		{"/playground", "GraphQL Playground"},
		{"/rest", "REST"},
		{"/api/rest", "REST API"},
		{"/api/v1", "API v1"},
		{"/api/v2", "API v2"},
		{"/api/v3", "API v3"},
		{"/soap", "SOAP"},
		{"/wsdl", "WSDL"},
		{"/service.wsdl", "WSDL"},
		{"/?wsdl", "WSDL"},
		{"/rpc", "RPC"},
		{"/rpc/v1", "RPC v1"},
		{"/health", "Health"},
		{"/healthz", "Health"},
		{"/readyz", "Ready"},
		{"/metrics", "Metrics"},
		{"/info", "Info"},
		{"/version", "Version"},
		{"/status", "Status"},
	}

	client := &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	for _, ep := range endpoints {
		url := fmt.Sprintf("https://%s%s", host, ep.path)
		req, _ := http.NewRequest("GET", url, nil)
		req.Header.Set("User-Agent", "Mozilla/5.0")
		req.Header.Set("Accept", "application/json, text/html, */*")

		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 5000))
		resp.Body.Close()

		if resp.StatusCode != 200 && resp.StatusCode != 301 && resp.StatusCode != 302 {
			continue
		}

		bodyStr := string(body)
		ct := resp.Header.Get("Content-Type")
		content := ""

		if strings.Contains(ct, "json") || strings.HasSuffix(ep.path, ".json") {
			var js interface{}
			if json.Unmarshal(body, &js) == nil {
				content = "valid JSON"
				if strings.Contains(bodyStr, "swagger") || strings.Contains(bodyStr, "openapi") {
					content = "Swagger/OpenAPI spec"
				}
			}
		} else if strings.HasSuffix(ep.path, ".yaml") || strings.HasSuffix(ep.path, ".yml") {
			content = "YAML file"
		} else if strings.Contains(strings.ToLower(bodyStr), "swagger-ui") || strings.Contains(bodyStr, "Swagger UI") {
			content = "Swagger UI"
		} else if strings.Contains(strings.ToLower(bodyStr), "graphql") || strings.Contains(bodyStr, "GraphQL") {
			content = "GraphQL endpoint"
		} else if strings.Contains(bodyStr, "<title>") {
			titleEnd := strings.Index(bodyStr[7:], "</title>")
			if titleEnd > 0 {
				content = bodyStr[7 : 7+titleEnd]
				if len(content) > 60 {
					content = content[:60]
				}
			}
		}

		results = append(results, APIResult{
			URL:     url,
			Type:    ep.name,
			Found:   true,
			Content: content,
		})
	}

	return results
}
