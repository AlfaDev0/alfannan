package scanner

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

type ProtoPollutionResult struct {
	URL             string `json:"url"`
	Param           string `json:"param"`
	Payload         string `json:"payload"`
	Detected        bool   `json:"detected"`
	Evidence        string `json:"evidence,omitempty"`
	Vulnerable      bool   `json:"vulnerable"`
}

var ppParams = []string{
	"__proto__", "constructor", "prototype",
	"q", "search", "query", "data", "options",
	"config", "settings", "opts", "params",
	"json", "callback", "method", "__proto__[polluted]",
}

var ppPayloads = []string{
	`{"__proto__":{"polluted":"true"}}`,
	`{"constructor":{"prototype":{"polluted":"true"}}}`,
	`__proto__[polluted]=true`,
	`__proto__.polluted=true`,
	`constructor[prototype][polluted]=true`,
	`constructor.prototype.polluted=true`,
	`{"__proto__":{"isAdmin":true}}`,
	`{"__proto__":{"type":"Object","properties":{"polluted":{"type":"string"}}}}`,
}

func DetectProtoPollution(target string, timeout int) []ProtoPollutionResult {
	var results []ProtoPollutionResult

	client := &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// Check if target uses JS
	req, _ := http.NewRequest("GET", target, nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := client.Do(req)
	if err != nil {
		return results
	}
	body := make([]byte, 65536)
	n, _ := resp.Body.Read(body)
	bodyStr := strings.ToLower(string(body[:n]))
	resp.Body.Close()

	hasJS := strings.Contains(bodyStr, "<script") || strings.Contains(bodyStr, ".js") ||
		strings.Contains(bodyStr, "application/javascript") ||
		strings.Contains(bodyStr, "text/javascript") ||
		strings.Contains(bodyStr, "jquery") || strings.Contains(bodyStr, "react") ||
		strings.Contains(bodyStr, "angular") || strings.Contains(bodyStr, "vue") ||
		strings.Contains(bodyStr, "lodash") || strings.Contains(bodyStr, "underscore")

	if !hasJS {
		return results
	}

	// Check for vulnerable libraries
	vulnLibs := []string{
		"jquery", "lodash", "underscore", "backbone",
		"express", "qs", "merge", "deepmerge",
		"extend", "jquery-extend",
	}
	foundLibs := []string{}
	for _, lib := range vulnLibs {
		if strings.Contains(bodyStr, lib) {
			foundLibs = append(foundLibs, lib)
		}
	}

	// Test API endpoints for JSON pollution
	for _, param := range ppParams {
		for _, payload := range ppPayloads {
			var testURL string
			if strings.HasPrefix(payload, "{") {
				testURL = fmt.Sprintf("%s?%s=%s", target, param, strings.ReplaceAll(payload, " ", "%20"))
			} else {
				testURL = fmt.Sprintf("%s?%s=%s", target, param, payload)
			}

			req, _ := http.NewRequest("GET", testURL, nil)
			req.Header.Set("User-Agent", "Mozilla/5.0")
			req.Header.Set("Content-Type", "application/json")

			testResp, err := client.Do(req)
			if err != nil {
				continue
			}
			testBody := make([]byte, 4096)
			tn, _ := testResp.Body.Read(testBody)
			testBodyStr := strings.ToLower(string(testBody[:tn]))
			testResp.Body.Close()

			detected := false
			evidence := ""

			if strings.Contains(testBodyStr, "true") && strings.Contains(testBodyStr, "polluted") {
				detected = true
				evidence = "Pollution reflected in response"
			}

			if testResp.StatusCode == 500 || testResp.StatusCode == 400 {
				if strings.Contains(testBodyStr, "cannot set property") ||
					strings.Contains(testBodyStr, "prototype") ||
					strings.Contains(testBodyStr, "__proto__") ||
					strings.Contains(testBodyStr, "constructor") {
					detected = true
					evidence = "Error message references prototype/__proto__"
				}
			}

			if len(foundLibs) > 0 && (testResp.StatusCode == 200 || testResp.StatusCode == 201) {
				detected = true
				evidence = fmt.Sprintf("Vulnerable libraries detected: %s", strings.Join(foundLibs, ", "))
			}

			if detected {
				results = append(results, ProtoPollutionResult{
					URL:       target,
					Param:     param,
					Payload:   payload,
					Detected:  true,
					Evidence:  evidence,
					Vulnerable: true,
				})
				break
			}
		}
		if len(results) > 0 {
			break
		}
	}

	return results
}
