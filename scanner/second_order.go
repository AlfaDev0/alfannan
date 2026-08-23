package scanner

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type SecondOrderResult struct {
	Endpoint   string `json:"endpoint"`
	Param      string `json:"param"`
	Payload    string `json:"payload"`
	Type       string `json:"type"`
	Detail     string `json:"detail"`
	Confidence int    `json:"confidence"`
	Detected   bool   `json:"detected"`
}

func DetectSecondOrderInjections(target string) []SecondOrderResult {
	var results []SecondOrderResult

	storeEndpoints := findStorageEndpoints(target)
	if len(storeEndpoints) == 0 {
		return results
	}

	results = append(results, testStoredXSS(target, storeEndpoints)...)
	results = append(results, testStoredSQLi(target, storeEndpoints)...)
	results = append(results, testStoredSSTI(target, storeEndpoints)...)
	results = append(results, testStoredCMDi(target, storeEndpoints)...)
	results = append(results, testBlindSecondOrder(target, storeEndpoints)...)

	return results
}

func findStorageEndpoints(target string) []string {
	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	displayPaths := []string{
		"/profile", "/user", "/account",
		"/admin", "/dashboard",
		"/settings", "/preferences",
		"/comments", "/reviews", "/feedback",
		"/tickets", "/support",
		"/posts", "/articles",
		"/api/profile", "/api/user",
		"/api/comments", "/api/posts",
		"/api/settings", "/api/account",
		"/me", "/api/me",
		"/messages", "/inbox",
		"/orders", "/history",
	}

	submissionPaths := []string{
		"/submit", "/post", "/create",
		"/update", "/save",
		"/api/submit", "/api/post",
		"/api/create", "/api/update",
		"/profile/update", "/settings/update",
		"/comment", "/api/comment",
		"/feedback", "/api/feedback",
	}

	var found []string
	checked := make(map[string]bool)

	allPaths := append(displayPaths, submissionPaths...)
	for _, path := range allPaths {
		u := target + path
		if checked[u] {
			continue
		}
		checked[u] = true

		req, _ := http.NewRequest("GET", u, nil)
		req.Header.Set("User-Agent", "Mozilla/5.0")

		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		resp.Body.Close()

		if resp.StatusCode == 200 || resp.StatusCode == 201 || resp.StatusCode == 302 {
			found = append(found, path)
		}
	}

	return found
}

func testStoredXSS(target string, endpoints []string) []SecondOrderResult {
	var results []SecondOrderResult
	client := &http.Client{Timeout: 10 * time.Second}

	xssPayloads := []string{
		"<script>alert(1)</script>",
		"<img src=x onerror=alert(1)>",
		"<svg onload=alert(1)>",
		"<body onload=alert(1)>",
		"<input autofocus onfocus=alert(1)>",
		"<details open ontoggle=alert(1)>",
		"javascript:alert(1)",
		"\"'><img src=x onerror=alert(1)>",
	}

	formFields := []string{"name", "username", "email", "bio", "description",
		"comment", "message", "text", "content", "title", "subject",
		"fullname", "firstname", "lastname", "address", "website",
		"company", "position", "about", "signature", "notes"}

	for _, endpoint := range endpoints {
		for _, payload := range xssPayloads {
			submitURL := target + endpoint
			form := url.Values{}
			form.Set(formFields[len(formFields)%len(formFields)], payload)
			for i := 0; i < min(3, len(formFields)); i++ {
				form.Set(formFields[i], payload)
			}

			req, _ := http.NewRequest("POST", submitURL, strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("User-Agent", "Mozilla/5.0")

			_, err := client.Do(req)
			if err != nil {
				continue
			}

			for _, displayPath := range endpoints {
				u := target + displayPath
				getReq, _ := http.NewRequest("GET", u, nil)
				getReq.Header.Set("User-Agent", "Mozilla/5.0")

				resp, err := client.Do(getReq)
				if err != nil {
					continue
				}
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 32768))
				resp.Body.Close()

				bodyStr := string(body)
				if strings.Contains(bodyStr, payload) {
					confidence := 80
					if strings.Contains(bodyStr, "alert(1)") {
						confidence = 95
					}
					results = append(results, SecondOrderResult{
						Endpoint:   u,
						Param:      "stored_payload",
						Payload:    payload,
						Type:       "Stored XSS",
						Detail:     fmt.Sprintf("XSS payload reflected in %s after posting to %s", displayPath, endpoint),
						Confidence: confidence,
						Detected:   true,
					})
					goto nextEndpoint
				}
			}
		}
	nextEndpoint:
	}

	return results
}

func testStoredSQLi(target string, endpoints []string) []SecondOrderResult {
	var results []SecondOrderResult
	client := &http.Client{Timeout: 10 * time.Second}

	sqliPayloads := []string{
		"' OR '1'='1",
		"' UNION SELECT 1--",
		"'; DROP TABLE users--",
		"1' AND 1=1--",
		"1' AND 1=2--",
		"\" OR \"1\"=\"1",
		"admin'--",
		"' OR 1=1#",
	}

	sqliIndicators := []string{
		"sql", "mysql", "syntax error", "ora-", "sqlite",
		"unclosed quotation", "incorrect syntax",
		"division by zero", "unknown column", "from database",
		"mysql_fetch", "pg_query", "sqlsrv",
		"driver", "db2", "odbc",
	}

	for _, endpoint := range endpoints {
		for _, payload := range sqliPayloads {
			submitURL := target + endpoint
			form := url.Values{}
			form.Set("search", payload)
			form.Set("query", payload)
			form.Set("id", payload)

			req, _ := http.NewRequest("POST", submitURL, strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("User-Agent", "Mozilla/5.0")

			client.Do(req)

			for _, displayPath := range endpoints {
				u := target + displayPath
				getReq, _ := http.NewRequest("GET", u, nil)
				getReq.Header.Set("User-Agent", "Mozilla/5.0")

				resp, err := client.Do(getReq)
				if err != nil {
					continue
				}
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 32768))
				resp.Body.Close()

				bodyStr := string(body)
				for _, indicator := range sqliIndicators {
					if strings.Contains(strings.ToLower(bodyStr), indicator) {
						results = append(results, SecondOrderResult{
							Endpoint:   u,
							Param:      "stored_sqli",
							Payload:    payload,
							Type:       "Stored SQL Injection",
							Detail:     fmt.Sprintf("SQL error indicator '%s' found after SQLi payload in %s", indicator, endpoint),
							Confidence: 70,
							Detected:   true,
						})
						goto nextEndpointSQLi
					}
				}
			}
		}
	nextEndpointSQLi:
	}

	return results
}

func testStoredSSTI(target string, endpoints []string) []SecondOrderResult {
	var results []SecondOrderResult
	client := &http.Client{Timeout: 10 * time.Second}

	sstiPayloads := []string{
		"{{7*7}}",
		"${7*7}",
		"#{7*7}",
		"*{7*7}",
		"<%= 7*7 %>",
		"{{7*'7'}}",
		"{{config}}",
		"{{self}}",
		"{{''.__class__}}",
		"${7+7}",
	}

	for _, endpoint := range endpoints {
		for _, payload := range sstiPayloads {
			submitURL := target + endpoint
			form := url.Values{}
			form.Set("name", payload)
			form.Set("template", payload)
			form.Set("content", payload)
			form.Set("body", payload)

			req, _ := http.NewRequest("POST", submitURL, strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("User-Agent", "Mozilla/5.0")

			client.Do(req)

			for _, displayPath := range endpoints {
				u := target + displayPath
				getReq, _ := http.NewRequest("GET", u, nil)
				getReq.Header.Set("User-Agent", "Mozilla/5.0")

				resp, err := client.Do(getReq)
				if err != nil {
					continue
				}
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 32768))
				resp.Body.Close()

				bodyStr := string(body)
				if strings.Contains(bodyStr, "49") && strings.Contains(payload, "7*7") {
					results = append(results, SecondOrderResult{
						Endpoint:   u,
						Param:      "stored_ssti",
						Payload:    payload,
						Type:       "Stored Template Injection",
						Detail:     fmt.Sprintf("SSTI payload '%s' evaluated to 49 in display at %s", payload, displayPath),
						Confidence: 95,
						Detected:   true,
					})
					goto nextEndpointSSTI
				}
				if strings.Contains(bodyStr, "14") && strings.Contains(payload, "7+7") {
					results = append(results, SecondOrderResult{
						Endpoint:   u,
						Param:      "stored_ssti",
						Payload:    payload,
						Type:       "Stored Template Injection",
						Detail:     fmt.Sprintf("SSTI payload '%s' evaluated to 14 in display at %s", payload, displayPath),
						Confidence: 95,
						Detected:   true,
					})
					goto nextEndpointSSTI
				}
				if strings.Contains(bodyStr, "config") && strings.Contains(bodyStr, "DEBUG") && strings.Contains(payload, "{{config}}") {
					results = append(results, SecondOrderResult{
						Endpoint:   u,
						Type:       "Stored Template Injection",
						Payload:    payload,
						Detail:     fmt.Sprintf("SSTI payload '%s' exposed Flask config in display at %s", payload, displayPath),
						Confidence: 95,
						Detected:   true,
					})
					goto nextEndpointSSTI
				}
			}
		}
	nextEndpointSSTI:
	}

	return results
}

func testStoredCMDi(target string, endpoints []string) []SecondOrderResult {
	var results []SecondOrderResult
	client := &http.Client{Timeout: 10 * time.Second}

	cmdiPayloads := []string{
		"; echo VULNERABLE",
		"| echo VULNERABLE",
		"`echo VULNERABLE`",
		"$(echo VULNERABLE)",
		"; echo VULNERABLE #",
		"| echo VULNERABLE #",
	}

	for _, endpoint := range endpoints {
		for _, payload := range cmdiPayloads {
			submitURL := target + endpoint
			form := url.Values{}
			form.Set("host", payload)
			form.Set("ip", payload)
			form.Set("domain", payload)
			form.Set("cmd", payload)
			form.Set("command", payload)

			req, _ := http.NewRequest("POST", submitURL, strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("User-Agent", "Mozilla/5.0")

			client.Do(req)

			for _, displayPath := range endpoints {
				u := target + displayPath
				getReq, _ := http.NewRequest("GET", u, nil)
				getReq.Header.Set("User-Agent", "Mozilla/5.0")

				resp, err := client.Do(getReq)
				if err != nil {
					continue
				}
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 32768))
				resp.Body.Close()

				bodyStr := string(body)
				if strings.Contains(bodyStr, "VULNERABLE") {
					results = append(results, SecondOrderResult{
						Endpoint:   u,
						Param:      "stored_cmdi",
						Payload:    payload,
						Type:       "Stored Command Injection",
						Detail:     fmt.Sprintf("CMDi payload '%s' executed, VULNERABLE found in %s response", payload, displayPath),
						Confidence: 90,
						Detected:   true,
					})
					goto nextEndpointCMDi
				}
			}
		}
	nextEndpointCMDi:
	}

	return results
}

func testBlindSecondOrder(target string, endpoints []string) []SecondOrderResult {
	var results []SecondOrderResult
	client := &http.Client{Timeout: 10 * time.Second}

	blindPayloads := []string{
		"BLIND-XSS-'\"<script>prompt(1)</script>",
		"BLIND-SQLI-' OR SLEEP(0)--",
		"BLIND-TPL-{{7*'7'}}",
		"BLIND-CMD-`whoami`",
	}

	for _, endpoint := range endpoints {
		for _, payload := range blindPayloads {
			submitURL := target + endpoint
			form := url.Values{}
			form.Set("name", payload)
			form.Set("message", payload)
			form.Set("text", payload)
			form.Set("feedback", payload)

			req, _ := http.NewRequest("POST", submitURL, strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("User-Agent", "Mozilla/5.0")

			client.Do(req)

			time.Sleep(500 * time.Millisecond)

			for _, displayPath := range endpoints {
				u := target + displayPath
				getReq, _ := http.NewRequest("GET", u, nil)
				getReq.Header.Set("User-Agent", "Mozilla/5.0")

				resp, err := client.Do(getReq)
				if err != nil {
					continue
				}
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 32768))
				resp.Body.Close()

				bodyStr := string(body)
				if strings.Contains(bodyStr, "BLIND-XSS") || strings.Contains(bodyStr, "BLIND-SQLI") ||
					strings.Contains(bodyStr, "BLIND-TPL") || strings.Contains(bodyStr, "BLIND-CMD") {
					injectionType := "Blind Second-Order Injection"
					if strings.Contains(payload, "XSS") {
						injectionType = "Blind Stored XSS"
					} else if strings.Contains(payload, "SQLI") {
						injectionType = "Blind Stored SQL Injection"
					} else if strings.Contains(payload, "TPL") {
						injectionType = "Blind Stored Template Injection"
					} else if strings.Contains(payload, "CMD") {
						injectionType = "Blind Stored Command Injection"
					}
					results = append(results, SecondOrderResult{
						Endpoint:   u,
						Param:      "blind_stored",
						Payload:    payload,
						Type:       injectionType,
						Detail:     fmt.Sprintf("Blind payload '%s' reflected in %s after storage in %s", payload[:20], displayPath, endpoint),
						Confidence: 85,
						Detected:   true,
					})
					goto nextBlind
				}
			}
		}
	nextBlind:
	}

	return results
}
