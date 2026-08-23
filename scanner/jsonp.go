package scanner

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"
)

type JSONPResult struct {
	URL        string `json:"url"`
	Endpoint   string `json:"endpoint"`
	Callback   string `json:"callback"`
	Vulnerable bool   `json:"vulnerable"`
	Evidence   string `json:"evidence,omitempty"`
}

var jsonpPatterns = []*regexp.Regexp{
	regexp.MustCompile(`[?&]callback=(\w+)`),
	regexp.MustCompile(`[?&]jsonp=(\w+)`),
	regexp.MustCompile(`[?&]jsoncallback=(\w+)`),
	regexp.MustCompile(`[?&]cb=(\w+)`),
	regexp.MustCompile(`[?&]jsonp_callback=(\w+)`),
	regexp.MustCompile(`[?&]call=(\w+)`),
	regexp.MustCompile(`[?&]handler=(\w+)`),
	regexp.MustCompile(`[?&]func=(\w+)`),
	regexp.MustCompile(`[?&]fn=(\w+)`),
}

var jsonpTestCallbacks = []string{
	"jQuery1234567890",
	"jsonp_test_callback",
	"test_function_name",
	"angular_jsonp_callback",
}

func DetectJSONPAbuse(target string, timeout int) []JSONPResult {
	var results []JSONPResult
	client := &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	initReq, _ := http.NewRequest("GET", target, nil)
	initReq.Header.Set("User-Agent", "Mozilla/5.0")
	initResp, err := client.Do(initReq)
	if err != nil {
		return results
	}
	initBody := make([]byte, 8192)
	n, _ := initResp.Body.Read(initBody)
	initResp.Body.Close()

	seen := make(map[string]bool)

	urlEndpoints := []string{target}
	for _, pattern := range jsonpPatterns {
		matches := pattern.FindAllStringSubmatch(target, -1)
		for _, m := range matches {
			if len(m) > 1 && !seen[m[0]] {
				seen[m[0]] = true
				testResult := testJSONPEndpoint(target, m[0], m[1], client, timeout)
				if testResult != nil {
					results = append(results, *testResult)
				}
			}
		}
	}

	initStr := string(initBody[:n])
	for _, pattern := range jsonpPatterns {
		matches := pattern.FindAllStringSubmatch(initStr, -1)
		for _, m := range matches {
			if len(m) > 1 {
				matched := m[0]
				if seen[matched] {
					continue
				}
				seen[matched] = true

				urlEndpoints = append(urlEndpoints, extractURLs(initStr)...)
			}
		}
	}

	for _, endpoint := range urlEndpoints {
		if endpoint == target || seen[endpoint] {
			continue
		}
		seen[endpoint] = true

		for _, pattern := range jsonpPatterns {
			matches := pattern.FindStringSubmatch(endpoint)
			if len(matches) > 1 {
				testResult := testJSONPEndpoint(endpoint, matches[0], matches[1], client, timeout)
				if testResult != nil {
					results = append(results, *testResult)
				}
			}
		}

		for _, cb := range jsonpTestCallbacks {
			testURL := endpoint
			if strings.Contains(endpoint, "?") {
				testURL = endpoint + "&callback=" + cb
			} else {
				testURL = endpoint + "?callback=" + cb
			}

			req, _ := http.NewRequest("GET", testURL, nil)
			req.Header.Set("User-Agent", "Mozilla/5.0")
			req.Header.Set("Referer", "https://attacker.com/")

			resp, err := client.Do(req)
			if err != nil {
				continue
			}
			body := make([]byte, 8192)
			n, _ := resp.Body.Read(body)
			resp.Body.Close()
			bodyStr := strings.TrimSpace(string(body[:n]))

			if resp.StatusCode == 200 {
				contentType := resp.Header.Get("Content-Type")
				isJS := strings.Contains(contentType, "javascript") || strings.Contains(contentType, "application/json") || strings.Contains(contentType, "text/plain")

				var detectedJSONP bool
				if isJS || contentType == "" {
					if strings.HasPrefix(bodyStr, cb) || strings.HasPrefix(bodyStr, cb+"(") || strings.HasPrefix(bodyStr, cb+"\n(") {
						detectedJSONP = true
					}
					if strings.Contains(bodyStr, cb+"(") && strings.Contains(bodyStr, ")") {
						detectedJSONP = true
					}
				}

				if detectedJSONP {
					results = append(results, JSONPResult{
						URL:        testURL,
						Endpoint:   endpoint,
						Callback:   cb,
						Vulnerable: true,
						Evidence: fmt.Sprintf("JSONP endpoint with callback=%s returns executable JavaScript, Content-Type: %s",
							cb, contentType),
					})
				}
			}
		}
	}

	return results
}

func testJSONPEndpoint(baseURL, paramMatch, cb string, client *http.Client, timeout int) *JSONPResult {
	testURL := strings.Replace(baseURL, cb, "jQuery_test_123", 1)
	req, _ := http.NewRequest("GET", testURL, nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Header.Set("Referer", "https://attacker.com/")

	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	body := make([]byte, 4096)
	n, _ := resp.Body.Read(body)
	resp.Body.Close()
	bodyStr := string(body[:n])

	if resp.StatusCode == 200 && strings.Contains(bodyStr, "jQuery_test_123(") {
		return &JSONPResult{
			URL:        testURL,
			Endpoint:   baseURL,
			Callback:   "jQuery_test_123",
			Vulnerable: true,
			Evidence:   "JSONP callback parameter reflects function name in response body",
		}
	}
	return nil
}

func extractURLs(body string) []string {
	var urls []string
	urlPattern := regexp.MustCompile(`https?://[^\s"'<>]+`)
	matches := urlPattern.FindAllString(body, -1)
	for _, u := range matches {
		u = strings.TrimRight(u, ".,;:!?)\"'")
		if strings.HasPrefix(u, "http") {
			urls = append(urls, u)
		}
	}
	return urls
}
