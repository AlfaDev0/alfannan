package scanner

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

type HTTPoxyResult struct {
	URL      string `json:"url"`
	Header   string `json:"header"`
	Evidence string `json:"evidence,omitempty"`
	Detected bool   `json:"detected"`
}

func DetectHTTPoxy(target string, timeout int) []HTTPoxyResult {
	var results []HTTPoxyResult
	client := &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	proxyHeaders := []string{
		"Proxy",
		"Proxy-Http",
		"Proxy-Connection",
		"X-Forwarded-For",
		"X-Forwarded-Host",
		"X-Forwarded-Proto",
		"Forwarded",
		"Via",
		"Max-Forwards",
	}

	baselineReq, _ := http.NewRequest("GET", target, nil)
	baselineReq.Header.Set("User-Agent", "Mozilla/5.0")
	baselineResp, err := client.Do(baselineReq)
	if err != nil {
		return results
	}
	baselineBody := make([]byte, 4096)
	n, _ := baselineResp.Body.Read(baselineBody)
	baselineResp.Body.Close()
	baselineStr := string(baselineBody[:n])
	baselineStatus := baselineResp.StatusCode

	testValues := []string{
		"http://evil.com",
		"http://127.0.0.1:8080",
		"http://169.254.169.254/",
	}

	for _, header := range proxyHeaders {
		for _, value := range testValues {
			req, _ := http.NewRequest("GET", target, nil)
			req.Header.Set("User-Agent", "Mozilla/5.0")
			req.Header.Set(header, value)

			resp, err := client.Do(req)
			if err != nil {
				continue
			}

			body := make([]byte, 4096)
			n, _ := resp.Body.Read(body)
			resp.Body.Close()
			bodyStr := string(body[:n])

			detected := false
			evidence := ""

			if resp.StatusCode != baselineStatus {
				detected = true
				evidence = fmt.Sprintf("%s: %s caused status change %d -> %d", header, value, baselineStatus, resp.StatusCode)
			}

			if resp.ContentLength > 0 && baselineResp.ContentLength > 0 {
				if resp.ContentLength > baselineResp.ContentLength+200 || resp.ContentLength < baselineResp.ContentLength-200 {
					if !detected {
						detected = true
					}
					evidence = fmt.Sprintf("%s: %s caused content change (len %d vs %d)", header, value, resp.ContentLength, baselineResp.ContentLength)
				}
			}

			if strings.Contains(bodyStr, "evil.com") || strings.Contains(bodyStr, "127.0.0.1") {
				detected = true
				evidence = fmt.Sprintf("%s header value reflected in response: %s", header, value)
			}

			bodyDiff := strings.TrimSpace(bodyStr) != strings.TrimSpace(baselineStr)
			if bodyDiff && !detected {
				detected = true
				evidence = fmt.Sprintf("%s: %s caused different response body", header, value)
			}

			urlBasedDiff := false
			for _, bv := range testValues {
				if strings.Contains(bodyStr, bv) {
					urlBasedDiff = true
					break
				}
			}
			if urlBasedDiff && !detected {
				detected = true
				evidence = fmt.Sprintf("%s header caused URL value reflection", header)
			}

			if detected {
				results = append(results, HTTPoxyResult{
					URL:      target,
					Header:   header,
					Evidence: evidence,
					Detected: true,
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
