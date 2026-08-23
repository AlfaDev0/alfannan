package scanner

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

type CachePoisonResult struct {
	URL        string `json:"url"`
	Header     string `json:"header"`
	Value      string `json:"value"`
	Detected   bool   `json:"detected"`
	Evidence   string `json:"evidence,omitempty"`
	Vulnerable bool   `json:"vulnerable"`
}

var cachePoisonHeaders = []struct {
	header string
	value  string
}{
	{"X-Forwarded-Host", "evil.com"},
	{"X-Forwarded-Port", "9999"},
	{"X-Forwarded-Scheme", "http"},
	{"X-Original-URL", "/"},
	{"X-Rewrite-URL", "/"},
	{"X-Original-Host", "evil.com"},
	{"X-Host", "evil.com"},
	{"Forwarded", "host=evil.com"},
	{"X-Forwarded-For", "127.0.0.1"},
	{"X-Real-IP", "127.0.0.1"},
	{"X-Originating-IP", "127.0.0.1"},
	{"Client-IP", "127.0.0.1"},
	{"X-Original-Method", "POST"},
	{"X-HTTP-Method-Override", "POST"},
}

func DetectCachePoisoning(target string, timeout int) []CachePoisonResult {
	var results []CachePoisonResult
	client := &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// Baseline request
	baselineReq, _ := http.NewRequest("GET", target, nil)
	baselineReq.Header.Set("User-Agent", "Mozilla/5.0")
	baselineResp, _ := client.Do(baselineReq)
	if baselineResp == nil {
		return results
	}
	baselineStatus := baselineResp.StatusCode
	baselineHeaders := baselineResp.Header
	baselineBody := make([]byte, 2048)
	n, _ := baselineResp.Body.Read(baselineBody)
	baselineStr := string(baselineBody[:n])
	baselineResp.Body.Close()

	for _, test := range cachePoisonHeaders {
		req, _ := http.NewRequest("GET", target, nil)
		req.Header.Set("User-Agent", "Mozilla/5.0")
		req.Header.Set(test.header, test.value)

		resp, err := client.Do(req)
		if err != nil {
			continue
		}

		body := make([]byte, 2048)
		n, _ := resp.Body.Read(body)
		bodyStr := string(body[:n])
		resp.Body.Close()

		detected := false
		evidence := ""

		if strings.Contains(bodyStr, test.value) && !strings.Contains(baselineStr, test.value) {
			detected = true
			evidence = fmt.Sprintf("Header '%s: %s' reflected in response body", test.header, test.value)
		}

		if resp.Header.Get("Location") != "" && baselineHeaders.Get("Location") != resp.Header.Get("Location") {
			loc := resp.Header.Get("Location")
			if strings.Contains(loc, test.value) {
				detected = true
				evidence = fmt.Sprintf("Redirect reflected via '%s' header: %s", test.header, loc)
			}
		}

		for h, vals := range resp.Header {
			baselineVals := baselineHeaders[h]
			if len(vals) != len(baselineVals) {
				detected = true
				if evidence == "" {
					evidence = fmt.Sprintf("Header '%s' caused response header changes", test.header)
				}
			} else {
				for i, v := range vals {
					if i < len(baselineVals) && v != baselineVals[i] {
						detected = true
						if evidence == "" {
							evidence = fmt.Sprintf("'%s' changed header '%s'", test.header, h)
						}
					}
				}
			}
		}

		if resp.StatusCode != baselineStatus {
			detected = true
			if evidence == "" {
				evidence = fmt.Sprintf("'%s' changed status from %d to %d", test.header, baselineStatus, resp.StatusCode)
			}
		}

		if strings.Contains(strings.ToLower(resp.Header.Get("X-Cache")), "hit") && detected {
			evidence += " | CACHED - cache poisoning confirmed"
		}

		if detected {
			results = append(results, CachePoisonResult{
				URL:        target,
				Header:     test.header,
				Value:      test.value,
				Detected:   true,
				Evidence:   evidence,
				Vulnerable: true,
			})
		}
	}

	return results
}
