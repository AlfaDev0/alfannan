package scanner

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

type RateLimitResult struct {
	URL             string `json:"url"`
	Method          string `json:"method"`
	RequestsSent    int    `json:"requests_sent"`
	RateLimited     bool   `json:"rate_limited"`
	StatusCode      int    `json:"status_code,omitempty"`
	RetryAfter      string `json:"retry_after,omitempty"`
	ResponseHeader  string `json:"response_header,omitempty"`
}

func TestRateLimit(host string, timeout int) []RateLimitResult {
	var results []RateLimitResult

	endpoints := []struct {
		url    string
		method string
		body   string
	}{
		{fmt.Sprintf("https://%s/login", host), "POST", "user=admin&pass=test"},
		{fmt.Sprintf("https://%s/api/login", host), "POST", `{"user":"admin","pass":"test"}`},
		{fmt.Sprintf("https://%s/auth", host), "POST", `{"user":"admin","pass":"test"}`},
		{fmt.Sprintf("https://%s/api/", host), "GET", ""},
		{fmt.Sprintf("https://%s/search?q=test", host), "GET", ""},
	}

	client := &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	for _, ep := range endpoints {
		requestCount := 30
		rateLimited := false
		lastStatus := 0
		var retryAfter string
		var rateLimitHeader string

		for i := 0; i < requestCount; i++ {
			req, _ := http.NewRequest(ep.method, ep.url, strings.NewReader(ep.body))
			req.Header.Set("User-Agent", "Mozilla/5.0")
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("X-Forwarded-For", fmt.Sprintf("192.168.%d.%d", i/10, i%10))

			resp, err := client.Do(req)
			if err != nil {
				break
			}

			lastStatus = resp.StatusCode
			ra := resp.Header.Get("Retry-After")
			if ra != "" {
				retryAfter = ra
			}
			rl := resp.Header.Get("X-RateLimit-Limit")
			if rl != "" {
				rateLimitHeader = rl
			}
			rr := resp.Header.Get("X-RateLimit-Remaining")
			if rr != "" {
				rateLimitHeader = rl + "/" + rr
			}

			if resp.StatusCode == 429 || resp.StatusCode == 403 {
				resp.Body.Close()
				rateLimited = true
				break
			}

			if resp.StatusCode == 400 || resp.StatusCode == 401 || resp.StatusCode == 404 {
				resp.Body.Close()
				continue
			}

			resp.Body.Close()
		}

		result := RateLimitResult{
			URL:          ep.url,
			Method:       ep.method,
			RequestsSent: requestCount,
			RateLimited:  rateLimited,
			StatusCode:   lastStatus,
		}
		if retryAfter != "" {
			result.RetryAfter = retryAfter
		}
		if rateLimitHeader != "" {
			result.ResponseHeader = rateLimitHeader
		}

		results = append(results, result)
	}

	return results
}
