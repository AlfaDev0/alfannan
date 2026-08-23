package scanner

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

type HostHeaderResult struct {
	URL         string `json:"url"`
	Host        string `json:"host"`
	Vulnerable  bool   `json:"vulnerable"`
	Evidence    string `json:"evidence,omitempty"`
	CachePoison bool   `json:"cache_poison,omitempty"`
}

var hostHeaderPayloads = []string{
	"evil.com",
	"127.0.0.1",
	"localhost",
	"localhost:80",
	"0.0.0.0",
	"10.0.0.1",
	"internal.admin",
	"mail.localhost",
	"burpcollaborator.net",
	"x",
}

func TestHostHeaderInjection(target string, timeout int) []HostHeaderResult {
	var results []HostHeaderResult
	client := &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	for _, host := range hostHeaderPayloads {
		req, err := http.NewRequest("GET", target, nil)
		if err != nil {
			continue
		}
		req.Host = host
		req.Header.Set("User-Agent", "Mozilla/5.0")
		req.Header.Set("X-Forwarded-Host", host)

		resp, err := client.Do(req)
		if err != nil {
			continue
		}

		body := make([]byte, 4096)
		n, _ := resp.Body.Read(body)
		resp.Body.Close()
		bodyStr := strings.ToLower(string(body[:n]))

		evidence := ""
		vulnerable := false
		cachePoison := false

		if strings.Contains(bodyStr, host) || strings.Contains(bodyStr, "evil.com") {
			vulnerable = true
			evidence = fmt.Sprintf("Host value reflected in response body: %s", host)
		}

		if strings.Contains(bodyStr, "cache") && strings.Contains(bodyStr, host) {
			cachePoison = true
			evidence = "Cache poisoning likely possible"
		}

		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			loc := resp.Header.Get("Location")
			if strings.Contains(strings.ToLower(loc), host) || strings.Contains(loc, "evil.com") {
				vulnerable = true
				evidence = fmt.Sprintf("Host value reflected in redirect: %s", loc)
			}
		}

		if resp.Header.Get("X-Forwarded-Host") != "" || resp.Header.Get("X-Host") != "" {
			vulnerable = true
			evidence = "Host header reflected in response headers"
		}

		if passwordReset := strings.Contains(bodyStr, "password"); passwordReset && vulnerable {
			evidence += " | Password reset poisoning possible"
		}

		if vulnerable {
			results = append(results, HostHeaderResult{
				URL:         target,
				Host:        host,
				Vulnerable:  true,
				Evidence:    evidence,
				CachePoison: cachePoison,
			})
			break
		}
	}

	return results
}
