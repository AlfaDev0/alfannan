package scanner

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

type CORSResult struct {
	URL            string `json:"url"`
	ACAO           string `json:"aca_origin,omitempty"`
	ACAC           string `json:"aca_credentials,omitempty"`
	ACAM           string `json:"aca_methods,omitempty"`
	ACAHeaders     string `json:"aca_headers,omitempty"`
	ExposedHeaders string `json:"exposed_headers,omitempty"`
	MaxAge         string `json:"max_age,omitempty"`
	Vulnerable     bool   `json:"vulnerable"`
	Risk           string `json:"risk,omitempty"`
}

var corsTestOrigins = []string{
	"https://evil.com",
	"https://attacker.com",
	"null",
	"http://evil.com",
	"https://evil.com.evil.com",
	"https://evil.com/",
}

func ScanCORS(host string, timeout int) []CORSResult {
	var results []CORSResult
	urls := []string{
		fmt.Sprintf("https://%s/", host),
		fmt.Sprintf("https://%s/api/", host),
		fmt.Sprintf("https://%s/api/v1/", host),
		fmt.Sprintf("https://%s/auth/", host),
		fmt.Sprintf("https://%s/login", host),
	}

	client := &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 2 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	seen := map[string]bool{}

	for _, url := range urls {
		for _, origin := range corsTestOrigins {
			req, _ := http.NewRequest("GET", url, nil)
			req.Header.Set("User-Agent", "Mozilla/5.0")
			req.Header.Set("Origin", origin)
			req.Header.Set("Referer", origin)

			resp, err := client.Do(req)
			if err != nil {
				continue
			}
			defer resp.Body.Close()

			acao := resp.Header.Get("Access-Control-Allow-Origin")
			if acao == "" {
				continue
			}

			key := url + "|" + acao
			if seen[key] {
				continue
			}
			seen[key] = true

			result := CORSResult{
				URL:  url,
				ACAO: acao,
				ACAC: resp.Header.Get("Access-Control-Allow-Credentials"),
				ACAM: resp.Header.Get("Access-Control-Allow-Methods"),
			}

			acaHeaders := resp.Header.Get("Access-Control-Allow-Headers")
			if acaHeaders != "" {
				result.ACAHeaders = acaHeaders
			}
			exposedHeaders := resp.Header.Get("Access-Control-Expose-Headers")
			if exposedHeaders != "" {
				result.ExposedHeaders = exposedHeaders
			}
			result.MaxAge = resp.Header.Get("Access-Control-Max-Age")

			originReflects := acao == origin || acao == "*"
			credsEnabled := strings.EqualFold(result.ACAC, "true")
			wildcard := acao == "*"

			if originReflects || wildcard {
				result.Vulnerable = true
				if credsEnabled {
					result.Risk = "CRITICAL: Origin reflection with credentials"
				} else if wildcard {
					result.Risk = "HIGH: Wildcard origin"
				} else {
					result.Risk = "HIGH: Origin reflection"
				}
			} else if credsEnabled {
				result.Vulnerable = true
				result.Risk = "MEDIUM: Credentials enabled without proper origin check"
			} else if origin != "https://evil.com" {
				result.Vulnerable = true
				result.Risk = "LOW: Custom origin reflected"
			}

			results = append(results, result)
		}
	}

	return results
}
