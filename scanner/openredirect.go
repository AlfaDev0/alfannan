package scanner

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

type OpenRedirectResult struct {
	URL       string `json:"url"`
	Param     string `json:"param"`
	Payload   string `json:"payload"`
	TargetURL string `json:"target_url"`
	Status    int    `json:"status"`
	Vulnerable bool  `json:"vulnerable"`
}

var redirectPayloads = []string{
	"//evil.com",
	"//evil.com/",
	"https://evil.com",
	"http://evil.com",
	"https://evil.com.evil.com",
	"//evil.com@evil.com",
	"//evil.com%2f@evil.com",
	"/\\evil.com",
	"https:evil.com",
	"///evil.com",
}

func redirectParams() []string {
	return []string{"url", "redirect", "redirect_uri", "redirect_url", "return",
		"return_to", "return_url", "next", "next_url", "goto", "target",
		"dest", "destination", "out", "view", "to", "link", "ref",
		"referer", "referrer", "callback", "continue", "page", "file",
	}
}

func ScanOpenRedirect(host string, timeout int) []OpenRedirectResult {
	var results []OpenRedirectResult
	params := redirectParams()

	client := &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > 3 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	baseEndpoints := []string{
		fmt.Sprintf("https://%s/", host),
		fmt.Sprintf("https://%s/login", host),
		fmt.Sprintf("https://%s/auth", host),
		fmt.Sprintf("https://%s/logout", host),
	}

	seen := map[string]bool{}

	for _, base := range baseEndpoints {
		for _, param := range params {
			for _, payload := range redirectPayloads {
				url := fmt.Sprintf("%s?%s=%s", base, param, payload)

				if seen[url] {
					continue
				}
				seen[url] = true

				req, _ := http.NewRequest("GET", url, nil)
				req.Header.Set("User-Agent", "Mozilla/5.0")
				req.Header.Set("Accept", "text/html")

				resp, err := client.Do(req)
				if err != nil {
					continue
				}
				resp.Body.Close()

				if resp.StatusCode == 301 || resp.StatusCode == 302 || resp.StatusCode == 303 || resp.StatusCode == 307 || resp.StatusCode == 308 {
					location := resp.Header.Get("Location")
					refURL := resp.Header.Get("Referer")

					if location != "" && (strings.Contains(strings.ToLower(location), "evil.com")) {
						results = append(results, OpenRedirectResult{
							URL:        base,
							Param:      param,
							Payload:    payload,
							TargetURL:  location,
							Status:     resp.StatusCode,
							Vulnerable: true,
						})
					} else if location != "" && refURL != "" && !strings.Contains(location, host) && !strings.HasPrefix(location, "/") {
						results = append(results, OpenRedirectResult{
							URL:        base,
							Param:      param,
							Payload:    payload,
							TargetURL:  location,
							Status:     resp.StatusCode,
							Vulnerable: true,
						})
					}
				}

				if strings.Contains(resp.Header.Get("Location"), "evil.com") {
					if !seen[base+"|"+param+"|"+payload] {
						results = append(results, OpenRedirectResult{
							URL:        base,
							Param:      param,
							Payload:    payload,
							TargetURL:  resp.Header.Get("Location"),
							Status:     resp.StatusCode,
							Vulnerable: true,
						})
						seen[base+"|"+param+"|"+payload] = true
					}
				}
			}
		}
	}

	if len(results) > 0 {
		deduped := []OpenRedirectResult{}
		dedupMap := map[string]bool{}
		for _, r := range results {
			key := r.URL + "|" + r.Param
			if !dedupMap[key] {
				dedupMap[key] = true
				deduped = append(deduped, r)
			}
		}
		results = deduped
	}

	return results
}
