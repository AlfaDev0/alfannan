package scanner

import (
	"net/http"
	"strings"
	"time"
)

type OAuthResult struct {
	URL           string `json:"url"`
	Endpoint      string `json:"endpoint"`
	Detected      bool   `json:"detected"`
	RedirectURI   string `json:"redirect_uri,omitempty"`
	Scope         string `json:"scope,omitempty"`
	ResponseType  string `json:"response_type,omitempty"`
	Misconfigs    []string `json:"misconfigs,omitempty"`
	Vulnerable    bool   `json:"vulnerable"`
}

var oauthEndpoints = []string{
	"/oauth/authorize", "/oauth/token", "/oauth/authorization",
	"/oauth/authenticate", "/oauth/v2/authorize", "/oauth/v2/token",
	"/api/oauth/authorize", "/api/oauth/token",
	"/auth/realms/{realm}/protocol/openid-connect/auth",
	"/connect/authorize", "/connect/token",
	"/authorize", "/token", "/auth",
}

var oauthParams = []string{
	"client_id", "redirect_uri", "response_type", "scope",
	"state", "nonce", "code", "token", "grant_type",
}

func DetectOAuthMisconfig(target string, timeout int) []OAuthResult {
	var results []OAuthResult
	client := &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, _ := http.NewRequest("GET", target, nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := client.Do(req)
	if err != nil {
		return results
	}
	body := make([]byte, 65536)
	n, _ := resp.Body.Read(body)
	bodyStr := string(body[:n])
	resp.Body.Close()

	for _, ep := range oauthEndpoints {
		testURL := strings.TrimRight(target, "/") + ep
		req, _ := http.NewRequest("GET", testURL, nil)
		req.Header.Set("User-Agent", "Mozilla/5.0")
		testResp, err := client.Do(req)
		if err != nil {
			continue
		}
		testResp.Body.Close()

		if testResp.StatusCode == 200 || testResp.StatusCode == 302 || testResp.StatusCode == 400 {
			result := OAuthResult{
				URL:      target,
				Endpoint: ep,
				Detected: true,
			}

			if testResp.StatusCode == 302 {
				loc := testResp.Header.Get("Location")
				if loc != "" {
					result.RedirectURI = loc
					if strings.Contains(loc, "https://") || !strings.HasPrefix(loc, "/") {
						if !strings.Contains(loc, strings.Split(target, "/")[2]) {
							result.Misconfigs = append(result.Misconfigs, "Redirect URI mismatch / open redirect")
						}
					}
				}
			}

			if strings.Contains(bodyStr, "openid") || strings.Contains(bodyStr, "oidc") {
				result.Scope = "openid"
			}

			if strings.Contains(bodyStr, "code") && strings.Contains(testURL, "token") {
				result.Misconfigs = append(result.Misconfigs, "Implicit grant (token) enabled")
			}

			if strings.Contains(bodyStr, "redirect_uri") {
				fragments := []string{"redirect_uri", "redirecturi", "redirect-url"}
				for _, f := range fragments {
					if strings.Contains(strings.ToLower(bodyStr), f) {
						idx := strings.Index(strings.ToLower(bodyStr), f)
						snippet := bodyStr[idx : idx+80]
						result.RedirectURI = snippet
						break
					}
				}
			}

			if len(result.Misconfigs) > 0 {
				result.Vulnerable = true
			}

			results = append(results, result)
		}
	}

	// Check for open redirect in OAuth flows
	redirectTests := []string{
		"?redirect_uri=https://evil.com",
		"?redirect_uri=evil.com",
		"?redirect_uri=//evil.com",
		"?redirect_uri=https://evil.com%2F",
	}
	for _, test := range redirectTests {
		for _, ep := range oauthEndpoints {
			if len(results) > 5 {
				break
			}
			testURL := strings.TrimRight(target, "/") + ep + test
			req, _ := http.NewRequest("GET", testURL, nil)
			req.Header.Set("User-Agent", "Mozilla/5.0")
			testResp, err := client.Do(req)
			if err != nil {
				continue
			}
			testResp.Body.Close()

			if testResp.StatusCode == 302 {
				loc := testResp.Header.Get("Location")
				if strings.Contains(loc, "evil.com") {
					results = append(results, OAuthResult{
						URL:          target,
						Endpoint:     ep,
						Detected:     true,
						RedirectURI:  loc,
						Misconfigs:   []string{"Open redirect via redirect_uri parameter"},
						Vulnerable:   true,
					})
				}
			}
		}
	}

	return results
}
