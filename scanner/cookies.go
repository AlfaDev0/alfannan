package scanner

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

type CookieResult struct {
	URL        string   `json:"url"`
	CookieName string   `json:"cookie_name"`
	Domain     string   `json:"domain,omitempty"`
	Path       string   `json:"path,omitempty"`
	Secure     bool     `json:"secure"`
	HttpOnly   bool     `json:"httponly"`
	SameSite   string   `json:"samesite,omitempty"`
	Expires    string   `json:"expires,omitempty"`
	HasMaxAge  bool     `json:"has_max_age"`
	Score      int      `json:"score"`
	Issues     []string `json:"issues,omitempty"`
}

var sensitiveCookieNames = []string{
	"session", "sess", "token", "auth", "jwt", "id_token",
	"access_token", "refresh_token", "sid", "user_sid",
	"PHPSESSID", "JSESSIONID", "ASP.NET_SessionId",
	"connect.sid", "auth_token", "xsrf-token", "csrf-token",
}

func AnalyzeCookies(target string, timeout int) []CookieResult {
	var results []CookieResult

	client := &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	req, _ := http.NewRequest("GET", target, nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")

	resp, err := client.Do(req)
	if err != nil {
		return results
	}
	defer resp.Body.Close()

	for _, cookie := range resp.Cookies() {
		result := CookieResult{
			URL:        target,
			CookieName: cookie.Name,
			Domain:     cookie.Domain,
			Path:       cookie.Path,
			Secure:     cookie.Secure,
			HttpOnly:   cookie.HttpOnly,
			SameSite:   sameSiteName(cookie.SameSite),
			Expires:    cookie.Expires.Format(time.RFC3339),
			HasMaxAge:  cookie.MaxAge > 0,
			Score:      100,
		}

		isSensitive := false
		for _, s := range sensitiveCookieNames {
			if strings.EqualFold(cookie.Name, s) || strings.Contains(strings.ToLower(cookie.Name), strings.ToLower(s)) {
				isSensitive = true
				break
			}
		}

		if !cookie.Secure {
			result.Issues = append(result.Issues, "Missing Secure flag")
			result.Score -= 25
		}

		if !cookie.HttpOnly {
			result.Issues = append(result.Issues, "Missing HttpOnly flag")
			result.Score -= 25
		}

		if isSensitive && (cookie.SameSite == http.SameSiteDefaultMode || cookie.SameSite == 0) {
			result.Issues = append(result.Issues, "Missing SameSite attribute on session cookie")
			result.Score -= 15
		}

		if cookie.SameSite == http.SameSiteNoneMode && !cookie.Secure {
			result.Issues = append(result.Issues, "SameSite=None without Secure flag")
			result.Score -= 15
		}

		if cookie.Domain != "" {
			baseDomain := strings.SplitN(target, "/", 3)
			if len(baseDomain) > 1 {
				targetHost := baseDomain[1]
				if !strings.HasSuffix(targetHost, cookie.Domain) && !strings.HasSuffix(cookie.Domain, targetHost) {
					if !strings.Contains(targetHost, cookie.Domain) {
						result.Issues = append(result.Issues, fmt.Sprintf("Domain mismatch: cookie for %s on %s", cookie.Domain, targetHost))
						result.Score -= 10
					}
				}
			}
		}

		if cookie.Path != "" && cookie.Path != "/" {
			result.Issues = append(result.Issues, fmt.Sprintf("Restrictive path: %s", cookie.Path))
			result.Score -= 5
		}

		if cookie.MaxAge < 0 && isSensitive {
			result.Issues = append(result.Issues, "Session cookie without Max-Age (browser session only)")
		}

		if !cookie.Expires.IsZero() && isSensitive {
			result.Issues = append(result.Issues, fmt.Sprintf("Persistent session cookie (expires: %s)", cookie.Expires.Format(time.RFC3339)))
			result.Score -= 10
		}

		if !isSensitive && !cookie.Secure && !cookie.HttpOnly {
			result.Issues = append(result.Issues, "Non-sensitive but no security flags")
		}

		if result.Score < 0 {
			result.Score = 0
		}

		results = append(results, result)
	}

	return results
}

func sameSiteName(s http.SameSite) string {
	switch s {
	case http.SameSiteLaxMode:
		return "Lax"
	case http.SameSiteStrictMode:
		return "Strict"
	case http.SameSiteNoneMode:
		return "None"
	default:
		return ""
	}
}
