package scanner

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

type CSRFResult struct {
	URL         string `json:"url"`
	Method      string `json:"method"`
	HasToken    bool   `json:"has_token"`
	TokenName   string `json:"token_name,omitempty"`
	Vulnerable  bool   `json:"vulnerable"`
	Evidence    string `json:"evidence,omitempty"`
	SameSite    string `json:"samesite,omitempty"`
}

var csrfFormPatterns = []string{
	`<form`,
	`<input type="hidden"`,
	`csrf`,
	`_token`,
	`csrf_token`,
	`csrfmiddleware`,
	`authenticity_token`,
	`__RequestVerificationToken`,
	`xsrf`,
	`xsrf-token`,
	`csrf-token`,
	`X-CSRF`,
	`X-XSRF`,
}

func DetectCSRF(target string, timeout int) []CSRFResult {
	var results []CSRFResult
	client := &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	stateChanges := []string{
		"/login", "/logout", "/register", "/change-password", "/password",
		"/profile", "/settings", "/account", "/user", "/users",
		"/delete", "/create", "/update", "/edit", "/save",
		"/transfer", "/payment", "/pay", "/checkout", "/order",
		"/api/login", "/api/logout", "/api/user", "/api/change-password",
		"/admin", "/admin/users", "/admin/delete", "/admin/create",
	}

	req, err := http.NewRequest("GET", target, nil)
	if err != nil {
		return results
	}
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := client.Do(req)
	if err != nil {
		return results
	}
	defer resp.Body.Close()

	body := make([]byte, 32768)
	n, _ := resp.Body.Read(body)
	bodyStr := string(body[:n])
	bodyLower := strings.ToLower(bodyStr)

	var mainPageForms []string
	for _, pattern := range csrfFormPatterns {
		if strings.Contains(bodyLower, pattern) {
			mainPageForms = append(mainPageForms, pattern)
		}
	}

	sameSite := "None"
	for _, c := range resp.Cookies() {
		if strings.Contains(strings.ToLower(c.Raw), "samesite=strict") {
			sameSite = "Strict"
		} else if strings.Contains(strings.ToLower(c.Raw), "samesite=lax") {
			if sameSite != "Strict" {
				sameSite = "Lax"
			}
		}
	}

	hasAntiCSRF := false
	tokenName := ""

	for _, form := range mainPageForms {
		if form != "<form" && form != "<input type=\"hidden\"" {
			hasAntiCSRF = true
			tokenName = form
			break
		}
	}

	if hasAntiCSRF && tokenName == "" {
		hasAntiCSRF = false
		for _, p := range []string{"csrf", "_token", "xsrf", "authenticity_token", "__RequestVerificationToken"} {
			if strings.Contains(bodyLower, p) {
				hasAntiCSRF = true
				tokenName = p
				break
			}
		}
	}

	results = append(results, CSRFResult{
		URL:        target,
		Method:     "GET",
		HasToken:   hasAntiCSRF,
		TokenName:  tokenName,
		SameSite:   sameSite,
		Vulnerable: !hasAntiCSRF && sameSite == "None",
		Evidence: fmt.Sprintf("Forms: %d, Anti-CSRF: %v, SameSite: %s",
			strings.Count(bodyLower, "<form"), hasAntiCSRF, sameSite),
	})

	if hasAntiCSRF {
		results[0].Vulnerable = false
	}

	for _, endpoint := range stateChanges {
		testURL := fmt.Sprintf("%s%s", strings.TrimRight(target, "/"), endpoint)

		req, _ := http.NewRequest("GET", testURL, nil)
		req.Header.Set("User-Agent", "Mozilla/5.0")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		defer resp.Body.Close()

		body := make([]byte, 8192)
		n, _ := resp.Body.Read(body)
		bodyStr := strings.ToLower(string(body[:n]))

		if !strings.Contains(bodyStr, "<form") && !strings.Contains(bodyStr, "password") {
			continue
		}

		endpointHasToken := false

		for _, p := range []string{"csrf", "_token", "xsrf", "authenticity_token", "__RequestVerificationToken"} {
			if strings.Contains(bodyStr, p) {
				endpointHasToken = true
				break
			}
		}

		if !endpointHasToken && strings.Contains(bodyStr, "<form") {
			results = append(results, CSRFResult{
				URL:        testURL,
				Method:     "GET",
				HasToken:   false,
				Vulnerable: true,
				SameSite:   sameSite,
				Evidence:   fmt.Sprintf("State-changing form at %s without CSRF token", endpoint),
			})
		}
	}

	return results
}
