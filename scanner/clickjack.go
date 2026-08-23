package scanner

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

type ClickjackResult struct {
	URL           string `json:"url"`
	XFrameOptions string `json:"x_frame_options,omitempty"`
	CSPFrame      string `json:"csp_frame,omitempty"`
	Vulnerable    bool   `json:"vulnerable"`
	Evidence      string `json:"evidence,omitempty"`
}

func DetectClickjacking(target string, timeout int) []ClickjackResult {
	var results []ClickjackResult
	client := &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	pages := []string{
		target,
		target + "/login",
		target + "/admin",
		strings.TrimSuffix(target, "/") + "/dashboard",
		strings.TrimSuffix(target, "/") + "/account",
		strings.TrimSuffix(target, "/") + "/settings",
	}

	seen := make(map[string]bool)

	for _, page := range pages {
		if seen[page] {
			continue
		}
		seen[page] = true

		req, _ := http.NewRequest("GET", page, nil)
		req.Header.Set("User-Agent", "Mozilla/5.0")

		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		resp.Body.Close()

		xfo := resp.Header.Get("X-Frame-Options")
		csp := resp.Header.Get("Content-Security-Policy")

		vulnerable := true
		evidence := ""

		if xfo != "" {
			xfoVal := strings.ToLower(xfo)
			if xfoVal == "deny" || xfoVal == "sameorigin" {
				vulnerable = false
				evidence = fmt.Sprintf("X-Frame-Options: %s", xfo)
			} else if strings.HasPrefix(xfoVal, "allow-from") {
				vulnerable = false
				evidence = fmt.Sprintf("X-Frame-Options: %s (limited protection)", xfo)
			}
		}

		if csp != "" {
			if strings.Contains(csp, "frame-ancestors") {
				if strings.Contains(csp, "'none'") || strings.Contains(csp, "'self'") {
					vulnerable = false
					if evidence != "" {
						evidence += " | "
					}
					evidence += fmt.Sprintf("CSP frame-ancestors: %s", extractFrameAncestors(csp))
				}
				if xfo == "" {
					vulnerable = false
					if evidence != "" {
						evidence += " | "
					}
					evidence += fmt.Sprintf("Protected by CSP frame-ancestors: %s", extractFrameAncestors(csp))
				}
			}
		}

		if xfo == "" && csp == "" {
			evidence = "No X-Frame-Options or CSP frame-ancestors header"
		} else if vulnerable && evidence == "" {
			evidence = "X-Frame-Options present but not deny/sameorigin"
		}

		if vulnerable {
			results = append(results, ClickjackResult{
				URL:           page,
				XFrameOptions: xfo,
				CSPFrame:      extractFrameAncestors(csp),
				Vulnerable:    true,
				Evidence:      evidence,
			})
		}
	}

	return results
}

func extractFrameAncestors(csp string) string {
	if csp == "" {
		return ""
	}
	parts := strings.Split(csp, ";")
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(strings.ToLower(part), "frame-ancestors") {
			return strings.TrimSpace(strings.TrimPrefix(part, "frame-ancestors"))
		}
	}
	return ""
}
