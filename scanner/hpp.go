package scanner

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"alfannan/core"
)

type HPPResult struct {
	URL      string `json:"url"`
	Param    string `json:"param"`
	Payload  string `json:"payload"`
	Detected bool   `json:"detected"`
	Evidence string `json:"evidence,omitempty"`
	Type     string `json:"type"`
}

var hppParams = []string{
	"id", "page", "action", "mode", "view", "sort", "order",
	"filter", "search", "q", "cat", "type", "user", "debug",
	"lang", "admin", "test", "token", "session", "limit", "offset",
}

func DetectHPP(target string, timeout int, auth core.AuthContext) []HPPResult {
	var results []HPPResult
	client := &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	baselineReq, err := http.NewRequest("GET", target, nil)
	if err != nil {
		return results
	}
	baselineReq.Header.Set("User-Agent", "Mozilla/5.0")
	core.ApplyAuthContext(baselineReq, auth)
	baselineResp, err := client.Do(baselineReq)
	if err != nil {
		return results
	}
	defer baselineResp.Body.Close()
	baselineBody, err := io.ReadAll(baselineResp.Body)
	if err != nil {
		return results
	}
	baselineLen := len(baselineBody)

	for _, param := range hppParams {
		pollutedURL := fmt.Sprintf("%s?%s=1&%s=2&%s=3", target, param, param, param)
		req, err := http.NewRequest("GET", pollutedURL, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "Mozilla/5.0")
		core.ApplyAuthContext(req, auth)

		resp, err := client.Do(req)
		if err != nil || resp == nil || resp.Body == nil {
			if resp != nil && resp.Body != nil {
				resp.Body.Close()
			}
			continue
		}

		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			continue
		}
		bodyStr := string(body)

		detected := false
		evidence := ""
		hppType := ""

		serverSide := []string{
			"1, 2, 3", "1,2,3", "123", "1&2&3",
			"1%2C%202%2C%203", "1%2C2%2C3",
		}
		for _, s := range serverSide {
			if strings.Contains(bodyStr, s) {
				detected = true
				hppType = "concatenation"
				evidence = fmt.Sprintf("Multiple %s params concatenated: %s", param, s)
				break
			}
		}

		if !detected && len(body) > 0 && baselineLen > 0 {
			firstURL := fmt.Sprintf("%s?%s=1", target, param)
			firstReq, err := http.NewRequest("GET", firstURL, nil)
			if err == nil {
				firstReq.Header.Set("User-Agent", "Mozilla/5.0")
				core.ApplyAuthContext(firstReq, auth)
				firstResp, err := client.Do(firstReq)
				if err == nil && firstResp != nil && firstResp.Body != nil {
					firstBody, _ := io.ReadAll(firstResp.Body)
					firstResp.Body.Close()
					if len(body) != len(firstBody) && len(body) != baselineLen {
						detected = true
						hppType = "behavior_change"
						evidence = fmt.Sprintf("Response differs with duplicate %s params (len: %d vs %d)", param, len(body), len(firstBody))
					}
				}
			}
		}

		if resp.StatusCode != baselineResp.StatusCode {
			detected = true
			if hppType == "" {
				hppType = "status_change"
			}
			evidence = fmt.Sprintf("Status code changed from %d to %d with duplicate %s params", baselineResp.StatusCode, resp.StatusCode, param)
		}

		if detected {
			results = append(results, HPPResult{
				URL:      target,
				Param:    param,
				Payload:  fmt.Sprintf("%s=1&%s=2&%s=3", param, param, param),
				Detected: true,
				Evidence: evidence,
				Type:     hppType,
			})
		}
	}

	return results
}
