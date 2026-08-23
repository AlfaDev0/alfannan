package scanner

import (
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

type IDORResult struct {
	URL       string `json:"url"`
	Param     string `json:"param"`
	OriginalID string `json:"original_id"`
	TestID    string `json:"test_id"`
	Detected  bool   `json:"detected"`
	Evidence  string `json:"evidence,omitempty"`
}

var idorPatterns = []*regexp.Regexp{
	regexp.MustCompile(`/(\d+)(?:/|$|\?)`),
	regexp.MustCompile(`[?&]id=(\d+)`),
	regexp.MustCompile(`[?&]user_id=(\d+)`),
	regexp.MustCompile(`[?&]uid=(\d+)`),
	regexp.MustCompile(`[?&]account=(\d+)`),
	regexp.MustCompile(`[?&]order=(\d+)`),
	regexp.MustCompile(`[?&]invoice=(\d+)`),
	regexp.MustCompile(`[?&]profile=(\d+)`),
	regexp.MustCompile(`[?&]customer=(\d+)`),
	regexp.MustCompile(`[?&]transaction=(\d+)`),
	regexp.MustCompile(`[?&]payment=(\d+)`),
}

func DetectIDOR(target string, timeout int) []IDORResult {
	var results []IDORResult
	client := &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	// Initial request to get baseline
	initReq, _ := http.NewRequest("GET", target, nil)
	initReq.Header.Set("User-Agent", "Mozilla/5.0")
	initResp, err := client.Do(initReq)
	if err != nil {
		return results
	}
	initBody, _ := io.ReadAll(initResp.Body)
	initResp.Body.Close()
	initStr := string(initBody)
	initLen := len(initStr)
	// Find IDs in the response
	idValues := make(map[string][]string)
	for _, pattern := range idorPatterns {
		matches := pattern.FindAllStringSubmatch(target, -1)
		for _, m := range matches {
			if len(m) > 1 {
				paramName := strings.TrimSuffix(strings.TrimPrefix(m[0], target), m[1])
				idValues[paramName] = append(idValues[paramName], m[1])
			}
		}
		bodyMatches := pattern.FindAllStringSubmatch(initStr, -1)
		for _, m := range bodyMatches {
			if len(m) > 1 {
				idValues["body"] = append(idValues["body"], m[1])
			}
		}
	}

	if len(idValues) == 0 {
		return results
	}

	for paramName, ids := range idValues {
		if len(ids) == 0 {
			continue
		}
		originalID := ids[0]

		testIDs := []string{
			"1", "2", "100", "1000", "9999",
			"admin", "administrator",
			"00000000-0000-0000-0000-000000000000",
			"../../etc/passwd",
		}

		for _, testID := range testIDs {
			if testID == originalID && paramName != "body" {
				continue
			}

			testURL := target
			if paramName == "body" {
				testURL = strings.Replace(testURL, originalID, testID, 1)
			} else {
				testURL = strings.Replace(target, originalID, testID, 1)
			}

			req, _ := http.NewRequest("GET", testURL, nil)
			req.Header.Set("User-Agent", "Mozilla/5.0")
			req.Header.Set("Cookie", "auth=test")

			resp, err := client.Do(req)
			if err != nil {
				continue
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			bodyStr := string(body)

			if resp.StatusCode == 200 && !strings.Contains(bodyStr, "not found") &&
				!strings.Contains(bodyStr, "access denied") && !strings.Contains(bodyStr, "forbidden") &&
				!strings.Contains(bodyStr, "unauthorized") && !strings.Contains(bodyStr, "404") &&
				!strings.Contains(bodyStr, "error") {
				if len(body) > initLen-100 || paramName == "body" {
					results = append(results, IDORResult{
						URL:        target,
						Param:      paramName,
						OriginalID: originalID,
						TestID:     testID,
						Detected:   true,
						Evidence:   fmt.Sprintf("ID %s returned 200 with content-length %d", testID, len(body)),
					})
					break
				}
			}

			if resp.StatusCode != initResp.StatusCode && resp.StatusCode != 403 &&
				resp.StatusCode != 401 && resp.StatusCode != 302 && resp.StatusCode != 404 {
				results = append(results, IDORResult{
					URL:        target,
					Param:      paramName,
					OriginalID: originalID,
					TestID:     testID,
					Detected:   true,
					Evidence:   fmt.Sprintf("ID %s returned status %d (original: %d)", testID, resp.StatusCode, initResp.StatusCode),
				})
				break
			}
		}
	}

	return results
}
