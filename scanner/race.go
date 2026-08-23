package scanner

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

type RaceResult struct {
	URL         string `json:"url"`
	Endpoint    string `json:"endpoint"`
	Concurrency int    `json:"concurrency"`
	Detected    bool   `json:"detected"`
	Evidence    string `json:"evidence,omitempty"`
	StatusDiffs int    `json:"status_diffs"`
}

var raceEndpoints = []string{
	"/login", "/register", "/reset-password", "/forgot-password",
	"/change-password", "/api/login", "/api/register",
	"/transfer", "/payment", "/checkout", "/order",
	"/coupon", "/redeem", "/voucher", "/promo",
	"/api/transfer", "/api/payment", "/api/order",
	"/admin/create", "/admin/delete", "/admin/update",
}

func TestRaceCondition(target string, timeout int) []RaceResult {
	var results []RaceResult
	client := &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	concurrencyLevels := []int{5, 10, 20, 50}

	for _, endpoint := range raceEndpoints {
		testURL := fmt.Sprintf("%s%s", strings.TrimRight(target, "/"), endpoint)

		baselineReq, _ := http.NewRequest("GET", testURL, nil)
		baselineReq.Header.Set("User-Agent", "Mozilla/5.0")
		baselineResp, err := client.Do(baselineReq)
		if err != nil {
			continue
		}
		baselineStatus := baselineResp.StatusCode
		baselineBody, _ := io.ReadAll(baselineResp.Body)
		baselineLen := len(baselineBody)
		baselineResp.Body.Close()

		if baselineStatus != 200 {
			continue
		}

		for _, concurrency := range concurrencyLevels {
			statusCounts := make(map[int]int)
			bodyLenSum := 0
			bodyLenCount := 0
			var mu sync.Mutex
			var wg sync.WaitGroup

			for i := 0; i < concurrency; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					req, _ := http.NewRequest("GET", testURL, nil)
					req.Header.Set("User-Agent", "Mozilla/5.0")

					resp, err := client.Do(req)
					if err != nil {
						return
					}
					defer resp.Body.Close()

					body, _ := io.ReadAll(resp.Body)

					mu.Lock()
					statusCounts[resp.StatusCode]++
					bodyLenSum += len(body)
					bodyLenCount++
					mu.Unlock()
				}()
			}
			wg.Wait()

			if bodyLenCount == 0 {
				continue
			}

			avgBodyLen := bodyLenSum / bodyLenCount
			statusDiffs := len(statusCounts) - 1

			detected := false
			evidence := ""

			if statusDiffs > 0 {
				detected = true
				evidence = fmt.Sprintf("Race condition: %d different status codes during %d concurrent requests",
					statusDiffs, concurrency)
			}

			if avgBodyLen != baselineLen && baselineLen > 0 {
				diff := avgBodyLen - baselineLen
				if diff < 0 {
					diff = -diff
				}
				if diff > 100 && diff > baselineLen/10 {
					detected = true
					if evidence != "" {
						evidence += fmt.Sprintf(" | Response body size variation: %d vs %d avg", baselineLen, avgBodyLen)
					} else {
						evidence = fmt.Sprintf("Response size variation: %d vs %d avg (concurrency: %d)",
							baselineLen, avgBodyLen, concurrency)
					}
				}
			}

			if detected {
				results = append(results, RaceResult{
					URL:         target,
					Endpoint:    endpoint,
					Concurrency: concurrency,
					Detected:    true,
					Evidence:   evidence,
					StatusDiffs: statusDiffs,
				})
				break
			}
		}
	}

	return results
}
