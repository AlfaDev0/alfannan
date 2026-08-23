package scanner

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

type CacheDeceptionResult struct {
	URL       string `json:"url"`
	Extension string `json:"extension"`
	Detected  bool   `json:"detected"`
	Evidence  string `json:"evidence,omitempty"`
	CDN       string `json:"cdn,omitempty"`
}

var cacheDeceptionExts = []string{
	".css", ".js", ".jpg", ".png", ".gif", ".ico",
	".svg", ".woff", ".woff2", ".ttf", ".eot",
	".pdf", ".txt", ".html", ".htm", ".xml", ".json",
	".map", ".webp", ".avi", ".mp4", ".mp3",
}

var cacheCDNHeaders = []string{
	"CF-Cache-Status", "X-Cache", "Age", "CDN-Cache",
	"Cache-Control", "Pragma", "Expires",
}

func DetectCacheDeception(target string, timeout int) []CacheDeceptionResult {
	var results []CacheDeceptionResult
	client := &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	baseURL := strings.TrimSuffix(target, "/")

	baselineReq, _ := http.NewRequest("GET", baseURL+"/", nil)
	baselineReq.Header.Set("User-Agent", "Mozilla/5.0")
	baselineResp, err := client.Do(baselineReq)
	if err != nil {
		return results
	}
	baselineResp.Body.Close()

	var cdnName string
	for _, h := range cacheCDNHeaders {
		if v := baselineResp.Header.Get(h); v != "" {
			cdnName = fmt.Sprintf("%s=%s", h, v)
			break
		}
	}

	if !hasCachingHeaders(baselineResp) {
		return results
	}

	for _, ext := range cacheDeceptionExts {
		dt := fmt.Sprintf("%d", time.Now().UnixNano())
		testURL := fmt.Sprintf("%s/%s?cachebuster=%s", baseURL, strings.TrimPrefix(ext, "."), dt)

		req, _ := http.NewRequest("GET", testURL, nil)
		req.Header.Set("User-Agent", "Mozilla/5.0")

		resp, err := client.Do(req)
		if err != nil {
			continue
		}

		cached := false
		evidence := ""

		cc := resp.Header.Get("Cache-Control")
		if strings.Contains(cc, "public") || strings.Contains(cc, "max-age") {
			cached = true
			evidence = fmt.Sprintf("Cache-Control: %s on dynamic path with %s extension", cc, ext)
		}

		if age := resp.Header.Get("Age"); age != "" {
			cached = true
			if evidence != "" {
				evidence += " | "
			}
			evidence += fmt.Sprintf("Age header present: %ss (CDN cached response)", age)
		}

		if cf := resp.Header.Get("CF-Cache-Status"); cf != "" {
			cached = true
			if evidence != "" {
				evidence += " | "
			}
			evidence += fmt.Sprintf("Cloudflare cache status: %s", cf)
		}

		if xc := resp.Header.Get("X-Cache"); xc != "" {
			if strings.Contains(strings.ToLower(xc), "hit") || strings.Contains(xc, "HIT") {
				cached = true
				if evidence != "" {
					evidence += " | "
				}
				evidence += fmt.Sprintf("X-Cache: %s", xc)
			}
		}

		if resp.StatusCode == 200 && resp.ContentLength > 100 {
			if !cached {
				secondReq, _ := http.NewRequest("GET", testURL, nil)
				secondReq.Header.Set("User-Agent", "Mozilla/5.0")
				secondResp, _ := client.Do(secondReq)
				if secondResp != nil {
					secondResp.Body.Close()
					if secondResp.Header.Get("Age") != "" || secondResp.Header.Get("CF-Cache-Status") != "" {
						cached = true
						evidence = "Second request had caching headers (latent caching)"
					}
				}
			}
		}

		resp.Body.Close()

		if cached {
			results = append(results, CacheDeceptionResult{
				URL:       testURL,
				Extension: ext,
				Detected:  true,
				Evidence:  evidence,
				CDN:       cdnName,
			})
			break
		}
	}

	return results
}

func hasCachingHeaders(resp *http.Response) bool {
	for _, h := range cacheCDNHeaders {
		if resp.Header.Get(h) != "" {
			return true
		}
	}
	return false
}
