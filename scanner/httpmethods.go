package scanner

import (
	"fmt"
	"net/http"
	"time"
)

type HTTPMethodResult struct {
	URL      string `json:"url"`
	Method   string `json:"method"`
	Status   int    `json:"status"`
	Allowed  bool   `json:"allowed"`
	Dangerous bool  `json:"dangerous"`
	Details  string `json:"details,omitempty"`
}

var httpMethods = []string{
	"OPTIONS", "TRACE", "PUT", "DELETE", "PATCH",
	"CONNECT", "PROPFIND", "MOVE", "COPY", "MKCOL",
	"LOCK", "UNLOCK", "HEAD", "INVENT",
}

var dangerousMethods = map[string]bool{
	"PUT": true, "DELETE": true, "CONNECT": true,
	"PROPFIND": true, "MOVE": true, "COPY": true,
	"MKCOL": true, "TRACE": true, "INVENT": true,
}

func TestHTTPMethods(target string, timeout int) []HTTPMethodResult {
	var results []HTTPMethodResult
	client := &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	for _, method := range httpMethods {
		req, err := http.NewRequest(method, target, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "Mozilla/5.0")

		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		resp.Body.Close()

		allowed := resp.StatusCode != 405 && resp.StatusCode != 501 && resp.StatusCode != 400
		dangerous := dangerousMethods[method]

		if method == "OPTIONS" && allowed {
			if allow := resp.Header.Get("Allow"); allow != "" {
				results = append(results, HTTPMethodResult{
					URL:    target,
					Method: "OPTIONS",
					Status: resp.StatusCode,
					Allowed: true,
					Details: allow,
				})
			}
			continue
		}

		if allowed {
			det := ""
			if dangerous {
				det = fmt.Sprintf("Dangerous method %s returned %d", method, resp.StatusCode)
				if method == "TRACE" {
					det = "TRACE method enabled - Cross-Site Tracing (XST) possible"
				}
				if method == "PUT" {
					det = "PUT method allowed - file upload possible"
				}
				if method == "DELETE" {
					det = "DELETE method allowed - file deletion possible"
				}
			}

			results = append(results, HTTPMethodResult{
				URL:       target,
				Method:    method,
				Status:    resp.StatusCode,
				Allowed:   true,
				Dangerous: dangerous,
				Details:   det,
			})
		}
	}

	foundMethods := make(map[string]bool)
	for _, r := range results {
		foundMethods[r.Method] = true
	}

	if !foundMethods["OPTIONS"] {
		req, _ := http.NewRequest("OPTIONS", target, nil)
		req.Header.Set("User-Agent", "Mozilla/5.0")
		if resp, err := client.Do(req); err == nil {
			if allow := resp.Header.Get("Allow"); allow != "" {
				results = append(results, HTTPMethodResult{
					URL:     target,
					Method:  "OPTIONS",
					Status:  resp.StatusCode,
					Allowed: true,
					Details: allow,
				})
			}
			resp.Body.Close()
		}
	}

	return results
}
