package scanner

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

type WebDAVResult struct {
	URL        string `json:"url"`
	Method     string `json:"method"`
	Status     int    `json:"status"`
	Detected   bool   `json:"detected"`
	Evidence   string `json:"evidence,omitempty"`
	AuthMethod string `json:"auth_method,omitempty"`
}

func DetectWebDAV(target string, timeout int) []WebDAVResult {
	var results []WebDAVResult
	client := &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	webdavMethods := []string{
		"PROPFIND", "PROPPATCH", "MKCOL", "MOVE", "COPY",
		"LOCK", "UNLOCK", "OPTIONS", "PUT", "DELETE",
	}

	baseURL := strings.TrimSuffix(target, "/")
	paths := []string{"/", "/webdav", "/dav", "/uploads", "/files", "/admin"}

	for _, path := range paths {
		for _, method := range webdavMethods {
			req, err := http.NewRequest(method, baseURL+path, nil)
			if err != nil {
				continue
			}
			req.Header.Set("User-Agent", "Mozilla/5.0")
			req.Header.Set("Depth", "0")

			resp, err := client.Do(req)
			if err != nil {
				continue
			}
			resp.Body.Close()

			evidence := fmt.Sprintf("%s %s returned %d", method, path, resp.StatusCode)

			if method == "OPTIONS" && resp.StatusCode == 200 {
				davHeader := resp.Header.Get("DAV")
				allowHeader := resp.Header.Get("Allow")
				if davHeader != "" || strings.Contains(allowHeader, "PROPFIND") {
					results = append(results, WebDAVResult{
						URL:      baseURL + path,
						Method:   "OPTIONS",
						Status:   resp.StatusCode,
						Detected: true,
						Evidence: fmt.Sprintf("WebDAV enabled: DAV=%s Allow=%s", davHeader, allowHeader),
					})
				}
			}

			if method == "PROPFIND" && (resp.StatusCode == 207 || resp.StatusCode == 200) {
				results = append(results, WebDAVResult{
					URL:      baseURL + path,
					Method:   "PROPFIND",
					Status:   resp.StatusCode,
					Detected: true,
					Evidence: evidence + " (Multi-Status - directory listing possible)",
				})
			}

			if method == "PUT" && (resp.StatusCode == 201 || resp.StatusCode == 204) {
				results = append(results, WebDAVResult{
					URL:      baseURL + path,
					Method:   "PUT",
					Status:   resp.StatusCode,
					Detected: true,
					Evidence: evidence + " (File upload may be possible)",
				})
			}

			if method == "DELETE" && (resp.StatusCode == 200 || resp.StatusCode == 202 || resp.StatusCode == 204) {
				results = append(results, WebDAVResult{
					URL:      baseURL + path,
					Method:   "DELETE",
					Status:   resp.StatusCode,
					Detected: true,
					Evidence: evidence + " (File deletion may be possible)",
				})
			}

			if method == "MKCOL" && resp.StatusCode == 201 {
				results = append(results, WebDAVResult{
					URL:      baseURL + path,
					Method:   "MKCOL",
					Status:   resp.StatusCode,
					Detected: true,
					Evidence: evidence + " (Directory creation may be possible)",
				})
			}

			if resp.StatusCode == 401 || resp.StatusCode == 403 {
				authHeader := resp.Header.Get("WWW-Authenticate")
				if strings.Contains(strings.ToLower(authHeader), "digest") ||
					strings.Contains(strings.ToLower(authHeader), "basic") ||
					strings.Contains(authHeader, "realm") {
					results = append(results, WebDAVResult{
						URL:        baseURL + path,
						Method:     method,
						Status:     resp.StatusCode,
						Detected:   true,
						Evidence:   evidence + " (Authenticated WebDAV)",
						AuthMethod: authHeader,
					})
				}
			}
		}
	}

	if len(results) == 0 {
		req, _ := http.NewRequest("OPTIONS", baseURL, nil)
		req.Header.Set("User-Agent", "Mozilla/5.0")
		if resp, err := client.Do(req); err == nil {
			resp.Body.Close()
			allow := resp.Header.Get("Allow")
			if strings.Contains(allow, "PROPFIND") || strings.Contains(allow, "MKCOL") {
				results = append(results, WebDAVResult{
					URL:      target,
					Method:   "OPTIONS",
					Status:   resp.StatusCode,
					Detected: true,
					Evidence: fmt.Sprintf("WebDAV methods in Allow header: %s", allow),
				})
			}
		}
	}

	return results
}
