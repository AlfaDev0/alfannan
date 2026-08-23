package scanner

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

type CRLFResult struct {
	URL      string `json:"url"`
	Param    string `json:"param"`
	Payload  string `json:"payload"`
	Detected bool   `json:"detected"`
	Evidence string `json:"evidence,omitempty"`
	Type     string `json:"type"`
}

var crlfParams = []string{
	"url", "uri", "path", "page", "redirect", "return", "next",
	"redir", "location", "dest", "destination", "target", "file",
	"load", "image", "img", "src", "link", "view",
}

var crlfPayloads = []string{
	"%0d%0aX-Header:%20test",
	"%0d%0aLocation:%20http://evil.com",
	"%0aX-Header:%20test",
	"%0d%0a%0d%0a<script>alert(1)</script>",
	"%0d%0aSet-Cookie:%20test=crlf",
	"%0d%0aX-XSS-Protection:%200",
	"%0d%0aContent-Length:%200%0d%0a%0d%0a",
	"%0d%0aCache-Control:%20no-cache",
}

func DetectCRLF(target string, timeout int) []CRLFResult {
	var results []CRLFResult

	host := strings.TrimPrefix(strings.TrimPrefix(target, "https://"), "http://")
	hostOnly := strings.Split(host, "/")[0]
	path := strings.TrimPrefix(host, hostOnly)

	dialer := &net.Dialer{Timeout: time.Duration(timeout) * time.Second}
	conn, err := dialer.Dial("tcp", net.JoinHostPort(hostOnly, "443"))
	if err != nil {
		conn, err = dialer.Dial("tcp", net.JoinHostPort(hostOnly, "80"))
		if err != nil {
			return results
		}
	}
	defer conn.Close()

	for _, param := range crlfParams {
		for _, payload := range crlfPayloads {
			fullURL := fmt.Sprintf("%s?%s=%s", path, param, payload)
			if !strings.HasPrefix(fullURL, "/") {
				fullURL = "/" + fullURL
			}

			req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n",
				fullURL, hostOnly)

			conn.SetDeadline(time.Now().Add(time.Duration(timeout) * time.Second))
			_, err := conn.Write([]byte(req))
			if err != nil {
				continue
			}

			buf := make([]byte, 4096)
			n, err := conn.Read(buf)
			if err != nil {
				continue
			}
			resp := string(buf[:n])

			detected := false
			evidence := ""

			if strings.Contains(resp, "X-Header: test") {
				detected = true
				evidence = "CRLF injection: arbitrary header injected"
				if strings.Contains(resp, "Set-Cookie: test=crlf") {
					evidence += " | Cookie injection possible"
				}
			}

			if strings.Contains(resp, "<script>alert(1)</script>") {
				detected = true
				evidence = "CRLF injection: response body injection (XSS)"
			}

			if strings.Contains(resp, "Location: http://evil.com") {
				detected = true
				evidence = "CRLF injection: redirect header injection (open redirect)"
			}

			lines := strings.Split(resp, "\r\n")
			headerCount := 0
			for _, line := range lines {
				if line == "" {
					break
				}
				headerCount++
			}

			if !detected && headerCount > 20 {
				detected = true
				evidence = fmt.Sprintf("CRLF injection: unusual header count (%d headers)", headerCount)
			}

			if detected {
				typ := "headers"
				if strings.Contains(payload, "Set-Cookie") {
					typ = "cookie_injection"
				} else if strings.Contains(payload, "<script>") {
					typ = "response_splitting"
				} else if strings.Contains(payload, "Location") {
					typ = "redirect_injection"
				}

				results = append(results, CRLFResult{
					URL:      target,
					Param:    param,
					Payload:  payload,
					Detected: true,
					Evidence: evidence,
					Type:     typ,
				})
				break
			}
		}
		if len(results) > 0 {
			break
		}
	}

	client := &http.Client{Timeout: time.Duration(timeout) * time.Second}
	req, _ := http.NewRequest("GET", target, nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	if resp, err := client.Do(req); err == nil {
		for _, h := range resp.Header {
			for _, v := range h {
				if strings.Contains(v, "\n") || strings.Contains(v, "\r") {
					results = append(results, CRLFResult{
						URL:      target,
						Detected: true,
						Evidence: fmt.Sprintf("CRLF in response header value: %s: %s", h, v),
						Type:     "reflected",
					})
					break
				}
			}
		}
		resp.Body.Close()
	}

	return results
}
