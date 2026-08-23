package scanner

import (
	"io"
	"net/http"
	"strings"
	"time"
)

type CrossDomainResult struct {
	URL         string `json:"url"`
	Domain      string `json:"domain"`
	Type        string `json:"type"`
	Permissive  bool   `json:"permissive"`
	Content     string `json:"content,omitempty"`
	Evidence    string `json:"evidence,omitempty"`
}

var crossDomainPaths = []string{
	"/crossdomain.xml",
	"/clientaccesspolicy.xml",
	"/.well-known/assetlinks.json",
	"/apple-app-site-association",
}

func DetectCrossDomainPolicies(target string, timeout int) []CrossDomainResult {
	var results []CrossDomainResult
	client := &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	baseURL := strings.TrimSuffix(target, "/")

	for _, path := range crossDomainPaths {
		testURL := baseURL + path
		req, _ := http.NewRequest("GET", testURL, nil)
		req.Header.Set("User-Agent", "Mozilla/5.0")

		resp, err := client.Do(req)
		if err != nil {
			continue
		}

		if resp.StatusCode != 200 {
			resp.Body.Close()
			continue
		}

		bodyBytes, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		bodyStr := string(bodyBytes)

		if len(bodyStr) == 0 {
			continue
		}

		permissive := false
		evidence := ""
		content := bodyStr
		if len(content) > 200 {
			content = content[:200] + "..."
		}

		switch path {
		case "/crossdomain.xml":
			if strings.Contains(bodyStr, "allow-http-request-headers-from") {
				if strings.Contains(bodyStr, "domain=\"*\"") {
					permissive = true
					evidence = "Flash crossdomain.xml allows all domains (*)"
				} else if strings.Contains(bodyStr, "allow-http-request-headers-from") &&
					!strings.Contains(bodyStr, "secure=\"true\"") {
					permissive = true
					evidence = "Flash crossdomain.xml: HTTPS access not required"
				}
			}
			if !permissive && strings.Contains(bodyStr, "<cross-domain-policy>") {
				evidence = "Flash crossdomain.xml exists"
			}

		case "/clientaccesspolicy.xml":
			if strings.Contains(bodyStr, "domain=\"*\"") {
				permissive = true
				evidence = "Silverlight clientaccesspolicy.xml allows all domains (*)"
			} else if strings.Contains(bodyStr, "allow-from") {
				evidence = "Silverlight clientaccesspolicy.xml exists"
			}

		case "/.well-known/assetlinks.json":
			if strings.Contains(bodyStr, "sha256_cert_fingerprints") {
				if strings.Contains(bodyStr, "*") {
					permissive = true
					evidence = "Android assetlinks.json contains wildcard fingerprint"
				} else {
					evidence = "Android assetlinks.json exists with specific fingerprints"
				}
			}

		case "/apple-app-site-association":
			if strings.Contains(bodyStr, "applinks") || strings.Contains(bodyStr, "webcredentials") {
				evidence = "Apple App Site Association exists for deep linking"
			}
		}

		results = append(results, CrossDomainResult{
			URL:        testURL,
			Domain:     baseURL,
			Type:       path,
			Permissive: permissive,
			Content:    content,
			Evidence:   evidence,
		})
	}

	return results
}
