package scanner

import (
	"net/http"
	"strings"
	"time"
)

type CSPResult struct {
	URL              string   `json:"url"`
	Policy           string   `json:"policy,omitempty"`
	HasCSP           bool     `json:"has_csp"`
	UnsafeInline     bool     `json:"unsafe_inline"`
	UnsafeEval       bool     `json:"unsafe_eval"`
	WildcardSources  bool     `json:"wildcard_sources"`
	MissingDirectives []string `json:"missing_directives,omitempty"`
	Score            int      `json:"score"`
	Grade            string   `json:"grade"`
	Details          []string `json:"details,omitempty"`
}

var cspDirectives = []string{
	"default-src", "script-src", "style-src", "img-src",
	"connect-src", "font-src", "object-src", "media-src",
	"frame-src", "frame-ancestors", "form-action",
	"base-uri", "manifest-src", "worker-src",
}

var criticalDirectives = []string{
	"script-src", "default-src", "object-src", "frame-ancestors", "base-uri",
}

func EvaluateCSP(target string, timeout int) *CSPResult {
	client := &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, _ := http.NewRequest("GET", target, nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")

	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	cspHeader := resp.Header.Get("Content-Security-Policy")
	if cspHeader == "" {
		cspHeader = resp.Header.Get("X-Content-Security-Policy")
	}
	if cspHeader == "" {
		cspHeader = resp.Header.Get("X-WebKit-CSP")
	}

	if cspHeader == "" {
		// Check meta tag as fallback
		body := make([]byte, 8192)
		n, _ := resp.Body.Read(body)
		bodyStr := strings.ToLower(string(body[:n]))
		if idx := strings.Index(bodyStr, "<meta http-equiv=\"content-security-policy\""); idx >= 0 {
			end := strings.Index(bodyStr[idx:], ">")
			if end > 0 {
				meta := bodyStr[idx : idx+end]
				if c := strings.Index(meta, "content=\""); c >= 0 {
					cspHeader = meta[c+9:]
					cspHeader = strings.TrimSuffix(cspHeader, "\"")
				}
			}
		}
	}

	result := &CSPResult{
		URL:    target,
		HasCSP: cspHeader != "",
		Policy: cspHeader,
		Score:  0,
	}

	if !result.HasCSP {
		result.Score = 0
		result.Grade = "F"
		result.Details = append(result.Details, "No Content-Security-Policy header found")
		result.MissingDirectives = criticalDirectives
		return result
	}

	result.Score = 100
	var details []string
	presentDirectives := make(map[string]bool)

	parts := strings.Split(cspHeader, ";")
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		directive := strings.Fields(part)
		if len(directive) == 0 {
			continue
		}
		dirName := directive[0]
		presentDirectives[dirName] = true

		if dirName == "default-src" || dirName == "script-src" {
			for _, src := range directive[1:] {
				if src == "'unsafe-inline'" {
					result.UnsafeInline = true
					details = append(details, "unsafe-inline in "+dirName)
					result.Score -= 15
				}
				if src == "'unsafe-eval'" {
					result.UnsafeEval = true
					details = append(details, "unsafe-eval in "+dirName)
					result.Score -= 10
				}
				if src == "*" || strings.HasPrefix(src, "http://*") || strings.HasPrefix(src, "https://*") {
					result.WildcardSources = true
					details = append(details, "Wildcard source in "+dirName)
					result.Score -= 10
				}
			}
		}

		if dirName == "object-src" {
			for _, src := range directive[1:] {
				if src == "'none'" {
				} else {
					details = append(details, "object-src should be 'none'")
					result.Score -= 5
				}
			}
		}

		if dirName == "frame-ancestors" {
			for _, src := range directive[1:] {
				if src == "'none'" {
				} else if src == "*" {
					details = append(details, "frame-ancestors allows all origins (clickjacking)")
					result.Score -= 10
				}
			}
		}
	}

	for _, critical := range criticalDirectives {
		if !presentDirectives[critical] {
			result.MissingDirectives = append(result.MissingDirectives, critical)
			details = append(details, "Missing directive: "+critical)
			if critical == "script-src" {
				result.Score -= 20
			} else if critical == "base-uri" {
				result.Score -= 10
			} else if critical == "frame-ancestors" {
				result.Score -= 10
			} else {
				result.Score -= 5
			}
		}
	}

	if result.Score < 0 {
		result.Score = 0
	}

	result.Grade = "A"
	if result.Score < 20 {
		result.Grade = "F"
	} else if result.Score < 40 {
		result.Grade = "D"
	} else if result.Score < 60 {
		result.Grade = "C"
	} else if result.Score < 80 {
		result.Grade = "B"
	}

	result.Details = details
	return result
}
