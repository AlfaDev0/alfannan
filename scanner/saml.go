package scanner

import (
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

type SAMLResult struct {
	URL       string `json:"url"`
	Param     string `json:"param"`
	Payload   string `json:"payload,omitempty"`
	Detected  bool   `json:"detected"`
	Evidence  string `json:"evidence,omitempty"`
}

var samlEndpoints = []string{
	"/Shibboleth.sso",
	"/Shibboleth.sso/SAML2/POST",
	"/Shibboleth.sso/SAML2/Redirect",
	"/saml",
	"/saml/login",
	"/saml/logout",
	"/saml/acs",
	"/saml/metadata",
	"/saml/SSO",
	"/saml/SingleSignOn",
	"/auth/saml",
	"/auth/saml/callback",
	"/adfs/services/trust/2005/usernamemixed",
	"/adfs/ls",
	"/simplesaml/",
	"/simplesamlphp/",
	"/simplesaml/module.php/saml/sp/saml2-acs.php",
}

var samlPatterns = []*regexp.Regexp{
	regexp.MustCompile(`<saml:Assertion`),
	regexp.MustCompile(`<saml2:Assertion`),
	regexp.MustCompile(`<samlp:Response`),
	regexp.MustCompile(`<SAMLAssertion`),
	regexp.MustCompile(`xmlns="urn:oasis:names:tc:SAML:`),
	regexp.MustCompile(`<ds:Signature`),
	regexp.MustCompile(`SAMLRequest=`),
	regexp.MustCompile(`SAMLResponse=`),
	regexp.MustCompile(`RelayState=`),
}

var samlInjectionPayloads = []string{
	`<saml:Assertion><saml:Subject><saml:NameIdentifier>admin@target.com</saml:NameIdentifier></saml:Subject></saml:Assertion>`,
	`<samlp:Response><saml:Assertion><saml:Subject><saml:NameIdentifier>admin</saml:NameIdentifier></saml:Subject></saml:Assertion></samlp:Response>`,
}

func DetectSAML(target string, timeout int) []SAMLResult {
	var results []SAMLResult
	client := &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	baseURL := strings.TrimSuffix(target, "/")

	initReq, _ := http.NewRequest("GET", target, nil)
	initReq.Header.Set("User-Agent", "Mozilla/5.0")
	initResp, err := client.Do(initReq)
	if err != nil {
		return results
	}
	initBody, _ := io.ReadAll(initResp.Body)
	initResp.Body.Close()
	initStr := string(initBody)

	for _, pattern := range samlPatterns {
		if pattern.MatchString(initStr) {
			results = append(results, SAMLResult{
				URL:      target,
				Detected: true,
				Evidence: fmt.Sprintf("SAML pattern found in initial response: %s", pattern.String()),
			})
		}
	}

	for _, endpoint := range samlEndpoints {
		testURL := baseURL + endpoint
		req, _ := http.NewRequest("GET", testURL, nil)
		req.Header.Set("User-Agent", "Mozilla/5.0")

		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		bodyStr := string(body)

		if resp.StatusCode == 200 {
			for _, pattern := range samlPatterns {
				if pattern.MatchString(bodyStr) {
					results = append(results, SAMLResult{
						URL:      testURL,
						Detected: true,
						Evidence: fmt.Sprintf("SAML endpoint: %s (%s)", endpoint, pattern.String()),
					})
					break
				}
			}
		}

		if resp.StatusCode == 302 || resp.StatusCode == 301 {
			loc := resp.Header.Get("Location")
			if strings.Contains(loc, "SAML") || strings.Contains(loc, "saml") || strings.Contains(loc, "shibboleth") {
				results = append(results, SAMLResult{
					URL:      testURL,
					Detected: true,
					Evidence: fmt.Sprintf("SAML redirect at %s -> %s", endpoint, loc),
				})
			}
		}
	}

	if len(results) > 0 {
		for _, payload := range samlInjectionPayloads {
			for _, endpoint := range samlEndpoints {
				postURL := baseURL + endpoint
				req, _ := http.NewRequest("POST", postURL, strings.NewReader(payload))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.Header.Set("User-Agent", "Mozilla/5.0")

				resp, err := client.Do(req)
				if err != nil {
					continue
				}
				body, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				bodyStr := string(body)

				if resp.StatusCode == 200 {
					if strings.Contains(bodyStr, "Invalid") || strings.Contains(bodyStr, "error") ||
						strings.Contains(bodyStr, "Exception") || strings.Contains(bodyStr, "signature") {
						results = append(results, SAMLResult{
							URL:      postURL,
							Param:    "SAMLResponse",
							Detected: true,
							Evidence: "SAML assertion processed (error suggests signature validation attempted)",
						})
					}
				}
			}
		}
	}

	return results
}
