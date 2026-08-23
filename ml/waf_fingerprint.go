package ml

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

type WAFDetector struct {
	Client *http.Client
}

func NewWAFDetector() *WAFDetector {
	return &WAFDetector{
		Client: &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				MaxIdleConns:    10,
				IdleConnTimeout: 30 * time.Second,
			},
		},
	}
}

func (wd *WAFDetector) Detect(target string) []WAFingerprint {
	var fingerprints []WAFingerprint

	fingerprintMethods := []func(string) *WAFingerprint{
		wd.checkHeaders,
		wd.checkResponseCodes,
		wd.checkDropAttack,
		wd.checkBlockPage,
	}

	for _, method := range fingerprintMethods {
		if fp := method(target); fp != nil {
			fingerprints = append(fingerprints, *fp)
		}
	}

	return fingerprints
}

func (wd *WAFDetector) checkHeaders(target string) *WAFingerprint {
	req, _ := http.NewRequest("GET", target, nil)
	resp, err := wd.Client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	headerChecks := []struct {
		header   string
		pattern  string
		wafName  string
		provider string
	}{
		{"Server", "cloudflare", "Cloudflare", "Cloudflare"},
		{"Server", "AkamaiGHost", "Akamai", "Akamai"},
		{"Server", "BigIP", "F5 BIG-IP ASM", "F5"},
		{"Server", "ModSecurity", "ModSecurity", "OWASP"},
		{"Server", "Sucuri", "Sucuri", "Sucuri"},
		{"Server", "Barracuda", "Barracuda", "Barracuda"},
		{"Server", "FortiWeb", "FortiWeb", "Fortinet"},
		{"Server", "LiteSpeed", "LiteSpeed WAF", "LiteSpeed"},
		{"CF-RAY", "", "Cloudflare", "Cloudflare"},
		{"X-Sucuri-ID", "", "Sucuri", "Sucuri"},
		{"X-WAF-Result", "", "F5 BIG-IP ASM", "F5"},
		{"X-Fortinet-WAF", "", "FortiWeb", "Fortinet"},
		{"X-CDN", "Imperva", "Imperva Incapsula", "Imperva"},
		{"X-Barracuda-WAF", "", "Barracuda", "Barracuda"},
		{"X-Wordfence", "", "Wordfence", "Defiant"},
	}

	for _, check := range headerChecks {
		val := resp.Header.Get(check.header)
		if val != "" {
			if check.pattern == "" || strings.Contains(strings.ToLower(val), check.pattern) {
				return &WAFingerprint{
					Name:       check.wafName,
					Provider:   check.provider,
					Confidence: 90.0,
					Rule:       fmt.Sprintf("header: %s: %s", check.header, val),
				}
			}
		}
	}

	return nil
}

func (wd *WAFDetector) checkResponseCodes(target string) *WAFingerprint {
	attacks := []string{
		"?q=1' OR '1'='1",
		"?q=<script>alert(1)</script>",
		"?q=../../etc/passwd",
		"?q=1 UNION SELECT 1,2,3--",
	}

	baselineReq, _ := http.NewRequest("GET", target, nil)
	baselineResp, _ := wd.Client.Do(baselineReq)

	baselineStatus := 0
	if baselineResp != nil {
		baselineStatus = baselineResp.StatusCode
		baselineResp.Body.Close()
	}

	for _, attack := range attacks {
		attackURL := target + attack
		req, _ := http.NewRequest("GET", attackURL, nil)
		resp, err := wd.Client.Do(req)
		if err != nil {
			continue
		}
		resp.Body.Close()

		if resp.StatusCode == 403 || resp.StatusCode == 406 || resp.StatusCode == 501 {
			return &WAFingerprint{
				Name:       "Generic WAF",
				Provider:   "unknown",
				Confidence: 60.0,
				Rule:       fmt.Sprintf("status_code: %d vs baseline %d", resp.StatusCode, baselineStatus),
			}
		}
	}

	return nil
}

func (wd *WAFDetector) checkDropAttack(target string) *WAFingerprint {
	payloads := []string{
		"' OR '1'='1",
		"<script>alert(1)</script>",
		"../../../etc/passwd",
		"1 UNION SELECT @@version",
	}

	baselineDuration := measureRequestDuration(wd.Client, target)
	if baselineDuration == 0 {
		return nil
	}

	for _, payload := range payloads {
		attackURL := target + "?q=" + payload
		duration := measureRequestDuration(wd.Client, attackURL)

		if duration < baselineDuration/2 && duration > 0 {
			return &WAFingerprint{
				Name:       "Dropping WAF",
				Provider:   "unknown",
				Confidence: 50.0,
				Rule:       fmt.Sprintf("attack request %dms vs baseline %dms", duration, baselineDuration),
			}
		}
	}

	return nil
}

func (wd *WAFDetector) checkBlockPage(target string) *WAFingerprint {
	req, _ := http.NewRequest("GET", target+"?q=<script>alert(1)</script>", nil)
	resp, err := wd.Client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	blockPatterns := []struct {
		pattern  string
		wafName  string
		provider string
	}{
		{"cloudflare", "Cloudflare", "Cloudflare"},
		{"incapsula", "Imperva Incapsula", "Imperva"},
		{"mod_security", "ModSecurity", "OWASP"},
		{"akamai", "Akamai", "Akamai"},
		{"sucuri", "Sucuri", "Sucuri"},
		{"f5 networks", "F5 BIG-IP ASM", "F5"},
		{"fortiwaf", "FortiWeb", "Fortinet"},
		{"barracuda", "Barracuda", "Barracuda"},
		{"wordfence", "Wordfence", "Defiant"},
		{"request denied", "Generic WAF", "unknown"},
		{"access denied", "Generic WAF", "unknown"},
		{"blocked", "Generic WAF", "unknown"},
	}

	buf := make([]byte, 4096)
	n, _ := resp.Body.Read(buf)
	body := string(buf[:n])

	for _, bp := range blockPatterns {
		if strings.Contains(strings.ToLower(body), bp.pattern) {
			return &WAFingerprint{
				Name:       bp.wafName,
				Provider:   bp.provider,
				Confidence: 85.0,
				Rule:       fmt.Sprintf("block_page_pattern: %s", bp.pattern),
			}
		}
	}

	return nil
}

func measureRequestDuration(client *http.Client, url string) int64 {
	start := time.Now()
	req, _ := http.NewRequest("GET", url, nil)
	resp, err := client.Do(req)
	if err != nil {
		return 0
	}
	resp.Body.Close()
	return time.Since(start).Milliseconds()
}

func DetectWAFFingerprints(target string) []WAFingerprint {
	detector := NewWAFDetector()
	return detector.Detect(target)
}


