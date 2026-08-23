package scanner

import (
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

type JSAnalysisResult struct {
	URL      string `json:"url"`
	Issue    string `json:"issue"`
	Severity string `json:"severity"`
	Detail   string `json:"detail"`
	Snippet  string `json:"snippet,omitempty"`
	Detected bool   `json:"detected"`
}

type JSAnalysisReport struct {
	Results            []JSAnalysisResult `json:"results"`
	JSEndpoints        []string           `json:"js_endpoints"`
	HiddenAPIs         []string           `json:"hidden_apis"`
	SensitiveExposures []string           `json:"sensitive_exposures"`
	TotalJSEndpoints   int                `json:"total_js_endpoints"`
	TotalHiddenAPIs    int                `json:"total_hidden_apis"`
	RiskScore          int                `json:"risk_score"`
	RiskLevel          string             `json:"risk_level"`
}

type jsPattern struct {
	name string
	re   *regexp.Regexp
}

var domXSSCandidates = []jsPattern{
	{".innerHTML =", regexp.MustCompile(`\.innerHTML\s*=`)},
	{".outerHTML =", regexp.MustCompile(`\.outerHTML\s*=`)},
	{"document.write(", regexp.MustCompile(`document\.write\s*\(`)},
	{"document.writeln(", regexp.MustCompile(`document\.writeln\s*\(`)},
	{"eval(", regexp.MustCompile(`eval\s*\(`)},
	{"setTimeout(string)", regexp.MustCompile(`setTimeout\s*\(\s*["']`)},
	{"setInterval(string)", regexp.MustCompile(`setInterval\s*\(\s*["']`)},
	{"Function()", regexp.MustCompile(`new\s+Function\s*\(`)},
	{"$.html(", regexp.MustCompile(`\$\.html\s*\(`)},
	{"$.append(", regexp.MustCompile(`\$\.append\s*\(`)},
	{"$.prepend(", regexp.MustCompile(`\$\.prepend\s*\(`)},
	{"$.after(", regexp.MustCompile(`\$\.after\s*\(`)},
	{"$.before(", regexp.MustCompile(`\$\.before\s*\(`)},
	{"$.replaceWith(", regexp.MustCompile(`\$\.replaceWith\s*\(`)},
	{"$.wrapAll(", regexp.MustCompile(`\$\.wrapAll\s*\(`)},
	{"el.innerHTML =", regexp.MustCompile(`innerHTML\s*=\s*["']`)},
	{"insertAdjacentHTML(", regexp.MustCompile(`insertAdjacentHTML\s*\(`)},
	{"location.href =", regexp.MustCompile(`location\s*\.\s*href\s*=`)},
	{"location.hash =", regexp.MustCompile(`location\s*\.\s*hash\s*=`)},
	{"location.pathname =", regexp.MustCompile(`location\s*\.\s*pathname\s*=`)},
	{"location.search =", regexp.MustCompile(`location\s*\.\s*search\s*=`)},
	{"srcdoc =", regexp.MustCompile(`srcdoc\s*=`)},
	{"createContextualFragment(", regexp.MustCompile(`createContextualFragment\s*\(`)},
	{"React dangerouslySetInnerHTML", regexp.MustCompile(`dangerouslySetInnerHTML`)},
	{"Vue v-html", regexp.MustCompile(`v-html\s*=`)},
	{"Angular [innerHTML]", regexp.MustCompile(`\[innerHTML\]`)},
}

var sensitivePatterns = []jsPattern{
	{"AWS Access Key", regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
	{"AWS Secret Key", regexp.MustCompile(`(?i)aws_secret_access_key\s*[:=]\s*["'][^"']+["']`)},
	{"Google API Key", regexp.MustCompile(`AIza[0-9A-Za-z\-_]{35}`)},
	{"Firebase URL", regexp.MustCompile(`https?://[a-z0-9-]+\.firebaseio\.com`)},
	{"Slack Token", regexp.MustCompile(`xox[baprs]-[0-9a-zA-Z-]{10,}`)},
	{"GitHub Token", regexp.MustCompile(`gh[pousr]_[A-Za-z0-9_]{36,}`)},
	{"JWT Token", regexp.MustCompile(`eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}`)},
	{"Generic API Key", regexp.MustCompile(`(?i)(api[_-]?key|apikey|api_secret|apiSecret)\s*[:=]\s*["'][^"'\s]{8,}["']`)},
	{"Bearer Token", regexp.MustCompile(`(?i)bearer\s+[a-zA-Z0-9\-_.]{20,}`)},
	{"Basic Auth", regexp.MustCompile(`(?i)basic\s+[a-zA-Z0-9=]{20,}`)},
	{"MongoDB URI", regexp.MustCompile(`mongodb(?:\+srv)?://[^/\s]+`)},
	{"MySQL URI", regexp.MustCompile(`mysql://[^/\s]+`)},
	{"PostgreSQL URI", regexp.MustCompile(`postgres(?:ql)?://[^/\s]+`)},
	{"Redis URI", regexp.MustCompile(`redis://[^/\s]+`)},
	{"Private Key", regexp.MustCompile(`-----BEGIN (?:RSA |EC )?PRIVATE KEY-----`)},
	{"Heroku API Key", regexp.MustCompile(`[hH][eE][rR][oO][kK][uU].*[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}`)},
	{"npm Token", regexp.MustCompile(`npm_[a-zA-Z0-9]{36}`)},
}

var hiddenEndpointPatterns = []jsPattern{
	{"API endpoint", regexp.MustCompile(`["'](/(?:api|v[0-9]+|rest|graphql|internal|private|admin|service)/[a-zA-Z0-9_\-/.?=&%{}]+)["']`)},
	{"REST path", regexp.MustCompile(`["'](/{1,2}[a-zA-Z0-9_-]+/[a-zA-Z0-9_-]+(?:/[a-zA-Z0-9_-]+)*)["']`)},
	{"Fetch/axios URL", regexp.MustCompile(`(?:fetch|axios|ajax|getJSON|\.get|\.post|\.put|\.delete|\.patch)\s*\(\s*["']([^"']+)["']`)},
	{"WebSocket URL", regexp.MustCompile(`(?:ws|wss)://[a-zA-Z0-9._-]+(:\d+)?/[a-zA-Z0-9_\-/.]+`)},
	{"gRPC endpoint", regexp.MustCompile(`["'](/[a-zA-Z0-9_.]+/[a-zA-Z0-9_]+)["'].*(?:grpc|proto|rpc)`)},
	{"Internal host", regexp.MustCompile(`["'](https?://(?:localhost|127\.0\.0\.1|10\.|172\.1[6-9]|172\.2[0-9]|172\.3[0-1]|192\.168|0\.0\.0\.0)[^"']+)["']`)},
}

var eventHandlerPatterns = []jsPattern{
	{"onclick", regexp.MustCompile(`onclick\s*=\s*["'][^"']*["']`)},
	{"onload", regexp.MustCompile(`onload\s*=\s*["'][^"']*["']`)},
	{"onerror", regexp.MustCompile(`onerror\s*=\s*["'][^"']*["']`)},
	{"onsubmit", regexp.MustCompile(`onsubmit\s*=\s*["'][^"']*["']`)},
	{"onfocus", regexp.MustCompile(`onfocus\s*=\s*["'][^"']*["']`)},
	{"onblur", regexp.MustCompile(`onblur\s*=\s*["'][^"']*["']`)},
	{"onmouseover", regexp.MustCompile(`onmouseover\s*=\s*["'][^"']*["']`)},
	{"onchange", regexp.MustCompile(`onchange\s*=\s*["'][^"']*["']`)},
	{"oninput", regexp.MustCompile(`oninput\s*=\s*["'][^"']*["']`)},
	{"addEventListener", regexp.MustCompile(`addEventListener\s*\(\s*["'][^"']+["']`)},
}

var serviceWorkerPatterns = []jsPattern{
	{"navigator.serviceWorker.register", regexp.MustCompile(`navigator\.serviceWorker\.register\s*\(`)},
	{"self.addEventListener (in SW)", regexp.MustCompile(`self\.addEventListener\s*\(\s*["'](install|activate|fetch|message|push)["']`)},
	{"importScripts (in SW)", regexp.MustCompile(`importScripts\s*\(`)},
}

var importMapPattern = regexp.MustCompile(`<script\s+type=["']importmap["'][^>]*>(.*?)</script>`)

func AnalyzeJS(target string) *JSAnalysisReport {
	report := &JSAnalysisReport{}
	client := &http.Client{Timeout: 10 * time.Second}

	jsURLs := extractJSURLs(target, client)
	report.TotalJSEndpoints = len(jsURLs)
	report.JSEndpoints = jsURLs

	allContent := ""

	for _, jsURL := range jsURLs {
		req, _ := http.NewRequest("GET", jsURL, nil)
		req.Header.Set("User-Agent", "Mozilla/5.0")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 524288))
		resp.Body.Close()
		content := string(body)
		allContent += content + "\n"
		analyzeJSContent(jsURL, content, report)
	}

	if allContent == "" {
		req, _ := http.NewRequest("GET", target, nil)
		req.Header.Set("User-Agent", "Mozilla/5.0")
		resp, err := client.Do(req)
		if err == nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 524288))
			resp.Body.Close()
			allContent = string(body)
		}
	}

	analyzeHTMLContent(target, allContent, report)
	checkImportMap(target, allContent, report)
	checkServiceWorker(target, allContent, report)

	riskScore := 0
	for _, r := range report.Results {
		if !r.Detected {
			continue
		}
		switch r.Severity {
		case "critical":
			riskScore += 30
		case "high":
			riskScore += 18
		case "medium":
			riskScore += 10
		case "low":
			riskScore += 4
		}
	}
	report.RiskScore = riskScore
	if riskScore >= 40 {
		report.RiskLevel = "critical"
	} else if riskScore >= 20 {
		report.RiskLevel = "high"
	} else if riskScore >= 8 {
		report.RiskLevel = "medium"
	} else {
		report.RiskLevel = "low"
	}

	return report
}

func extractJSURLs(target string, client *http.Client) []string {
	var jsFiles []string
	checked := make(map[string]bool)

	req, _ := http.NewRequest("GET", target, nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := client.Do(req)
	if err != nil {
		return jsFiles
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 524288))
	resp.Body.Close()
	html := string(body)

	srcRe := regexp.MustCompile(`src\s*=\s*["']([^"']+\.(?:js|mjs))["']`)
	for _, m := range srcRe.FindAllStringSubmatch(html, -1) {
		jsURL := resolveURL(target, m[1])
		if !checked[jsURL] {
			checked[jsURL] = true
			jsFiles = append(jsFiles, jsURL)
		}
	}

	scriptRe := regexp.MustCompile(`<script\s[^>]*src\s*=\s*["']([^"']+)["']`)
	for _, m := range scriptRe.FindAllStringSubmatch(html, -1) {
		jsURL := resolveURL(target, m[1])
		if !checked[jsURL] {
			checked[jsURL] = true
			jsFiles = append(jsFiles, jsURL)
		}
	}

	moduleRe := regexp.MustCompile(`type\s*=\s*["']module["'][^>]*src\s*=\s*["']([^"']+)["']`)
	for _, m := range moduleRe.FindAllStringSubmatch(html, -1) {
		jsURL := resolveURL(target, m[1])
		if !checked[jsURL] {
			checked[jsURL] = true
			jsFiles = append(jsFiles, jsURL)
		}
	}

	importRe := regexp.MustCompile(`import\s+["']([^"']+)["']`)
	for _, m := range importRe.FindAllStringSubmatch(html, -1) {
		if strings.HasPrefix(m[1], "/") || strings.HasPrefix(m[1], "http") || strings.HasPrefix(m[1], "//") {
			jsURL := resolveURL(target, m[1])
			if !checked[jsURL] {
				checked[jsURL] = true
				jsFiles = append(jsFiles, jsURL)
			}
		}
	}

	return jsFiles
}

func analyzeHTMLContent(target, html string, report *JSAnalysisReport) {
	inlineScriptRe := regexp.MustCompile(`<script[^>]*>(.*?)</script>`)
	for _, m := range inlineScriptRe.FindAllStringSubmatch(html, -1) {
		analyzeJSContent(target+" (inline)", m[1], report)
	}

	for _, ep := range eventHandlerPatterns {
		for _, m := range ep.re.FindAllString(html, -1) {
			report.Results = append(report.Results, JSAnalysisResult{
				URL: target, Issue: "Event Handler - " + ep.name,
				Severity: "low", Detail: fmt.Sprintf("Event handler %s found in HTML", ep.name),
				Snippet: truncate(m, 80), Detected: true,
			})
		}
	}

	if regexp.MustCompile(`ng-[a-z]+|\[?\[\(?[a-z]+\)?\]\]?|\*ngFor|\*ngIf`).MatchString(html) {
		report.Results = append(report.Results, JSAnalysisResult{
			URL: target, Issue: "Angular Framework Detected",
			Severity: "low", Detail: "Angular template syntax found - potential client-side template injection surface",
			Detected: true,
		})
	}

	if regexp.MustCompile(`react|React|react-dom|createElement|ReactDOM`).MatchString(html) {
		report.Results = append(report.Results, JSAnalysisResult{
			URL: target, Issue: "React Framework Detected",
			Severity: "low", Detail: "React detected - check for dangerouslySetInnerHTML usage in JS bundles",
			Detected: true,
		})
	}

	if regexp.MustCompile(`vue|Vue|createApp|\.mount\(`).MatchString(html) {
		report.Results = append(report.Results, JSAnalysisResult{
			URL: target, Issue: "Vue.js Framework Detected",
			Severity: "low", Detail: "Vue.js detected - check for v-html usage in components",
			Detected: true,
		})
	}

	sourceMapRe := regexp.MustCompile(`//#\s*sourceMappingURL\s*=\s*(\S+)`)
	for _, m := range sourceMapRe.FindAllStringSubmatch(html, -1) {
		report.Results = append(report.Results, JSAnalysisResult{
			URL: target, Issue: "Source Map Exposed",
			Severity: "medium", Detail: fmt.Sprintf("Source map reference: %s - may expose source code", m[1]),
			Snippet: m[0], Detected: true,
		})
	}
}

func checkImportMap(target, html string, report *JSAnalysisReport) {
	m := importMapPattern.FindStringSubmatch(html)
	if len(m) > 1 {
		report.Results = append(report.Results, JSAnalysisResult{
			URL: target, Issue: "Import Map Detected",
			Severity: "low", Detail: "ES Module import map - review for module integrity and supply chain risks",
			Snippet: truncate(m[1], 200), Detected: true,
		})
	}
}

func checkServiceWorker(target, html string, report *JSAnalysisReport) {
	for _, sw := range serviceWorkerPatterns {
		if sw.re.MatchString(html) {
			report.Results = append(report.Results, JSAnalysisResult{
				URL: target, Issue: "Service Worker - " + sw.name,
				Severity: "medium", Detail: fmt.Sprintf("Service worker pattern: %s - cache poisoning and request interception surface", sw.name),
				Detected: true,
			})
		}
	}
}

func analyzeJSContent(jsURL, content string, report *JSAnalysisReport) {
	if len(content) == 0 {
		return
	}

	for _, ds := range domXSSCandidates {
		for _, m := range ds.re.FindAllString(content, -1) {
			severity := "high"
			if strings.Contains(m, "eval") || strings.Contains(m, "Function") {
				severity = "critical"
			}
			report.Results = append(report.Results, JSAnalysisResult{
				URL: jsURL, Issue: "DOM XSS Sink - " + ds.name,
				Severity: severity, Detail: fmt.Sprintf("DOM XSS sink %s found - potential XSS if attacker data reaches this sink", ds.name),
				Snippet: truncate(m, 100), Detected: true,
			})
		}
	}

	for _, sp := range sensitivePatterns {
		for _, m := range sp.re.FindAllString(content, -1) {
			report.SensitiveExposures = append(report.SensitiveExposures, fmt.Sprintf("%s in %s", sp.name, jsURL))
			report.Results = append(report.Results, JSAnalysisResult{
				URL: jsURL, Issue: "Sensitive Data Exposure - " + sp.name,
				Severity: "critical", Detail: fmt.Sprintf("%s pattern matched in JS file", sp.name),
				Snippet: truncate(m, 80), Detected: true,
			})
		}
	}

	for _, he := range hiddenEndpointPatterns {
		for _, m := range he.re.FindAllStringSubmatch(content, -1) {
			ep := m[1]
			report.HiddenAPIs = append(report.HiddenAPIs, fmt.Sprintf("%s (%s)", ep, he.name))
			report.Results = append(report.Results, JSAnalysisResult{
				URL: jsURL, Issue: "Hidden Endpoint - " + he.name,
				Severity: "medium", Detail: fmt.Sprintf("Endpoint in JS: %s (%s)", ep, he.name),
				Snippet: truncate(m[0], 80), Detected: true,
			})
		}
	}
	report.TotalHiddenAPIs = len(report.HiddenAPIs)

	evalUserInput := regexp.MustCompile(`(?:eval|setTimeout|setInterval)\s*\(\s*[a-zA-Z_$][a-zA-Z0-9_$.]*\s*\)`)
	for _, m := range evalUserInput.FindAllString(content, -1) {
		report.Results = append(report.Results, JSAnalysisResult{
			URL: jsURL, Issue: "Indirect eval with Variable",
			Severity: "high", Detail: "eval/setTimeout/setInterval with variable - if user-controlled, RCE possible",
			Snippet: truncate(m, 80), Detected: true,
		})
	}

	if regexp.MustCompile(`window\.addEventListener\s*\(\s*["']message["']`).MatchString(content) {
		if !regexp.MustCompile(`origin\s*===?\s*["']`).MatchString(content) {
			report.Results = append(report.Results, JSAnalysisResult{
				URL: jsURL, Issue: "PostMessage without Origin Check",
				Severity: "high", Detail: "window.addEventListener('message') without origin verification - cross-origin data leakage",
				Detected: true,
			})
		}
	}

	if regexp.MustCompile(`Access-Control-Allow-Origin\s*:\s*\*`).MatchString(content) {
		report.Results = append(report.Results, JSAnalysisResult{
			URL: jsURL, Issue: "Wildcard CORS in JS",
			Severity: "high", Detail: "Access-Control-Allow-Origin: * in JS - permissive CORS policy",
			Detected: true,
		})
	}

	hardcodedPassRe := regexp.MustCompile(`(?i)(?:password|passwd|pwd)\s*[:=]\s*["'][^"'\s]{4,}["']`)
	for _, m := range hardcodedPassRe.FindAllString(content, -1) {
		report.Results = append(report.Results, JSAnalysisResult{
			URL: jsURL, Issue: "Hardcoded Password in JS",
			Severity: "critical", Detail: "Potential hardcoded credential in JavaScript",
			Snippet: truncate(m, 80), Detected: true,
		})
	}

	localhostRe := regexp.MustCompile(`["']https?://localhost:\d+["']`)
	for _, m := range localhostRe.FindAllString(content, -1) {
		report.Results = append(report.Results, JSAnalysisResult{
			URL: jsURL, Issue: "Localhost Reference in JS",
			Severity: "medium", Detail: fmt.Sprintf("Localhost reference: %s - potential SSRF/internal endpoint", m),
			Snippet: m, Detected: true,
		})
	}

	hardcodedTokenRe := regexp.MustCompile(`["'](?:token|access_token|refresh_token|api_token|auth_token|secret|credential)["']\s*[:=]\s*["'][a-zA-Z0-9\-_.]{8,}["']`)
	for _, m := range hardcodedTokenRe.FindAllString(content, -1) {
		report.Results = append(report.Results, JSAnalysisResult{
			URL: jsURL, Issue: "Hardcoded Token in JS",
			Severity: "critical", Detail: "Potential hardcoded authentication token in JavaScript",
			Snippet: truncate(m, 80), Detected: true,
		})
	}

	if regexp.MustCompile(`require\s*\(\s*[a-zA-Z_$][a-zA-Z0-9_$.]*\s*\)`).MatchString(content) {
		report.Results = append(report.Results, JSAnalysisResult{
			URL: jsURL, Issue: "Dynamic require()",
			Severity: "high", Detail: "Dynamic require() with variable - path traversal or module injection risk",
			Detected: true,
		})
	}
}

func resolveURL(base, ref string) string {
	if strings.HasPrefix(ref, "http://") || strings.HasPrefix(ref, "https://") {
		return ref
	}
	if strings.HasPrefix(ref, "//") {
		if strings.HasPrefix(base, "https") {
			return "https:" + ref
		}
		return "http:" + ref
	}
	if strings.HasPrefix(ref, "/") {
		protoEnd := strings.Index(base, "//")
		if protoEnd == -1 {
			return base + ref
		}
		hostStart := protoEnd + 2
		hostEnd := strings.Index(base[hostStart:], "/")
		if hostEnd == -1 {
			return base + ref
		}
		return base[:hostStart+hostEnd] + ref
	}
	lastSlash := strings.LastIndex(base, "/")
	if lastSlash > 8 {
		return base[:lastSlash+1] + ref
	}
	return base + "/" + ref
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
