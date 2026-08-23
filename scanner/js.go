package scanner

import (
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

type JSResult struct {
	URL       string   `json:"url"`
	Endpoints []string `json:"endpoints,omitempty"`
	Secrets   []string `json:"secrets,omitempty"`
	APIPaths  []string `json:"api_paths,omitempty"`
	Sensitive []string `json:"sensitive,omitempty"`
}

type JSAnalyzer struct {
	client *http.Client
	found  []JSResult
	mu     sync.Mutex
}

func NewJSAnalyzer(timeout int) *JSAnalyzer {
	return &JSAnalyzer{
		client: &http.Client{
			Timeout: time.Duration(timeout) * time.Second,
		},
	}
}

func (j *JSAnalyzer) Analyze(host string) []JSResult {
	j.found = nil
	jsFiles := j.discoverJSFiles(host)

	var wg sync.WaitGroup
	for _, jsURL := range jsFiles {
		wg.Add(1)
		go func(url string) {
			defer wg.Done()
			j.analyzeJS(url)
		}(jsURL)
	}
	wg.Wait()

	return j.found
}

func (j *JSAnalyzer) discoverJSFiles(host string) []string {
	commonJS := []string{
		"/js/app.js", "/js/main.js", "/js/bundle.js", "/js/script.js",
		"/assets/js/app.js", "/assets/js/main.js", "/static/js/main.js",
		"/dist/js/app.js", "/build/js/app.js", "/app.js", "/main.js",
		"/bundle.js", "/vendor.js", "/runtime.js", "/common.js",
		"/api.js", "/config.js", "/settings.js", "/admin.js",
		"/wp-content/themes/", "/wp-includes/js/",
	}

	var found []string
	sem := make(chan struct{}, 20)
	var wg sync.WaitGroup
	var mu sync.Mutex

	for _, path := range commonJS {
		wg.Add(1)
		sem <- struct{}{}
		go func(p string) {
			defer wg.Done()
			defer func() { <-sem }()

			url := fmt.Sprintf("https://%s%s", host, p)
			req, _ := http.NewRequest("GET", url, nil)
			req.Header.Set("User-Agent", "Mozilla/5.0")
			resp, err := j.client.Do(req)
			if err != nil {
				return
			}
			defer resp.Body.Close()

			if resp.StatusCode == 200 {
				ct := resp.Header.Get("Content-Type")
				if strings.Contains(ct, "javascript") || strings.Contains(ct, "text") || ct == "" {
					mu.Lock()
					found = append(found, url)
					mu.Unlock()
				}
			}
		}(path)
	}
	wg.Wait()

	return found
}

func (j *JSAnalyzer) analyzeJS(url string) {
	resp, err := j.client.Get(url)
	if err != nil {
		return
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 500000))
	if err != nil {
		return
	}
	content := string(body)

	result := JSResult{URL: url}

	endpointRe := regexp.MustCompile(`["'\` + "`" + `](/[a-zA-Z0-9/_\-{}]+(?:api|v[0-9]+|rest|graphql|auth|login|admin|user|payment|transfer|swift|iban|callback|webhook)[a-zA-Z0-9/_\-{}]*)["'\` + "`" + `]`)
	endpointMatches := endpointRe.FindAllString(content, -1)
	for _, m := range endpointMatches {
		e := strings.Trim(m, `"'`+"`")
		if len(e) > 1 && len(e) < 200 {
			result.Endpoints = append(result.Endpoints, e)
		}
	}

	apiRe := regexp.MustCompile(`["'\` + "`" + `](/api/[a-zA-Z0-9/_\-]+)["'\` + "`" + `]`)
	apiMatches := apiRe.FindAllString(content, -1)
	for _, m := range apiMatches {
		a := strings.Trim(m, `"'`+"`")
		if len(a) > 1 {
			result.APIPaths = append(result.APIPaths, a)
		}
	}

	secretPatterns := []*regexp.Regexp{
		regexp.MustCompile(`(?:api[Kk]ey|apikey|API[Kk]ey|secret|SECRET|token|TOKEN|password|PASSWORD|passwd|credential)[=:]\s*["'][^"']{8,}["']`),
		regexp.MustCompile(`(?:AKIA[0-9A-Z]{16})`),
		regexp.MustCompile(`(?:sk_live_[a-zA-Z0-9]{24,})`),
		regexp.MustCompile(`(?:pk_live_[a-zA-Z0-9]{24,})`),
		regexp.MustCompile(`(?:ghp_[a-zA-Z0-9]{36})`),
		regexp.MustCompile(`(?:gho_[a-zA-Z0-9]{36})`),
		regexp.MustCompile(`(?:xox[baprs]-[a-zA-Z0-9]{10,})`),
		regexp.MustCompile(`(?:-----BEGIN (?:RSA |EC )?PRIVATE KEY-----)`),
	}

	for _, re := range secretPatterns {
		matches := re.FindAllString(content, -1)
		for _, m := range matches {
			truncated := m
			if len(truncated) > 80 {
				truncated = truncated[:80] + "..."
			}
			result.Secrets = append(result.Secrets, truncated)
		}
	}

	sensitiveRe := regexp.MustCompile(`["'\` + "`" + `](?i)(?:jwt|s3://|gs://|azure|firebase|supabase|mongodb[+srv]?://|postgres[ql]?://|mysql://|redis://|amqp://)["']?[^"'\s]*`)
	sensMatches := sensitiveRe.FindAllString(content, -1)
	for _, m := range sensMatches {
		s := strings.Trim(m, `"'`+"`")
		if len(s) > 5 {
			result.Sensitive = append(result.Sensitive, s)
		}
	}

	if len(result.Endpoints) > 0 || len(result.Secrets) > 0 || len(result.APIPaths) > 0 {
		j.mu.Lock()
		j.found = append(j.found, result)
		j.mu.Unlock()
	}
}
