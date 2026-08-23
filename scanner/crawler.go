package scanner

import (
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/PuerkitoBio/goquery"
)

type CrawlResult struct {
	URLs  []string
	Forms []FormData
}

type FormData struct {
	URL    string
	Method string
	Action string
	Fields []FormField
	Inputs []FormInput
}

type FormField struct {
	Name  string
	Type  string
	Value string
}

type FormInput struct {
	Name  string
	Type  string
	Value string
}

func CrawlDomain(startURL string, maxDepth int, timeout int) *CrawlResult {
	baseURL, err := url.Parse(startURL)
	if err != nil {
		return &CrawlResult{URLs: []string{}, Forms: []FormData{}}
	}

	result := &CrawlResult{
		URLs:  []string{},
		Forms: []FormData{},
	}

	visited := make(map[string]bool)
	var mu sync.Mutex

	client := &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			req.Header.Set("User-Agent", userAgents[rng.Intn(len(userAgents))])
			return nil
		},
	}

	crawlRecursive(startURL, baseURL, 0, maxDepth, visited, &mu, client, result)

	return result
}

func crawlRecursive(currentURL string, baseURL *url.URL, depth int, maxDepth int, visited map[string]bool, mu *sync.Mutex, client *http.Client, result *CrawlResult) {
	if depth > maxDepth {
		return
	}

	mu.Lock()
	if visited[currentURL] {
		mu.Unlock()
		return
	}
	visited[currentURL] = true
	mu.Unlock()

	req, err := http.NewRequest("GET", currentURL, nil)
	if err != nil {
		return
	}
	req.Header.Set("User-Agent", userAgents[rng.Intn(len(userAgents))])
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.5")

	resp, err := client.Do(req)
	if err != nil || resp == nil {
		if resp != nil && resp.Body != nil {
			resp.Body.Close()
		}
		return
	}
	defer resp.Body.Close()

	// Accept any 2xx or 3xx response for crawling
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return
	}

	contentType := resp.Header.Get("Content-Type")
	if !strings.Contains(strings.ToLower(contentType), "text/html") &&
		!strings.Contains(strings.ToLower(contentType), "application/xhtml") {
		return
	}

	doc, err := goquery.NewDocumentFromReader(resp.Body)
	if err != nil {
		return
	}

	// Extract links
	doc.Find("a[href]").Each(func(i int, s *goquery.Selection) {
		href, exists := s.Attr("href")
		if !exists || href == "" || strings.HasPrefix(href, "#") {
			return
		}

		absoluteURL, err := url.Parse(href)
		if err != nil {
			return
		}

		if !absoluteURL.IsAbs() {
			absoluteURL = baseURL.ResolveReference(absoluteURL)
		}

		if absoluteURL.Host != baseURL.Host {
			return
		}

		// Skip common non-HTML extensions
		ext := strings.ToLower(absoluteURL.Path)
		if strings.HasSuffix(ext, ".jpg") || strings.HasSuffix(ext, ".jpeg") ||
			strings.HasSuffix(ext, ".png") || strings.HasSuffix(ext, ".gif") ||
			strings.HasSuffix(ext, ".css") || strings.HasSuffix(ext, ".js") ||
			strings.HasSuffix(ext, ".ico") || strings.HasSuffix(ext, ".svg") ||
			strings.HasSuffix(ext, ".woff") || strings.HasSuffix(ext, ".woff2") ||
			strings.HasSuffix(ext, ".ttf") || strings.HasSuffix(ext, ".mp4") ||
			strings.HasSuffix(ext, ".mp3") || strings.HasSuffix(ext, ".pdf") ||
			strings.HasSuffix(ext, ".zip") || strings.HasSuffix(ext, ".tar") ||
			strings.HasSuffix(ext, ".gz") {
			return
		}

		urlStr := absoluteURL.String()
		mu.Lock()
		if !visited[urlStr] {
			result.URLs = append(result.URLs, urlStr)
		}
		mu.Unlock()

		if depth < maxDepth && !visited[urlStr] {
			// Stealth delay: 200-800ms
			time.Sleep(time.Duration(200+rng.Intn(600)) * time.Millisecond)
			crawlRecursive(urlStr, baseURL, depth+1, maxDepth, visited, mu, client, result)
		}
	})

	// Extract forms
	doc.Find("form").Each(func(i int, s *goquery.Selection) {
		method, _ := s.Attr("method")
		if method == "" {
			method = "GET"
		}
		method = strings.ToUpper(method)

		action, _ := s.Attr("action")
		if action == "" {
			action = currentURL
		} else {
			actionURL, err := url.Parse(action)
			if err != nil {
				action = currentURL
			} else {
				if !actionURL.IsAbs() {
					actionURL = baseURL.ResolveReference(actionURL)
				}
				if actionURL.Host == baseURL.Host {
					action = actionURL.String()
				} else {
					return
				}
			}
		}

		form := FormData{
			URL:    currentURL,
			Method: method,
			Action: action,
		}

		s.Find("input, select, textarea").Each(func(j int, field *goquery.Selection) {
			fieldType, _ := field.Attr("type")
			fieldName, _ := field.Attr("name")
			fieldValue, _ := field.Attr("value")

			if fieldName != "" {
				form.Fields = append(form.Fields, FormField{
					Name:  fieldName,
					Type:  fieldType,
					Value: fieldValue,
				})
			}
		})

		if len(form.Fields) > 0 {
			mu.Lock()
			result.Forms = append(result.Forms, form)
			mu.Unlock()
		}
	})
}

func ExtractParameters(urls []string) map[string][]string {
	params := make(map[string][]string)

	for _, u := range urls {
		parsedURL, err := url.Parse(u)
		if err != nil {
			continue
		}

		queryParams := parsedURL.Query()
		for key := range queryParams {
			if !contains(params[key], key) {
				params[key] = append(params[key], key)
			}
		}
	}

	return params
}

func contains(slice []string, item string) bool {
	for _, v := range slice {
		if v == item {
			return true
		}
	}
	return false
}
