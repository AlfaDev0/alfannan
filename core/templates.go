package core

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

type TemplateEngine struct {
	mu         sync.RWMutex
	templates  map[string]*Template
	categories map[string][]string
}

type Template struct {
	ID          string            `yaml:"id"`
	Name        string            `yaml:"name"`
	Description string            `yaml:"description"`
	Author      string            `yaml:"author"`
	Severity    string            `yaml:"severity"`
	Category    string            `yaml:"category"`
	Tags        []string          `yaml:"tags"`
	Metadata    map[string]string `yaml:"metadata"`
	Requests    []TemplateRequest `yaml:"requests"`
}

type TemplateRequest struct {
	Method     string            `yaml:"method"`
	Path       []string          `yaml:"path"`
	Headers    map[string]string `yaml:"headers"`
	Body       string            `yaml:"body"`
	Matchers   []TemplateMatcher `yaml:"matchers"`
	Extractors []Extractor       `yaml:"extractors"`
	Attack     string            `yaml:"attack"`
	Payloads   map[string][]string `yaml:"payloads"`
}

type TemplateMatcher struct {
	Type      string   `yaml:"type"`
	Words     []string `yaml:"words"`
	Regex     []string `yaml:"regex"`
	Status    []int    `yaml:"status"`
	Condition string   `yaml:"condition"`
	Part      string   `yaml:"part"`
}

type Extractor struct {
	Type  string   `yaml:"type"`
	Name  string   `yaml:"name"`
	Regex []string `yaml:"regex"`
	Group int      `yaml:"group"`
}

type TemplateHTTPResponse struct {
	StatusCode int
	Body       []byte
	Headers    http.Header
}

type TemplateResult struct {
	TemplateID   string
	TemplateName string
	Target       string
	Matched      bool
	Severity     string
	Extracted    map[string]string
	Description  string
}

var GlobalTemplateEngine *TemplateEngine

func init() {
	GlobalTemplateEngine = &TemplateEngine{
		templates:  make(map[string]*Template),
		categories: make(map[string][]string),
	}
}

func (te *TemplateEngine) LoadTemplate(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("cannot read template %s: %v", path, err)
	}

	tpl := &Template{}
	if err := yaml.Unmarshal(data, tpl); err != nil {
		return fmt.Errorf("cannot parse template %s: %v", path, err)
	}

	te.mu.Lock()
	defer te.mu.Unlock()

	te.templates[tpl.ID] = tpl
	te.categories[tpl.Category] = append(te.categories[tpl.Category], tpl.ID)
	return nil
}

func (te *TemplateEngine) LoadDirectory(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		fullPath := filepath.Join(dir, entry.Name())
		if entry.IsDir() {
			te.LoadDirectory(fullPath)
			continue
		}
		if strings.HasSuffix(entry.Name(), ".yaml") || strings.HasSuffix(entry.Name(), ".yml") {
			te.LoadTemplate(fullPath)
		}
	}
	return nil
}

func (te *TemplateEngine) GetTemplate(id string) (*Template, bool) {
	te.mu.RLock()
	defer te.mu.RUnlock()
	tpl, ok := te.templates[id]
	return tpl, ok
}

func (te *TemplateEngine) ListByCategory(category string) []*Template {
	te.mu.RLock()
	defer te.mu.RUnlock()
	var result []*Template
	for _, id := range te.categories[category] {
		if tpl, ok := te.templates[id]; ok {
			result = append(result, tpl)
		}
	}
	return result
}

func (te *TemplateEngine) ListAll() []*Template {
	te.mu.RLock()
	defer te.mu.RUnlock()
	result := make([]*Template, 0, len(te.templates))
	for _, tpl := range te.templates {
		result = append(result, tpl)
	}
	return result
}

func (te *TemplateEngine) Count() int {
	te.mu.RLock()
	defer te.mu.RUnlock()
	return len(te.templates)
}

func (te *TemplateEngine) CountBySeverity() map[string]int {
	te.mu.RLock()
	defer te.mu.RUnlock()
	counts := make(map[string]int)
	for _, tpl := range te.templates {
		counts[tpl.Severity]++
	}
	return counts
}

func (te *TemplateEngine) RunTemplate(tpl *Template, target string) *TemplateResult {
	client := NewHTTPClient(10)
	result := &TemplateResult{
		TemplateID:   tpl.ID,
		TemplateName: tpl.Name,
		Target:       target,
		Severity:     tpl.Severity,
		Description:  tpl.Description,
		Extracted:    make(map[string]string),
	}

	for _, req := range tpl.Requests {
		for _, path := range req.Path {
			url := target + path

			var httpResp *http.Response
			var body []byte
			var err error

			switch strings.ToUpper(req.Method) {
			case "GET":
				httpResp, body, err = client.Get(url)
			case "POST":
				contentType := "application/x-www-form-urlencoded"
				if ct, ok := req.Headers["Content-Type"]; ok {
					contentType = ct
				}
				httpResp, body, err = client.Post(url, contentType, strings.NewReader(req.Body))
			default:
				httpResp, body, err = client.Get(url)
			}

			if err != nil || httpResp == nil {
				continue
			}

			tplResp := &TemplateHTTPResponse{
				StatusCode: httpResp.StatusCode,
				Body:       body,
				Headers:    httpResp.Header,
			}

			for _, matcher := range req.Matchers {
				if matchTemplate(matcher, tplResp) {
					result.Matched = true
				}
			}

			for _, extractor := range req.Extractors {
				if val := extractFromResponse(extractor, tplResp); val != "" {
					result.Extracted[extractor.Name] = val
				}
			}
		}
	}

	return result
}

func matchTemplate(m TemplateMatcher, resp *TemplateHTTPResponse) bool {
	body := string(resp.Body)
	switch m.Type {
	case "status":
		for _, s := range m.Status {
			if resp.StatusCode == s {
				return true
			}
		}
	case "word":
		for _, w := range m.Words {
			if strings.Contains(body, w) {
				return true
			}
		}
	case "regex":
		for _, r := range m.Regex {
			matched, _ := regexp.MatchString(r, body)
			if matched {
				return true
			}
		}
	}
	return false
}

func extractFromResponse(e Extractor, resp *TemplateHTTPResponse) string {
	body := string(resp.Body)
	switch e.Type {
	case "regex":
		for _, r := range e.Regex {
			re, err := regexp.Compile(r)
			if err != nil {
				continue
			}
			matches := re.FindStringSubmatch(body)
			if len(matches) > e.Group {
				return matches[e.Group]
			}
		}
	}
	return ""
}

func PrintTemplateStats() {
	te := GlobalTemplateEngine
	counts := te.CountBySeverity()
	total := te.Count()

	fmt.Printf("\n  %sQaher Template Engine%s\n", Bold+Cyan, Reset)
	fmt.Printf("  %s\n", strings.Repeat("═", 50))
	fmt.Printf("  Total Templates: %d\n", total)
	for sev, count := range counts {
		color := Green
		switch sev {
		case "critical":
			color = Red
		case "high":
			color = RedTeam["crimson"]
		case "medium":
			color = Yellow
		case "low":
			color = Cyan
		}
		fmt.Printf("  %s%s: %d%s\n", color, strings.ToUpper(sev), count, Reset)
	}
	fmt.Printf("  Categories: %d\n", len(te.categories))
	fmt.Println()
}
