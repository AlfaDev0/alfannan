package scanner

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCrawlDomain_SinglePage(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `
			<html>
			<body>
				<a href="/page1">Link 1</a>
				<a href="/page2">Link 2</a>
				<form method="POST" action="/search">
					<input name="q" type="text" />
					<input type="submit" />
				</form>
			</body>
			</html>
		`)
	}))
	defer server.Close()

	result := CrawlDomain(server.URL, 0, 10)
	if result == nil {
		t.Fatalf("CrawlDomain returned nil")
	}

	if len(result.Forms) == 0 {
		t.Errorf("expected at least 1 form, got %d", len(result.Forms))
	}

	if len(result.Forms) > 0 {
		form := result.Forms[0]
		if form.Method != "POST" {
			t.Errorf("expected POST method, got %s", form.Method)
		}
		if len(form.Fields) == 0 {
			t.Errorf("expected form fields, got %d", len(form.Fields))
		}
	}
}

func TestCrawlDomain_MultiLevel(t *testing.T) {
	pageCount := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pageCount++
		w.Header().Set("Content-Type", "text/html")
		if r.URL.Path == "/" {
			fmt.Fprint(w, `
				<html>
				<body>
					<a href="/level1">Level 1</a>
				</body>
				</html>
			`)
		} else if r.URL.Path == "/level1" {
			fmt.Fprint(w, `
				<html>
				<body>
					<a href="/level2">Level 2</a>
				</body>
				</html>
			`)
		} else {
			fmt.Fprint(w, `<html><body>End</body></html>`)
		}
	}))
	defer server.Close()

	result := CrawlDomain(server.URL, 2, 10)
	if result == nil {
		t.Fatalf("CrawlDomain returned nil")
	}

	if len(result.URLs) < 2 {
		t.Errorf("expected at least 2 URLs, got %d", len(result.URLs))
	}
}

func TestExtractParameters(t *testing.T) {
	urls := []string{
		"http://example.com?id=1&name=test",
		"http://example.com?id=2&category=books",
	}

	params := ExtractParameters(urls)
	if params == nil {
		t.Fatalf("ExtractParameters returned nil")
	}

	if _, exists := params["id"]; !exists {
		t.Errorf("expected 'id' parameter")
	}
	if _, exists := params["name"]; !exists {
		t.Errorf("expected 'name' parameter")
	}
	if _, exists := params["category"]; !exists {
		t.Errorf("expected 'category' parameter")
	}
}
