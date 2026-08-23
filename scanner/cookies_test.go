package scanner

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAnalyzeCookies_Secure(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{
			Name:     "session",
			Value:    "abc123",
			Secure:   true,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
			Path:     "/",
		})
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	results := AnalyzeCookies(ts.URL, 5)
	if len(results) != 1 {
		t.Fatalf("expected 1 cookie result, got %d", len(results))
	}
	r := results[0]
	if !r.Secure {
		t.Error("expected Secure flag")
	}
	if !r.HttpOnly {
		t.Error("expected HttpOnly flag")
	}
	if r.Score != 100 {
		t.Errorf("expected score 100, got %d", r.Score)
	}
	if len(r.Issues) != 0 {
		t.Errorf("expected no issues, got %v", r.Issues)
	}
}

func TestAnalyzeCookies_Insecure(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{
			Name:  "test",
			Value: "value",
		})
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	results := AnalyzeCookies(ts.URL, 5)
	if len(results) != 1 {
		t.Fatalf("expected 1 cookie result, got %d", len(results))
	}
	r := results[0]
	if r.Secure {
		t.Error("expected no Secure flag")
	}
	if r.HttpOnly {
		t.Error("expected no HttpOnly flag")
	}
	if r.Score == 100 {
		t.Error("expected score < 100 for insecure cookie")
	}
}

func TestAnalyzeCookies_Sensitive(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{
			Name:     "session",
			Value:    "abc123",
			Secure:   true,
			HttpOnly: true,
		})
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	results := AnalyzeCookies(ts.URL, 5)
	if len(results) != 1 {
		t.Fatalf("expected 1 cookie result, got %d", len(results))
	}
	r := results[0]
	if r.Score == 100 {
		t.Error("expected score < 100 for missing SameSite on session cookie")
	}
	foundSameSiteIssue := false
	for _, issue := range r.Issues {
		if issue == "Missing SameSite attribute on session cookie" {
			foundSameSiteIssue = true
			break
		}
	}
	if !foundSameSiteIssue {
		t.Error("expected 'Missing SameSite attribute on session cookie' issue")
	}
}

func TestAnalyzeCookies_Multiple(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{
			Name:     "session",
			Value:    "abc",
			Secure:   true,
			HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
			Path:     "/",
		})
		http.SetCookie(w, &http.Cookie{
			Name:  "tracking",
			Value: "id123",
		})
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	results := AnalyzeCookies(ts.URL, 5)
	if len(results) != 2 {
		t.Fatalf("expected 2 cookie results, got %d", len(results))
	}
}
