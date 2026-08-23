package scanner

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDetectClickjacking_Protected(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "DENY")
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	results := DetectClickjacking(ts.URL, 5)
	if len(results) != 0 {
		t.Errorf("expected 0 results (not vulnerable), got %d", len(results))
	}
}

func TestDetectClickjacking_Vulnerable(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	results := DetectClickjacking(ts.URL, 5)
	if len(results) == 0 {
		t.Fatal("expected vulnerability detection")
	}
	if !results[0].Vulnerable {
		t.Error("expected vulnerable true")
	}
}

func TestDetectClickjacking_CSPProtected(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "frame-ancestors 'self'")
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	results := DetectClickjacking(ts.URL, 5)
	if len(results) != 0 {
		t.Errorf("expected 0 results (CSP protected), got %d", len(results))
	}
}
