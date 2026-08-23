package scanner

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDetectSSRF_NoDetection(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("OK"))
	}))
	defer ts.Close()

	results := DetectSSRF(ts.URL, 5)
	if len(results) != 0 {
		t.Errorf("expected 0 results, got %d", len(results))
	}
}

func TestDetectSSRF_Redirect(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "http://169.254.169.254/latest/meta-data/")
		w.WriteHeader(http.StatusFound)
	}))
	defer ts.Close()

	results := DetectSSRF(ts.URL, 5)
	if len(results) == 0 {
		t.Fatal("expected SSRF detection")
	}
	if !results[0].Detected {
		t.Error("expected detected true")
	}
	if results[0].Evidence == "" {
		t.Error("expected evidence string")
	}
}
