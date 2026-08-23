package scanner

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCheckSecurityHeaders_AllPresent(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-XSS-Protection", "1; mode=block")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Permissions-Policy", "camera=()")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		w.Header().Set("Set-Cookie", "session=abc; HttpOnly; Secure; SameSite=Lax")
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	host := strings.TrimPrefix(ts.URL, "https://")
	report := CheckSecurityHeaders(host, 5)
	if report == nil {
		t.Fatal("expected report, got nil")
	}
	if report.Grade != "A" {
		t.Errorf("expected grade A, got %s", report.Grade)
	}
	if report.Score < 80 {
		t.Errorf("expected score >= 80, got %d", report.Score)
	}
}

func TestCheckSecurityHeaders_Missing(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	host := strings.TrimPrefix(ts.URL, "https://")
	report := CheckSecurityHeaders(host, 5)
	if report == nil {
		t.Fatal("expected report, got nil")
	}
	if report.Grade != "F" {
		t.Errorf("expected grade F, got %s", report.Grade)
	}
	if report.Score != 0 {
		t.Errorf("expected score 0, got %d", report.Score)
	}
}

func TestCheckSecurityHeaders_Partial(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	host := strings.TrimPrefix(ts.URL, "https://")
	report := CheckSecurityHeaders(host, 5)
	if report == nil {
		t.Fatal("expected report, got nil")
	}
	if report.Grade == "A" {
		t.Errorf("expected grade lower than A, got A")
	}
}

func TestCheckSecurityHeaders_HSTS(t *testing.T) {
	ts1 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.WriteHeader(http.StatusOK)
	}))
	defer ts1.Close()

	host := strings.TrimPrefix(ts1.URL, "https://")
	report := CheckSecurityHeaders(host, 5)
	if report == nil {
		t.Fatal("expected report, got nil")
	}
	var hstsResult *HeaderResult
	for _, r := range report.Results {
		if r.Header == "Strict-Transport-Security" {
			hstsResult = &r
			break
		}
	}
	if hstsResult == nil {
		t.Fatal("expected HSTS result")
	}
	if !hstsResult.Present {
		t.Error("expected HSTS present")
	}

	ts2 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "invalid")
		w.WriteHeader(http.StatusOK)
	}))
	defer ts2.Close()

	host2 := strings.TrimPrefix(ts2.URL, "https://")
	report2 := CheckSecurityHeaders(host2, 5)
	if report2 == nil {
		t.Fatal("expected report, got nil")
	}
	var hstsResult2 *HeaderResult
	for _, r := range report2.Results {
		if r.Header == "Strict-Transport-Security" {
			hstsResult2 = &r
			break
		}
	}
	if hstsResult2 == nil {
		t.Fatal("expected HSTS result")
	}
	if !hstsResult2.Present {
		t.Error("expected HSTS present even with invalid value")
	}
	if hstsResult2.Issue == "" {
		t.Error("expected issue for weak HSTS value")
	}
}
