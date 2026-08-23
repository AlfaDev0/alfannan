package scanner

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestEvaluateCSP_NoCSP(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	result := EvaluateCSP(ts.URL, 5)
	if result == nil {
		t.Fatal("expected result, got nil")
	}
	if result.HasCSP {
		t.Error("expected HasCSP false")
	}
	if result.Score != 0 {
		t.Errorf("expected score 0, got %d", result.Score)
	}
	if result.Grade != "F" {
		t.Errorf("expected grade F, got %s", result.Grade)
	}
	if len(result.MissingDirectives) == 0 {
		t.Error("expected missing directives list to be populated")
	}
}

func TestEvaluateCSP_Good(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy",
			"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; "+
				"connect-src 'self'; font-src 'self'; object-src 'none'; media-src 'self'; "+
				"frame-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'self'")
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	result := EvaluateCSP(ts.URL, 5)
	if result == nil {
		t.Fatal("expected result, got nil")
	}
	if !result.HasCSP {
		t.Error("expected HasCSP true")
	}
	if result.UnsafeInline {
		t.Error("expected no unsafe-inline")
	}
	if result.WildcardSources {
		t.Error("expected no wildcard sources")
	}
	if result.Grade != "A" {
		t.Errorf("expected grade A, got %s", result.Grade)
	}
}

func TestEvaluateCSP_UnsafeInline(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'unsafe-inline' 'self'")
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	result := EvaluateCSP(ts.URL, 5)
	if result == nil {
		t.Fatal("expected result, got nil")
	}
	if !result.UnsafeInline {
		t.Error("expected unsafe-inline flag")
	}
}

func TestEvaluateCSP_Wildcard(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src *")
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	result := EvaluateCSP(ts.URL, 5)
	if result == nil {
		t.Fatal("expected result, got nil")
	}
	if !result.WildcardSources {
		t.Error("expected wildcard sources flag")
	}
}

func TestEvaluateCSP_MissingDirectives(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'")
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	result := EvaluateCSP(ts.URL, 5)
	if result == nil {
		t.Fatal("expected result, got nil")
	}
	if len(result.MissingDirectives) == 0 {
		t.Error("expected missing directives")
	}
}
