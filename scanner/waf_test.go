package scanner

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDetectWAF_Cloudflare(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "cloudflare")
		w.Header().Set("CF-Ray", "abc123")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	old := http.DefaultTransport
	http.DefaultTransport = &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	defer func() { http.DefaultTransport = old }()

	results := DetectWAF(server.Listener.Addr().String(), 5)

	var found bool
	for _, r := range results {
		if r.Name == "Cloudflare" && r.Detected {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected Cloudflare WAF detection, got %+v", results)
	}
}

func TestDetectWAF_AWS(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Amzn-RequestId", "abc123")
		w.Header().Set("X-Amzn-Trace-Id", "root=xyz")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	old := http.DefaultTransport
	http.DefaultTransport = &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	defer func() { http.DefaultTransport = old }()

	results := DetectWAF(server.Listener.Addr().String(), 5)

	var found bool
	for _, r := range results {
		if r.Name == "AWS WAF" && r.Detected {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected AWS WAF detection, got %+v", results)
	}
}

func TestDetectWAF_None(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Custom", "nothing")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	old := http.DefaultTransport
	http.DefaultTransport = &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	defer func() { http.DefaultTransport = old }()

	results := DetectWAF(server.Listener.Addr().String(), 5)

	if len(results) != 0 {
		t.Errorf("expected 0 WAF results, got %d: %+v", len(results), results)
	}
}
