package scanner

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDetectTechnologies_Apache(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Apache/2.4.41")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	results := DetectTechnologies(server.Listener.Addr().String(), 5)

	var found bool
	for _, r := range results {
		if r.Name == "Apache" && r.Certainty >= 70 {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected Apache, got %+v", results)
	}
}

func TestDetectTechnologies_Nginx(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.18.0")
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	results := DetectTechnologies(server.Listener.Addr().String(), 5)

	var found bool
	for _, r := range results {
		if r.Name == "nginx" && r.Certainty >= 70 {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected nginx, got %+v", results)
	}
}

func TestDetectTechnologies_WordPress(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("<html><head><link rel='stylesheet' href='/wp-content/themes/style.css'></head></html>"))
	}))
	defer server.Close()

	results := DetectTechnologies(server.Listener.Addr().String(), 5)

	var found bool
	for _, r := range results {
		if r.Name == "WordPress" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected WordPress, got %+v", results)
	}
}

func TestDetectTechnologies_Multiple(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Apache/2.4.41")
		w.Header().Set("X-Powered-By", "PHP/7.4.0")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("<html><head><link rel='stylesheet' href='/wp-content/themes/style.css'></head></html>"))
	}))
	defer server.Close()

	results := DetectTechnologies(server.Listener.Addr().String(), 5)

	techs := map[string]bool{"Apache": false, "PHP": false, "WordPress": false}
	for _, r := range results {
		if _, ok := techs[r.Name]; ok {
			techs[r.Name] = true
		}
	}
	for name, found := range techs {
		if !found {
			t.Errorf("expected %s, got %+v", name, results)
		}
	}
}
