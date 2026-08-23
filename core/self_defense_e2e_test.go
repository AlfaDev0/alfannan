package core

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"
)

func recoveryMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				http.Error(w, "internal server error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func startMinimalTestServer(t *testing.T, addr string) {
	mux := http.NewServeMux()
	EnterpriseAPIMux = mux

	mux.HandleFunc("/api/v1/self-defense/stats", handleSelfDefenseStats)
	mux.HandleFunc("/api/v1/health", handleHealthJSON)
	mux.HandleFunc("/livez", handleLivez)
	mux.HandleFunc("/readyz", handleReadyz)
	mux.HandleFunc("/metrics", handleMetrics)

	panicHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic("test panic")
	})
	mux.Handle("/panic-test", recoveryMiddleware(panicHandler))

	server := &http.Server{Addr: addr, Handler: mux}

	go func() {
		server.ListenAndServe()
	}()

	t.Cleanup(func() {
		server.Close()
	})
}

func TestE2E_SelfDefenseStats(t *testing.T) {
	addr := "127.0.0.1:18999"
	startMinimalTestServer(t, addr)
	time.Sleep(200 * time.Millisecond)

	url := fmt.Sprintf("http://%s/api/v1/self-defense/stats", addr)
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	var result map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatalf("json decode: %v", err)
	}

	total, ok := result["total"].(float64)
	if !ok {
		t.Fatal("missing 'total' in response")
	}
	if int(total) < 100 {
		t.Errorf("expected at least 100 engines, got %d", int(total))
	}

	groups, ok := result["groups"].(map[string]interface{})
	if !ok {
		t.Fatal("missing 'groups' in response")
	}
	if len(groups) == 0 {
		t.Error("expected at least one group")
	}
}

func TestHealthEndpoint(t *testing.T) {
	addr := "127.0.0.1:18998"
	startMinimalTestServer(t, addr)
	time.Sleep(200 * time.Millisecond)

	url := fmt.Sprintf("http://%s/api/v1/health", addr)
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}

	var body map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("json decode: %v", err)
	}

	if body["status"] != "ok" {
		t.Errorf("expected status 'ok', got %v", body["status"])
	}
	if _, ok := body["version"]; !ok {
		t.Error("missing version")
	}
	if _, ok := body["uptime"]; !ok {
		t.Error("missing uptime")
	}
	if _, ok := body["engine_count"]; !ok {
		t.Error("missing engine_count")
	}
}

func TestPanicRecoveryMiddleware(t *testing.T) {
	addr := "127.0.0.1:18997"
	startMinimalTestServer(t, addr)
	time.Sleep(200 * time.Millisecond)

	url := fmt.Sprintf("http://%s/panic-test", addr)
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected 500 for panic, got %d", resp.StatusCode)
	}
}

func TestLivezEndpoint(t *testing.T) {
	addr := "127.0.0.1:18996"
	startMinimalTestServer(t, addr)
	time.Sleep(200 * time.Millisecond)

	resp, err := http.Get(fmt.Sprintf("http://%s/livez", addr))
	if err != nil {
		t.Fatalf("GET /livez: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
}

func TestReadyzEndpoint(t *testing.T) {
	addr := "127.0.0.1:18995"
	startMinimalTestServer(t, addr)
	ready.Store(true)
	time.Sleep(200 * time.Millisecond)

	resp, err := http.Get(fmt.Sprintf("http://%s/readyz", addr))
	if err != nil {
		t.Fatalf("GET /readyz: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
}

func TestMetricsEndpoint(t *testing.T) {
	addr := "127.0.0.1:18994"
	startMinimalTestServer(t, addr)
	time.Sleep(200 * time.Millisecond)

	resp, err := http.Get(fmt.Sprintf("http://%s/metrics", addr))
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
}
