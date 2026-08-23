package scanner

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDetectSSTI_NoDetection(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("Hello, World!"))
	}))
	defer ts.Close()

	results := DetectSSTI(ts.URL, 5)
	if len(results) != 0 {
		t.Errorf("expected 0 results, got %d", len(results))
	}
}

func TestDetectSSTI_Detected(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, vals := range r.URL.Query() {
			for _, val := range vals {
				if strings.Contains(val, "7*7") {
					w.Write([]byte(fmt.Sprintf("Result: 49")))
					return
				}
			}
		}
		w.Write([]byte("OK"))
	}))
	defer ts.Close()

	results := DetectSSTI(ts.URL, 5)
	if len(results) == 0 {
		t.Fatal("expected SSTI detection")
	}
	if !results[0].Detected {
		t.Error("expected detected true")
	}
}
