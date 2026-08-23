package core

import (
	"net/http"
	"strings"
	"testing"
)

func TestRandomUserAgent(t *testing.T) {
	ua := RandomUserAgent()
	if ua == "" {
		t.Fatal("expected non-empty user agent")
	}
	if !strings.Contains(ua, "Mozilla") {
		t.Errorf("expected Mozilla UA, got: %s", ua)
	}
}

func TestNewHTTPClient(t *testing.T) {
	c := NewHTTPClient(10)
	if c == nil {
		t.Fatal("expected non-nil client")
	}
	if c.client == nil {
		t.Fatal("expected non-nil http client")
	}
	if c.timeout == 0 {
		t.Error("expected non-zero timeout")
	}
}

func TestNewPooledClient(t *testing.T) {
	c := NewPooledClient(10, 50)
	if c == nil {
		t.Fatal("expected non-nil client")
	}
	transport := c.client.Transport.(*http.Transport)
	if transport.MaxIdleConns != 50 {
		t.Errorf("expected MaxIdleConns=50, got %d", transport.MaxIdleConns)
	}
}
