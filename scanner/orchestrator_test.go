package scanner

import (
	"testing"
)

func TestNewScanSession(t *testing.T) {
	s := NewScanSession("example.com", true, []string{"sqli", "xss"})
	if s == nil {
		t.Fatal("expected non-nil session")
	}
	if s.Target != "example.com" {
		t.Errorf("expected target example.com, got %s", s.Target)
	}
	if !s.Deep {
		t.Error("expected deep=true")
	}
	if len(s.Exploit) != 2 {
		t.Errorf("expected 2 exploit types, got %d", len(s.Exploit))
	}
}

func TestScanSessionResolveError(t *testing.T) {
	s := NewScanSession("invalid-target-that-does-not-exist.local", false, nil)
	// just ensure it doesn't panic
	_ = s.Resolve()
}

func TestScanSessionPhases(t *testing.T) {
	s := NewScanSession("localhost", false, nil)
	s.Deep = false
	_ = s
}
