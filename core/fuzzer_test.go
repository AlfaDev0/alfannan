package core

import (
	"strings"
	"testing"
)

func TestParsePositionsNoPositions(t *testing.T) {
	template := "https://example.com/api/users?id=1"
	result, positions := ParsePositions(template)

	if result != template {
		t.Errorf("expected unchanged template, got: %s", result)
	}
	if len(positions) != 0 {
		t.Errorf("expected 0 positions, got %d", len(positions))
	}
}

func TestParsePositionsSingle(t *testing.T) {
	template := "https://example.com/api/§id§"
	result, positions := ParsePositions(template)

	expected := "https://example.com/api/id"
	if result != expected {
		t.Errorf("expected %q, got %q", expected, result)
	}
	if len(positions) != 1 {
		t.Fatalf("expected 1 position, got %d", len(positions))
	}
	if positions[0].Start != 24 || positions[0].End != 26 {
		t.Errorf("expected position (24,26), got (%d,%d)", positions[0].Start, positions[0].End)
	}
}

func TestParsePositionsMultiple(t *testing.T) {
	template := "§a§-§b§"
	result, positions := ParsePositions(template)

	if result != "a-b" {
		t.Errorf("expected 'a-b', got %q", result)
	}
	if len(positions) != 2 {
		t.Fatalf("expected 2 positions, got %d", len(positions))
	}
}

func TestApplyPayloads(t *testing.T) {
	base := "https://example.com?id="
	positions := []FuzzPosition{{Start: 23, End: 23}}
	payloads := []string{"1", "2", "3"}

	results := ApplyPayloads(base, positions, payloads)
	if len(results) != 3 {
		t.Fatalf("expected 3 results, got %d", len(results))
	}
	if results[0] != "https://example.com?id=1" {
		t.Errorf("expected id=1, got %s", results[0])
	}
}

func TestSniper(t *testing.T) {
	base := "§x§-§y§"
	_, positions := ParsePositions(base)
	payloads := []string{"1", "2"}

	results := Sniper(base, positions, payloads)
	// 2 positions × 2 payloads = 4 results
	if len(results) != 4 {
		t.Fatalf("expected 4 sniper results, got %d", len(results))
	}
}

func TestBatteringRam(t *testing.T) {
	base := "§x§-§y§"
	_, positions := ParsePositions(base)
	payloads := []string{"A", "B"}

	results := BatteringRam(base, positions, payloads)
	if len(results) != 2 {
		t.Fatalf("expected 2 battering ram results, got %d", len(results))
	}
	for _, r := range results {
		if !strings.Contains(r.URL, r.Payload) {
			t.Errorf("expected URL to contain payload %q, got %q", r.Payload, r.URL)
		}
	}
}

func TestNewFuzzer(t *testing.T) {
	f := NewFuzzer(WithConcurrency(5), WithDelay(100))
	if f.maxConcurrent != 5 {
		t.Errorf("expected concurrency 5, got %d", f.maxConcurrent)
	}
	if f.delay != 100 {
		t.Errorf("expected delay 100, got %d", f.delay)
	}
}

func TestFuzzerStop(t *testing.T) {
	f := NewFuzzer()
	if f.IsStopped() {
		t.Error("expected not stopped initially")
	}
	f.Stop()
	if !f.IsStopped() {
		t.Error("expected stopped after Stop()")
	}
}
