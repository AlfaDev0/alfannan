package ml

import (
	"testing"
)

func TestGetAdvancedWAFSamples_NonEmpty(t *testing.T) {
	samples := GetAdvancedWAFSamples()
	if len(samples) < 90 {
		t.Errorf("expected at least 90 samples, got %d", len(samples))
	}
}

func TestGetAdvancedWAFSamples_UniquePayloads(t *testing.T) {
	samples := GetAdvancedWAFSamples()
	seen := make(map[string]int)
	for _, s := range samples {
		seen[s.Payload]++
	}
	dupCount := 0
	for p, c := range seen {
		if c > 1 {
			dupCount++
			t.Logf("duplicate payload (x%d): %s", c, p)
		}
	}
	if dupCount > 3 {
		t.Errorf("expected at most 3 duplicates, found %d", dupCount)
	}
}

func TestGetAdvancedWAFSamples_ValidWAFTypes(t *testing.T) {
	samples := GetAdvancedWAFSamples()
	for _, s := range samples {
		if s.WAFType < 0 || s.WAFType > 4 {
			t.Errorf("sample has invalid WAFType %d: %s", s.WAFType, s.Payload[:min(30, len(s.Payload))])
		}
	}
}

func TestGetAdvancedWAFSamples_AllBypass(t *testing.T) {
	samples := GetAdvancedWAFSamples()
	for _, s := range samples {
		if !s.Bypass {
			t.Errorf("expected all samples to be bypasses, got %s", s.Technique)
		}
	}
}

func TestGetAdvancedWAFSamples_HasTechnique(t *testing.T) {
	samples := GetAdvancedWAFSamples()
	for _, s := range samples {
		if s.Technique == "" {
			t.Errorf("sample missing technique: %s", s.Payload[:min(30, len(s.Payload))])
		}
	}
}

func TestGetAdvancedWAFSamples_TechniqueCategories(t *testing.T) {
	samples := GetAdvancedWAFSamples()
	techniques := make(map[string]int)
	for _, s := range samples {
		techniques[s.Technique]++
	}
	t.Logf("found %d unique techniques", len(techniques))
	if len(techniques) < 20 {
		t.Errorf("expected at least 20 unique technique names, got %d", len(techniques))
	}
}

func TestGetAdvancedWAFSamples_SampleDistribution(t *testing.T) {
	samples := GetAdvancedWAFSamples()
	wafCounts := make(map[int]int)
	for _, s := range samples {
		wafCounts[s.WAFType]++
	}
	t.Logf("WAF type distribution: %v", wafCounts)
	if len(wafCounts) < 3 {
		t.Errorf("expected samples from at least 3 WAF types, got %d", len(wafCounts))
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
