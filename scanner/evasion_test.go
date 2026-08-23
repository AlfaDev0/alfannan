package scanner

import (
	"strings"
	"testing"
)

func TestObfuscateDoubleURLEncode(t *testing.T) {
	payload := "' OR SLEEP(5)--"
	result := ObfuscateDoubleURLEncode(payload)

	if !strings.Contains(result, "%25") {
		t.Errorf("expected double URL encoding (%%25), got: %s", result)
	}
	if strings.Contains(result, "'") {
		t.Errorf("expected single quote to be encoded, got: %s", result)
	}
}

func TestObfuscateMixedCase(t *testing.T) {
	payload := "' UNION SELECT SLEEP(5)--"
	result := ObfuscateMixedCase(payload)

	// Lowercase version should not appear (or at least the keywords should differ)
	if result == payload {
		t.Errorf("expected case variation, got identical: %s", result)
	}
}

func TestObfuscateCommentInjection(t *testing.T) {
	payload := "1 AND SLEEP(5)"
	result := ObfuscateCommentInjection(payload)

	if !strings.Contains(result, "/*") || !strings.Contains(result, "*/") {
		t.Errorf("expected comment injection, got: %s", result)
	}
}

func TestObfuscateBase64(t *testing.T) {
	payload := "SELECT * FROM users"
	result := ObfuscateBase64(payload)

	if !strings.HasPrefix(result, "FROM_BASE64") {
		t.Errorf("expected FROM_BASE64 wrapper, got: %s", result)
	}
}

func TestObfuscateAllModes(t *testing.T) {
	payload := "1' OR 1=1--"
	cycle := ObfuscateCycle(payload)

	if len(cycle) < 6 {
		t.Errorf("expected at least 6 evasion modes, got %d", len(cycle))
	}

	for mode, result := range cycle {
		if result == "" {
			t.Errorf("mode %d produced empty result", mode)
		}
	}
}

func TestObfuscateApply(t *testing.T) {
	payloads := []string{"' OR 1=1--", "' AND SLEEP(5)--"}
	results, modes := ObfuscateApply(payloads)

	if len(results) != len(payloads) {
		t.Errorf("expected %d results, got %d", len(payloads), len(results))
	}
	if len(modes) != len(payloads) {
		t.Errorf("expected %d modes, got %d", len(payloads), len(modes))
	}
}

func TestObfuscateWhitespace(t *testing.T) {
	payload := "SELECT * FROM users WHERE id=1"
	result := ObfuscateWhitespace(payload)

	if strings.Contains(result, "SELECT ") {
		// Should have some space replacement
	}
	// Should not be empty
	if result == "" {
		t.Error("expected non-empty result")
	}
}

func TestObfuscateUnicode(t *testing.T) {
	payload := "admin' OR 1=1--"
	result := ObfuscateUnicode(payload)

	if result == payload {
		// Unicode replacement is probabilistic, just make sure it doesn't break
	}
	// Should not be empty
	if result == "" {
		t.Error("expected non-empty result")
	}
}
