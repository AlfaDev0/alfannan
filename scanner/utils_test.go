package scanner

import (
	"testing"
	"time"
)

func TestTimeoutDuration(t *testing.T) {
	tests := []struct {
		seconds  int
		expected time.Duration
	}{
		{0, 0},
		{1, time.Second},
		{5, 5 * time.Second},
		{30, 30 * time.Second},
		{60, time.Minute},
	}
	for _, tc := range tests {
		got := timeoutDuration(tc.seconds)
		if got != tc.expected {
			t.Errorf("timeoutDuration(%d) = %v, want %v", tc.seconds, got, tc.expected)
		}
	}
}
