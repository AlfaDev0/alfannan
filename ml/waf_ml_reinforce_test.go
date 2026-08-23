package ml

import (
	"strings"
	"testing"
)

func TestNewRLFeedbackLoop(t *testing.T) {
	rl := NewRLFeedbackLoop()
	if rl == nil {
		t.Fatal("expected non-nil RLFeedbackLoop")
	}
	if rl.Epsilon <= 0 {
		t.Error("expected positive epsilon")
	}
	if rl.Gamma <= 0 {
		t.Error("expected positive gamma")
	}
	if rl.LearningRate <= 0 {
		t.Error("expected positive learning rate")
	}
}

func TestRLFeedbackLoop_ChooseAction(t *testing.T) {
	rl := NewRLFeedbackLoop()
	state := RLState{
		WAFType:       1,
		LastBlocked:   true,
		Consecutive:   2,
		PayloadLength: 50,
		EncodeDepth:   1,
	}
	action := rl.ChooseAction(state)
	if action == "" {
		t.Fatal("expected non-empty action")
	}
	t.Logf("selected action: %s", action)

	validActions := false
	for _, tr := range rlTransforms {
		if tr == action {
			validActions = true
			break
		}
	}
	if !validActions {
		t.Errorf("action %s not in transforms list", action)
	}
}

func TestRLFeedbackLoop_ApplyTransform(t *testing.T) {
	rl := NewRLFeedbackLoop()
	payload := "' OR 1=1--"

	for _, action := range rlTransforms {
		result := rl.ApplyTransform(payload, action)
		t.Logf("transform %s -> %q", action, result)
	}
}

func TestRLFeedbackLoop_ApplyTransform_KeyOnes(t *testing.T) {
	rl := NewRLFeedbackLoop()

	tests := []struct {
		action  string
		input   string
		check   func(string) bool
	}{
		{"space2comment", "' OR 1=1--", func(s string) bool { return strings.Contains(s, "/**/") }},
		{"equaltolike", "' OR 1=1--", func(s string) bool { return strings.Contains(s, "LIKE") }},
		{"between", "' OR 1 > 1--", func(s string) bool { return strings.Contains(s, "BETWEEN") }},
		{"double_encode", "test", func(s string) bool { return strings.Contains(s, "%") }},
		{"mixed_case", "select", func(s string) bool { return s != "select" }},
	}

	for _, tt := range tests {
		t.Run(tt.action, func(t *testing.T) {
			result := rl.ApplyTransform(tt.input, tt.action)
			if !tt.check(result) {
				t.Errorf("transform %s on %q produced %q", tt.action, tt.input, result)
			}
		})
	}
}

func TestRLFeedbackLoop_ComputeReward(t *testing.T) {
	rl := NewRLFeedbackLoop()

	rewardPass := rl.ComputeReward("good payload", false, 0)
	if rewardPass <= 0 {
		t.Errorf("expected positive reward for bypass, got %f", rewardPass)
	}

	rewardBlock := rl.ComputeReward("bad payload", true, 0)
	if rewardBlock >= 0 {
		t.Errorf("expected negative reward for block, got %f", rewardBlock)
	}
}

func TestRLFeedbackLoop_Update(t *testing.T) {
	rl := NewRLFeedbackLoop()
	state := RLState{WAFType: 1, LastBlocked: true, Consecutive: 1, PayloadLength: 30, EncodeDepth: 0}
	nextState := RLState{WAFType: 1, LastBlocked: false, Consecutive: 0, PayloadLength: 40, EncodeDepth: 1}

	prevQSize := len(rl.QTable)

	rl.Update(state, "space2comment", 1.0, nextState)

	if len(rl.QTable) < prevQSize+1 {
		t.Error("expected Q-table to grow after update")
	}
	if rl.TotalAttempts != 1 {
		t.Errorf("expected 1 attempt, got %d", rl.TotalAttempts)
	}
}

func TestRLFeedbackLoop_TrainEpisode(t *testing.T) {
	rl := NewRLFeedbackLoop()
	simulateBlock := func(p string) bool {
		return strings.Contains(p, "'") || strings.Contains(p, " ")
	}

	result := rl.TrainEpisode("' OR 1=1--", 0, simulateBlock)
	if result.Original == "" {
		t.Fatal("expected original payload")
	}
	t.Logf("train: original=%s transform=%s blocked=%v score=%f",
		result.Original, result.Transform, result.Blocked, result.Score)
}

func TestRLFeedbackLoop_RunTrainingCycle(t *testing.T) {
	rl := NewRLFeedbackLoop()
	payloads := []string{"' OR 1=1--", "<script>alert(1)</script>", "../../etc/passwd"}
	simulateBlock := func(p string) bool {
		return strings.Contains(p, "'") || strings.Contains(p, "<script")
	}

	results := rl.RunTrainingCycle(payloads, 0, 2, simulateBlock)
	if len(results) != 6 {
		t.Errorf("expected 6 results (3 payloads * 2 epochs), got %d", len(results))
	}
}

func TestRLFeedbackLoop_GenerateOptimalBypass(t *testing.T) {
	rl := NewRLFeedbackLoop()
	simulateBlock := func(p string) bool {
		return strings.Contains(p, " ")
	}

	bypass := rl.GenerateOptimalBypass("' OR 1=1--", 1, simulateBlock)
	if bypass == "" {
		t.Fatal("expected non-empty bypass")
	}
	t.Logf("optimal bypass: %s", bypass)
}

func TestRLFeedbackLoop_GetStats(t *testing.T) {
	rl := NewRLFeedbackLoop()
	stats := rl.GetStats()
	if stats == nil {
		t.Fatal("expected non-nil stats")
	}
	if _, ok := stats["episode"]; !ok {
		t.Error("expected episode in stats")
	}
	if _, ok := stats["success_rate"]; !ok {
		t.Error("expected success_rate in stats")
	}
	if _, ok := stats["qtable_size"]; !ok {
		t.Error("expected qtable_size in stats")
	}
}

func TestSimulateWAFBlock(t *testing.T) {
	blocked := SimulateWAFBlock("' OR 1=1--", 1)
	_ = blocked

	notBlocked := SimulateWAFBlock("hello world", 0)
	_ = notBlocked
}

func TestRLTransformsList(t *testing.T) {
	if len(rlTransforms) == 0 {
		t.Fatal("expected non-empty transforms list")
	}
	expected := []string{
		"url_encode", "double_encode", "unicode_encode", "hex_encode",
		"base64_wrap", "comment_inject", "case_variation", "tab_inject",
		"newline_inject", "null_byte", "param_pollution", "chunked_encode",
		"buffer_overflow", "mixed_case", "space2comment", "equaltolike", "between",
	}
	if len(rlTransforms) != len(expected) {
		t.Logf("expected %d transforms, got %d", len(expected), len(rlTransforms))
	}
}

func TestRLFeedbackLoop_StateKey(t *testing.T) {
	rl := NewRLFeedbackLoop()
	state := RLState{WAFType: 1, LastBlocked: true, Consecutive: 3, PayloadLength: 50, EncodeDepth: 2}
	key := rl.stateKey(state)
	if key == "" {
		t.Fatal("expected non-empty state key")
	}
	if !strings.Contains(key, "1_true") {
		t.Errorf("expected state key to contain waf and blocked info, got %s", key)
	}
}
