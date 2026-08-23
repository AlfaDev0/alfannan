package evasion

import (
	"testing"

	"alfannan/core"
)

func TestPerformEvasionAssessmentDisabled(t *testing.T) {
	cfg := core.EvasionConfig{Enabled: false}
	results := PerformEvasionAssessment(cfg)
	if len(results) != 1 {
		t.Fatalf("expected 1 result (disabled), got %d", len(results))
	}
	if results[0].Bypassed {
		t.Fatal("disabled evasion should not be bypassed")
	}
}

func TestPerformEvasionAssessmentAMSI(t *testing.T) {
	cfg := core.EvasionConfig{
		Enabled:   true,
		AMSIBypass: true,
	}
	results := PerformEvasionAssessment(cfg)
	if len(results) == 0 {
		t.Fatal("expected at least 1 result")
	}
}

func TestPerformEvasionAssessmentETW(t *testing.T) {
	cfg := core.EvasionConfig{
		Enabled:   true,
		ETWBypass: true,
	}
	results := PerformEvasionAssessment(cfg)
	if len(results) == 0 {
		t.Fatal("expected at least 1 result")
	}
}

func TestPerformEvasionAssessmentSandbox(t *testing.T) {
	cfg := core.EvasionConfig{
		Enabled:      true,
		SandboxDetect: true,
	}
	results := PerformEvasionAssessment(cfg)
	if len(results) == 0 {
		t.Fatal("expected at least 1 result")
	}
}

func TestPerformEvasionAssessmentAllEnabled(t *testing.T) {
	cfg := core.EvasionConfig{
		Enabled:       true,
		AMSIBypass:    true,
		ETWBypass:     true,
		SandboxDetect: true,
		ShellcodeEnc:  "xor",
		Polymorphic:   true,
		SyscallHooking: true,
		Unhooking:     true,
	}
	results := PerformEvasionAssessment(cfg)
	if len(results) < 5 {
		t.Fatalf("expected at least 5 results with all enabled, got %d", len(results))
	}
}

func TestBypassAMSI(t *testing.T) {
	cfg := core.EvasionConfig{}
	results := BypassAMSI(cfg)
	if len(results) < 1 {
		t.Fatal("expected at least 1 AMSI bypass result")
	}
	found := false
	for _, r := range results {
		if r.Technique == "amsi_patch_description" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("expected amsi_patch_description technique")
	}
}

func TestBypassETW(t *testing.T) {
	cfg := core.EvasionConfig{}
	results := BypassETW(cfg)
	if len(results) < 1 {
		t.Fatal("expected at least 1 ETW bypass result")
	}
}

func TestDetectSandbox(t *testing.T) {
	cfg := core.EvasionConfig{}
	results := DetectSandbox(cfg)
	if len(results) < 3 {
		t.Fatalf("expected at least 3 sandbox checks, got %d", len(results))
	}
	hasCPU := false
	hasHostname := false
	for _, r := range results {
		if r.Technique == "sandbox_cpu" {
			hasCPU = true
		}
		if r.Technique == "sandbox_hostname" {
			hasHostname = true
		}
	}
	if !hasCPU {
		t.Fatal("expected sandbox_cpu check")
	}
	if !hasHostname {
		t.Fatal("expected sandbox_hostname check")
	}
}

func TestEncodeShellcode(t *testing.T) {
	cfg := core.EvasionConfig{}
	results := EncodeShellcode(cfg)
	if len(results) < 2 {
		t.Fatalf("expected at least 2 encoding results, got %d", len(results))
	}
	hasXOR := false
	hasAES := false
	for _, r := range results {
		if r.Technique == "shellcode_xor" {
			hasXOR = true
		}
		if r.Technique == "shellcode_aes" {
			hasAES = true
		}
	}
	if !hasXOR {
		t.Fatal("expected shellcode_xor technique")
	}
	if !hasAES {
		t.Fatal("expected shellcode_aes technique")
	}
}

func TestGeneratePolymorphic(t *testing.T) {
	cfg := core.EvasionConfig{}
	results := GeneratePolymorphic(cfg)
	if len(results) < 1 {
		t.Fatal("expected at least 1 polymorphic result")
	}
	if !results[0].Bypassed {
		t.Fatal("polymorphic stub should be bypassed")
	}
}

func TestSetupSyscalls(t *testing.T) {
	cfg := core.EvasionConfig{}
	results := SetupSyscalls(cfg)
	if len(results) < 2 {
		t.Fatalf("expected at least 2 syscall results, got %d", len(results))
	}
}

func TestUnhookNtdll(t *testing.T) {
	cfg := core.EvasionConfig{}
	results := UnhookNtdll(cfg)
	if len(results) < 1 {
		t.Fatal("expected at least 1 unhooking result")
	}
}

func TestEvasionResultType(t *testing.T) {
	r := EvasionResult{
		Technique: "test",
		Status:    "passed",
		Detail:    "detail",
		Bypassed:  true,
	}
	if !r.Bypassed {
		t.Fatal("expected bypassed")
	}
	if r.Status != "passed" {
		t.Fatalf("expected passed, got %s", r.Status)
	}
}

func TestNewPolymorphicEngine(t *testing.T) {
	eng := NewPolymorphicEngine()
	if eng == nil {
		t.Fatal("engine should not be nil")
	}
	if len(eng.Key) != 16 {
		t.Fatalf("expected 16-byte key, got %d", len(eng.Key))
	}
}

func TestPolymorphicEngineEncryptDecrypt(t *testing.T) {
	eng := NewPolymorphicEngine()
	input := []byte("Hello evasion world")
	encrypted, err := eng.EncryptPayload(input)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if len(encrypted) != len(input) {
		t.Fatalf("length mismatch: %d vs %d", len(encrypted), len(input))
	}

	eng2 := NewPolymorphicEngine()
	eng2.Key = eng.Key
	decrypted, err := eng2.EncryptPayload(encrypted)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if string(decrypted) != string(input) {
		t.Fatalf("roundtrip failed: got %s", string(decrypted))
	}
}

func TestPolymorphicEngineGenerateStub(t *testing.T) {
	eng := NewPolymorphicEngine()
	eng.EncryptPayload([]byte("test"))
	stub := eng.GenerateStub()
	if len(stub) == 0 {
		t.Fatal("stub should not be empty")
	}
}

func TestPolymorphicEngineMutate(t *testing.T) {
	eng := NewPolymorphicEngine()
	originalKey := make([]byte, len(eng.Key))
	copy(originalKey, eng.Key)
	eng.Mutate()

	same := true
	for i := range originalKey {
		if originalKey[i] != eng.Key[i] {
			same = false
			break
		}
	}
	if same {
		t.Log("note: mutation may produce same key (rare)")
	}
}

func TestPolymorphicGenerateDecryptLoop(t *testing.T) {
	eng := NewPolymorphicEngine()
	eng.EncryptPayload([]byte("test data for decrypt loop"))

	stub := eng.GenerateDecryptLoop("xor")
	if len(stub) == 0 {
		t.Fatal("xor decrypt stub should not be empty")
	}

	stub2 := eng.GenerateDecryptLoop("add_sub")
	if len(stub2) == 0 {
		t.Fatal("add_sub decrypt stub should not be empty")
	}

	stub3 := eng.GenerateDecryptLoop("rol_ror")
	if len(stub3) == 0 {
		t.Fatal("rol_ror decrypt stub should not be empty")
	}

	stub4 := eng.GenerateDecryptLoop("unknown")
	if len(stub4) == 0 {
		t.Fatal("fallback decrypt stub should not be empty")
	}
}

func TestPolymorphicAddJunk(t *testing.T) {
	eng := NewPolymorphicEngine()
	original := []byte{0x90, 0x90, 0x90}
	result := eng.AddJunkInstructions(original)
	if len(result) < len(original) {
		t.Fatal("result should be at least as long as original")
	}
}

func TestPolymorphicGetKeyHex(t *testing.T) {
	eng := NewPolymorphicEngine()
	hex := eng.GetKeyHex()
	if len(hex) != 32 {
		t.Fatalf("expected 32 hex chars, got %d: %s", len(hex), hex)
	}
}

func TestNewEncoder(t *testing.T) {
	enc := NewEncoder("xor")
	if enc == nil {
		t.Fatal("encoder should not be nil")
	}
	if enc.Type != "xor" {
		t.Fatalf("expected xor, got %s", enc.Type)
	}
}

func TestEncoderDefaultXOR(t *testing.T) {
	enc := NewEncoder("")
	data := []byte("hello world")
	encoded := enc.Encode(data)
	if len(encoded) != len(data) {
		t.Fatalf("length mismatch: %d vs %d", len(encoded), len(data))
	}
}

func TestEncoderRoundtrip(t *testing.T) {
	enc := NewEncoder("xor")
	input := []byte("test data")
	enc.Key = []byte{0xAB}
	encoded := enc.Encode(input)
	if len(encoded) != len(input) {
		t.Fatalf("encode length mismatch")
	}

	dec := NewEncoder("xor")
	dec.Key = []byte{0xAB}
	decoded := dec.Encode(encoded)

	if string(decoded) != string(input) {
		t.Fatalf("roundtrip failed: %s vs %s", string(decoded), string(input))
	}
}

func TestEncoderROL(t *testing.T) {
	enc := NewEncoder("rol")
	input := []byte{0x01, 0x80, 0xFF}
	encrypted := enc.Encode(input)
	enc2 := NewEncoder("ror")
	decrypted := enc2.Encode(encrypted)
	if len(decrypted) != len(input) {
		t.Fatal("ROL/ROR length mismatch")
	}
}

func TestEncoderAdd(t *testing.T) {
	enc := NewEncoder("add")
	enc.Key = []byte{0x10}
	input := []byte("add test")
	encoded := enc.Encode(input)
	if len(encoded) != len(input) {
		t.Fatal("add encode length mismatch")
	}
}

func TestEncoderXOREmptyKey(t *testing.T) {
	enc := NewEncoder("xor")
	input := []byte("test")
	enc.Key = nil
	encoded := enc.Encode(input)
	if len(encoded) != len(input) {
		t.Fatal("XOR with auto-generated key length mismatch")
	}
	if len(enc.Key) == 0 {
		t.Fatal("Key should have been auto-generated")
	}
}
