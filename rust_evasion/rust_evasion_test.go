//go:build manual_test

package rustevasion

import (
	"testing"
)

func TestXOREncryptDecrypt(t *testing.T) {
	key := []byte{0xAB}
	input := []byte("hello rust")
	encrypted := XOREncrypt(input, key)
	if len(encrypted) != len(input) {
		t.Fatalf("length mismatch: %d vs %d", len(encrypted), len(input))
	}

	decrypted := XORDecrypt(encrypted, key)
	if string(decrypted) != string(input) {
		t.Fatalf("roundtrip failed: got %s", string(decrypted))
	}
}

func TestXOREncryptEmpty(t *testing.T) {
	result := XOREncrypt([]byte{}, []byte{0xAB})
	if result == nil || len(result) != 0 {
		t.Fatal("empty input should produce empty output")
	}
}

func TestXORKeyInversion(t *testing.T) {
	input := []byte("test")
	key := []byte{0xFF}
	enc := XOREncrypt(input, key)
	dec := XORDecrypt(enc, key)
	if string(dec) != string(input) {
		t.Fatal("XOR with 0xFF should be self-inverse")
	}
}

func TestGetSyscallNumber(t *testing.T) {
	num := GetSyscallNumber("NtCreateProcess")
	t.Logf("syscall number: %d", num)
}

func TestGetSyscallNumberUnknown(t *testing.T) {
	num := GetSyscallNumber("UnknownSyscall")
	t.Logf("unknown syscall returns: %d", num)
}

func TestPolymorphicGenerate(t *testing.T) {
	input := []byte("AAAAAAAAAAAAAAAA")
	result := PolymorphicGenerate(input)
	if result != nil && len(result) == 0 {
		t.Fatal("result should not be empty if generation succeeds")
	}
}

func TestShellcodeEncode(t *testing.T) {
	input := []byte{0x90, 0x90, 0xCC, 0xC3}
	result := ShellcodeEncode(input, "xor")
	if result != nil && len(result) == 0 {
		t.Fatal("result should not be empty")
	}
}

func TestXORDeterministic(t *testing.T) {
	input := []byte("deterministic test")
	key := []byte{0x42}
	first := XOREncrypt(input, key)
	second := XOREncrypt(input, key)
	if len(first) != len(second) {
		t.Fatal("lengths should match")
	}
	for i := range first {
		if first[i] != second[i] {
			t.Fatalf("XOR should be deterministic, byte %d differs", i)
		}
	}
}

func TestXORMultiByteKey(t *testing.T) {
	input := []byte("hello multi-byte key test")
	key := []byte{0xAB, 0xCD, 0xEF}
	enc := XOREncrypt(input, key)
	dec := XORDecrypt(enc, key)
	if string(dec) != string(input) {
		t.Fatal("multi-byte key roundtrip failed")
	}
}
