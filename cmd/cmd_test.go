package cmd

import (
	"testing"
)

func TestFlagZeroValues(t *testing.T) {
	if interactiveArg {
		t.Fatal("interactiveArg should default to false")
	}
	if pipelineArg {
		t.Fatal("pipelineArg should default to false")
	}
	if pwnArg {
		t.Fatal("pwnArg should default to false")
	}
}

func TestInteractiveArgFalse(t *testing.T) {
	if interactiveArg {
		t.Fatal("interactive flag should be false by default")
	}
}

func TestPipelineArgFalse(t *testing.T) {
	if pipelineArg {
		t.Fatal("pipeline flag should be false by default")
	}
}

func TestStringFlagsEmpty(t *testing.T) {
	if targetArg != "" {
		t.Fatal("targetArg should be empty by default")
	}
	if configArg != "" {
		t.Fatal("configArg should be empty by default")
	}
	if lhostArg != "" {
		t.Fatal("lhostArg should be empty by default")
	}
}

func TestIntFlagZeroValues(t *testing.T) {
	if threadsArg != 0 {
		t.Fatalf("threadsArg should be 0, got %d", threadsArg)
	}
	if timeoutArg != 0 {
		t.Fatalf("timeoutArg should be 0, got %d", timeoutArg)
	}
	if lportArg != 0 {
		t.Fatalf("lportArg should be 0, got %d", lportArg)
	}
}

func TestVersionArg(t *testing.T) {
	if versionArg {
		t.Fatal("versionArg should be false by default")
	}
}
