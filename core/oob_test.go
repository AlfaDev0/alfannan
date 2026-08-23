package core

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestOOBServerStartStop(t *testing.T) {
	oob, err := NewOOBServer()
	if err != nil {
		t.Fatalf("start OOB: %v", err)
	}
	defer oob.Close()

	if oob.Port() == 0 {
		t.Error("expected non-zero port")
	}
}

func TestOOBServerGenerateID(t *testing.T) {
	oob, err := NewOOBServer()
	if err != nil {
		t.Fatalf("start OOB: %v", err)
	}
	defer oob.Close()

	id1 := oob.GenerateID()
	id2 := oob.GenerateID()

	if id1 == "" || id2 == "" {
		t.Error("expected non-empty IDs")
	}
	if id1 == id2 {
		t.Error("expected unique IDs")
	}
	if len(id1) != 32 {
		t.Errorf("expected 32 hex chars, got %d: %s", len(id1), id1)
	}
}

func TestOOBServerCallbackURL(t *testing.T) {
	oob, err := NewOOBServer()
	if err != nil {
		t.Fatalf("start OOB: %v", err)
	}
	defer oob.Close()

	id := oob.GenerateID()
	url := oob.CallbackURL(id)

	if !strings.Contains(url, id) {
		t.Errorf("expected URL to contain ID: %s", url)
	}
}

func TestOOBServerHTTPCallback(t *testing.T) {
	oob, err := NewOOBServer()
	if err != nil {
		t.Fatalf("start OOB: %v", err)
	}
	defer oob.Close()

	id := oob.GenerateID()
	url := oob.CallbackURL(id)

	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("callback request: %v", err)
	}
	resp.Body.Close()

	time.Sleep(100 * time.Millisecond)

	if !oob.HasCallback(id) {
		t.Fatal("expected callback to be recorded")
	}

	callbacks := oob.GetCallbacks(id)
	if len(callbacks) != 1 {
		t.Fatalf("expected 1 callback, got %d", len(callbacks))
	}
	if callbacks[0].Method != "GET" {
		t.Errorf("expected GET method, got %s", callbacks[0].Method)
	}
}

func TestOOBServerWaitForCallback(t *testing.T) {
	oob, err := NewOOBServer()
	if err != nil {
		t.Fatalf("start OOB: %v", err)
	}
	defer oob.Close()

	id := oob.GenerateID()

	go func() {
		time.Sleep(50 * time.Millisecond)
		http.Get(oob.CallbackURL(id))
	}()

	callbacks := oob.WaitForCallback(id, 2*time.Second)
	if len(callbacks) == 0 {
		t.Fatal("expected callback via WaitForCallback")
	}
}

func TestOOBServerReset(t *testing.T) {
	oob, err := NewOOBServer()
	if err != nil {
		t.Fatalf("start OOB: %v", err)
	}
	defer oob.Close()

	id := oob.GenerateID()
	http.Get(oob.CallbackURL(id))
	time.Sleep(100 * time.Millisecond)

	oob.Reset()
	if oob.HasCallback(id) {
		t.Error("expected no callbacks after reset")
	}
}

func TestInitOOB(t *testing.T) {
	srv, err := InitOOB()
	if err != nil {
		t.Fatalf("InitOOB: %v", err)
	}
	if srv == nil {
		t.Fatal("expected non-nil OOB server")
	}
	if GetOOB() == nil {
		t.Fatal("expected GetOOB to return server")
	}
	defer srv.Close()
}
