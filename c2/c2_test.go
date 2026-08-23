package c2

import (
	"encoding/json"
	"testing"
	"time"

	"alfannan/core"
)

func TestAgentJSONMarshal(t *testing.T) {
	a := &Agent{
		ID:        "agent-1",
		Hostname:  "victim-pc",
		Username:  "administrator",
		OS:        "windows",
		Arch:      "amd64",
		Elevated:  true,
		FirstSeen: time.Now(),
	}
	data, err := json.Marshal(a)
	if err != nil {
		t.Fatalf("marshal agent: %v", err)
	}
	var decoded Agent
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("unmarshal agent: %v", err)
	}
	if decoded.ID != "agent-1" {
		t.Fatalf("expected agent-1, got %s", decoded.ID)
	}
}

func TestTask(t *testing.T) {
	task := Task{
		ID:      "task-1",
		AgentID: "agent-1",
		Command: "shell",
		Args:    json.RawMessage(`"whoami"`),
	}
	if task.Command != "shell" {
		t.Fatalf("expected shell, got %s", task.Command)
	}
	var cmd string
	json.Unmarshal(task.Args, &cmd)
	if cmd != "whoami" {
		t.Fatalf("expected whoami, got %s", cmd)
	}
}

func TestTaskJSONRoundtrip(t *testing.T) {
	orig := Task{
		ID:      "task-2",
		AgentID: "agent-1",
		Command: "upload",
		Args:    json.RawMessage(`["/p","b64"]`),
	}
	data, _ := json.Marshal(orig)
	var decoded Task
	json.Unmarshal(data, &decoded)
	if decoded.ID != orig.ID {
		t.Fatalf("ID mismatch")
	}
}

func TestResult(t *testing.T) {
	r := Result{
		TaskID:   "task-1",
		AgentID:  "agent-1",
		Success:  true,
		Output:   json.RawMessage(`"output"`),
		Duration: time.Second * 5,
	}
	if !r.Success {
		t.Fatal("expected success")
	}
	data, _ := json.Marshal(r)
	var decoded Result
	json.Unmarshal(data, &decoded)
	if decoded.TaskID != "task-1" {
		t.Fatalf("TaskID mismatch")
	}
}

func TestC2ServerCreation(t *testing.T) {
	server := NewC2Server(testCfg())
	if server == nil {
		t.Fatal("server should not be nil")
	}
}

func TestC2ServerAgentRegistration(t *testing.T) {
	server := NewC2Server(testCfg())
	agent := &Agent{ID: "agent-1", Hostname: "client-pc"}
	server.RegisterAgent(agent)
	if len(server.Agents) != 1 {
		t.Fatalf("expected 1 agent, got %d", len(server.Agents))
	}
	if server.Agents["agent-1"] == nil {
		t.Fatal("agent not found")
	}
}

func TestC2ServerGetAgent(t *testing.T) {
	server := NewC2Server(testCfg())
	server.RegisterAgent(&Agent{ID: "agent-1"})
	a := server.GetAgent("agent-1")
	if a == nil {
		t.Fatal("expected to find agent")
	}
}

func TestC2ServerListAgents(t *testing.T) {
	server := NewC2Server(testCfg())
	server.RegisterAgent(&Agent{ID: "agent-1"})
	server.RegisterAgent(&Agent{ID: "agent-2"})
	agents := server.ListAgents()
	if len(agents) != 2 {
		t.Fatalf("expected 2 agents, got %d", len(agents))
	}
}

func TestC2ServerSendTask(t *testing.T) {
	server := NewC2Server(testCfg())
	taskID, err := server.SendTask("agent-1", "shell", "whoami")
	if err != nil {
		t.Fatalf("send task: %v", err)
	}
	if taskID == "" {
		t.Fatal("task ID should not be empty")
	}
}

func TestC2ServerProcessTask(t *testing.T) {
	server := NewC2Server(testCfg())
	task := Task{ID: "task-1", AgentID: "agent-1", Command: "shell"}
	server.processTask(task)
}

func TestC2ServerHandleResult(t *testing.T) {
	server := NewC2Server(testCfg())
	server.handleResult(Result{
		TaskID:  "task-1",
		AgentID: "agent-1",
		Success: true,
	})
}

func TestCryptoManager(t *testing.T) {
	cm := NewCryptoManager("test-psk-12345")
	if cm == nil {
		t.Fatal("crypto manager should not be nil")
	}
}

func TestGeneratePSK(t *testing.T) {
	psk := GeneratePSK()
	if len(psk) == 0 {
		t.Fatal("PSK should not be empty")
	}
}

func TestDefaultProfile(t *testing.T) {
	p := DefaultProfile()
	if p == nil {
		t.Fatal("profile should not be nil")
	}
	if p.Name != "default" {
		t.Fatalf("expected default, got %s", p.Name)
	}
}

func TestChromeProfile(t *testing.T) {
	p := ChromeProfile()
	if p == nil || p.Name != "chrome" {
		t.Fatal("chrome profile should be valid")
	}
}

func TestEdgeProfile(t *testing.T) {
	p := EdgeProfile()
	if p == nil || p.Name != "edge" {
		t.Fatal("edge profile should be valid")
	}
}

func TestFirefoxProfile(t *testing.T) {
	p := FirefoxProfile()
	if p == nil || p.Name != "firefox" {
		t.Fatal("firefox profile should be valid")
	}
}

func TestC2Profiles(t *testing.T) {
	profiles := NewC2Profiles()
	p := profiles.Get("chrome")
	if p == nil {
		t.Fatal("chrome profile should be registered")
	}
}

func TestC2ProfilesList(t *testing.T) {
	profiles := NewC2Profiles()
	names := profiles.List()
	if len(names) < 2 {
		t.Fatalf("expected at least 2 profiles, got %d", len(names))
	}
}

func TestC2ProfilesRegister(t *testing.T) {
	profiles := NewC2Profiles()
	p := &C2Profile{Name: "custom"}
	profiles.Register("custom", p)
	got := profiles.Get("custom")
	if got == nil || got.Name != "custom" {
		t.Fatal("custom profile not found")
	}
}

func TestRandomProfile(t *testing.T) {
	p := RandomProfile()
	if p == nil {
		t.Fatal("random profile should not be nil")
	}
}

func TestApplyProfile(t *testing.T) {
	cfg := &core.C2Config{}
	p := DefaultProfile()
	ApplyProfile(cfg, p)
	if cfg.UserAgent == "" {
		t.Fatal("UserAgent should be set")
	}
}

func TestCalculateJitterSleep(t *testing.T) {
	sleep := CalculateJitterSleep(60000, 30)
	if sleep <= 0 {
		t.Fatal("jitter sleep should be positive")
	}
}

func TestPayloadGenerator(t *testing.T) {
	pg := NewPayloadGenerator(testCfg())
	if pg == nil {
		t.Fatal("payload generator should not be nil")
	}
}

func TestPayloadGeneratorGenerate(t *testing.T) {
	pg := NewPayloadGenerator(testCfg())
	data, err := pg.Generate(PayloadConfig{
		Type: PayloadBash,
		C2URL: "http://127.0.0.1:8080",
	})
	if err != nil {
		t.Fatalf("generate payload: %v", err)
	}
	if len(data) == 0 {
		t.Fatal("payload should not be empty")
	}
}

func TestPayloadGenerateBeacon(t *testing.T) {
	pg := NewPayloadGenerator(testCfg())
	data, err := pg.Generate(PayloadConfig{
		Type: PayloadBeacon,
		SleepTime: 60,
		JitterPct: 20,
		C2URL: "http://127.0.0.1:8080",
	})
	if err != nil {
		t.Fatalf("generate beacon: %v", err)
	}
	if len(data) == 0 {
		t.Fatal("beacon payload should not be empty")
	}
}

func TestPayloadGeneratePowerShell(t *testing.T) {
	pg := NewPayloadGenerator(testCfg())
	data, err := pg.Generate(PayloadConfig{
		Type: PayloadPowerShell,
		SleepTime: 30,
	})
	if err != nil {
		t.Fatalf("generate powershell: %v", err)
	}
	if len(data) == 0 {
		t.Fatal("payload should not be empty")
	}
}

func TestPayloadGeneratePython(t *testing.T) {
	pg := NewPayloadGenerator(testCfg())
	data, err := pg.Generate(PayloadConfig{
		Type: PayloadPython,
		SleepTime: 30,
	})
	if err != nil {
		t.Fatalf("generate python: %v", err)
	}
	if len(data) == 0 {
		t.Fatal("payload should not be empty")
	}
}

func TestGenerateStagerHTTP(t *testing.T) {
	pg := NewPayloadGenerator(testCfg())
	data := pg.GenerateStager("127.0.0.1", 8080, "http")
	if len(data) == 0 {
		t.Fatal("stager should not be empty")
	}
}

func TestGenerateStagerDNS(t *testing.T) {
	pg := NewPayloadGenerator(testCfg())
	data := pg.GenerateStager("127.0.0.1", 53, "dns")
	if len(data) == 0 {
		t.Fatal("DNS stager should not be empty")
	}
}

func TestShellcodeEncodeDecode(t *testing.T) {
	orig := []byte{0x90, 0x90, 0xCC, 0xC3}
	enc, err := EncodeShellcode(orig, "key123")
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	dec, err := DecodeShellcode(enc, "key123")
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(dec) != len(orig) {
		t.Fatalf("length mismatch: %d vs %d", len(dec), len(orig))
	}
	for i := range orig {
		if dec[i] != orig[i] {
			t.Fatalf("byte %d mismatch", i)
		}
	}
}

func TestShellcodeEncodeDecodeDifferentKey(t *testing.T) {
	orig := []byte{0x48, 0x31, 0xC0, 0xC3}
	enc, err := EncodeShellcode(orig, "longer-key-here!")
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	dec, err := DecodeShellcode(enc, "longer-key-here!")
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(dec) != len(orig) {
		t.Fatalf("length mismatch")
	}
	for i := range orig {
		if dec[i] != orig[i] {
			t.Fatalf("byte %d mismatch", i)
		}
	}
}

func TestDecodeShellcodeInvalidHex(t *testing.T) {
	_, err := DecodeShellcode("not-hex!!", "key")
	if err == nil {
		t.Fatal("expected error for invalid hex")
	}
}

func TestPayloadConfigDefaults(t *testing.T) {
	c := PayloadConfig{
		Type: PayloadBash,
	}
	if c.Arch != "" {
		t.Fatal("Arch should be empty by default")
	}
}

func TestHTTPProtocolNew(t *testing.T) {
	p := NewHTTPProtocol(testCfg())
	if p == nil {
		t.Fatal("HTTP protocol should not be nil")
	}
}

func TestDNSProtocolNew(t *testing.T) {
	p := NewDNSProtocol(testCfg())
	if p == nil {
		t.Fatal("DNS protocol should not be nil")
	}
}

func TestWSProtocolNew(t *testing.T) {
	p := NewWSProtocol(testCfg())
	if p == nil {
		t.Fatal("WS protocol should not be nil")
	}
}

func testCfg() core.C2Config {
	return core.C2Config{
		ListenAddr: "127.0.0.1",
		ListenPort: 8080,
		Protocol:   "http",
		SleepTime:  30,
		JitterMin:  10,
		JitterMax:  50,
		PSK:        "test-psk-123",
		EnableHTTP: true,
	}
}
