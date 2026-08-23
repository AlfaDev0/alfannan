package framework

import (
	"context"
	"encoding/json"
	"testing"
)

func TestNewBaseModule(t *testing.T) {
	info := ModuleInfo{
		ID:          "test_scanner",
		Name:        "Test Scanner",
		Version:     "1.0.0",
		Author:      "Test",
		Description: "A test scanner module",
		Type:        TypeScanner,
	}
	bm := NewBaseModule(info)
	if bm == nil {
		t.Fatal("expected non-nil BaseModule")
	}
	if bm.Status() != StatusInactive {
		t.Errorf("expected StatusInactive, got %s", bm.Status())
	}
}

func TestBaseModuleInfo(t *testing.T) {
	info := ModuleInfo{
		ID:   "test_module",
		Name: "Test Module",
		Type: TypeExploit,
	}
	bm := NewBaseModule(info)
	returned := bm.Info()
	if returned.ID != "test_module" {
		t.Errorf("expected ID test_module, got %s", returned.ID)
	}
	if returned.Type != TypeExploit {
		t.Errorf("expected TypeExploit, got %s", returned.Type)
	}
}

func TestBaseModuleSetInfo(t *testing.T) {
	bm := NewBaseModule(ModuleInfo{ID: "old_id"})
	bm.SetInfo(ModuleInfo{ID: "new_id", Name: "Updated"})
	info := bm.Info()
	if info.ID != "new_id" {
		t.Errorf("expected new_id, got %s", info.ID)
	}
}

func TestBaseModuleInitAndStop(t *testing.T) {
	ctx := context.Background()
	bm := NewBaseModule(ModuleInfo{ID: "test"})

	if err := bm.Init(ctx); err != nil {
		t.Fatalf("Init failed: %v", err)
	}
	if bm.Status() != StatusActive {
		t.Errorf("expected StatusActive after Init, got %s", bm.Status())
	}

	if err := bm.Stop(ctx); err != nil {
		t.Fatalf("Stop failed: %v", err)
	}
	if bm.Status() != StatusInactive {
		t.Errorf("expected StatusInactive after Stop, got %s", bm.Status())
	}
}

func TestBaseModuleSetStatus(t *testing.T) {
	bm := NewBaseModule(ModuleInfo{ID: "test"})
	bm.SetStatus(StatusError)
	if bm.Status() != StatusError {
		t.Errorf("expected StatusError, got %s", bm.Status())
	}
}

func TestBaseModuleProgress(t *testing.T) {
	bm := NewBaseModule(ModuleInfo{ID: "test"})
	if bm.Progress() != 0.0 {
		t.Errorf("expected progress 0, got %f", bm.Progress())
	}

	bm.SetProgress(0.75)
	if bm.Progress() != 0.75 {
		t.Errorf("expected progress 0.75, got %f", bm.Progress())
	}
}

func TestBaseModuleLogOutput(t *testing.T) {
	bm := NewBaseModule(ModuleInfo{ID: "test"})
	bm.LogOutput("line1")
	bm.LogOutput("line2")

	output := bm.GetOutput()
	if len(output) != 2 {
		t.Errorf("expected 2 output lines, got %d", len(output))
	}
	if output[0] != "line1" {
		t.Errorf("expected line1, got %s", output[0])
	}
}

func TestBaseModuleRun(t *testing.T) {
	ctx := context.Background()
	bm := NewBaseModule(ModuleInfo{ID: "test", Name: "Test Module"})
	result, err := bm.Run(ctx, nil, nil)
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if result.Status != "success" {
		t.Errorf("expected status success, got %s", result.Status)
	}
	if result.StartTime.IsZero() {
		t.Error("expected non-zero StartTime")
	}
	if result.EndTime.IsZero() {
		t.Error("expected non-zero EndTime")
	}
}

func TestBaseModuleNewResult(t *testing.T) {
	bm := NewBaseModule(ModuleInfo{ID: "test"})
	result := bm.NewResult("completed", map[string]string{"key": "value"})
	if result.Status != "completed" {
		t.Errorf("expected status completed, got %s", result.Status)
	}
	data, ok := result.Data.(map[string]string)
	if !ok {
		t.Fatal("expected map[string]string data")
	}
	if data["key"] != "value" {
		t.Errorf("expected value, got %s", data["key"])
	}
}

func TestBaseModuleErrorResult(t *testing.T) {
	bm := NewBaseModule(ModuleInfo{ID: "test"})
	err := context.DeadlineExceeded
	result := bm.ErrorResult(err)
	if result.Status != "error" {
		t.Errorf("expected status error, got %s", result.Status)
	}
	if result.Error != "context deadline exceeded" {
		t.Errorf("unexpected error: %s", result.Error)
	}
}

func TestBaseModuleUptime(t *testing.T) {
	bm := NewBaseModule(ModuleInfo{ID: "test"})
	uptime := bm.Uptime()
	if uptime != 0 {
		t.Errorf("expected 0 uptime before Init, got %v", uptime)
	}

	ctx := context.Background()
	bm.Init(ctx)
	uptime = bm.Uptime()
	if uptime <= 0 {
		t.Errorf("expected positive uptime after Init, got %v", uptime)
	}
}

func TestBaseModuleString(t *testing.T) {
	bm := NewBaseModule(ModuleInfo{
		ID:          "test",
		Name:        "Test Scanner",
		Version:     "1.0.0",
		Description: "A test scanner module",
		Type:        TypeScanner,
	})
	s := bm.String()
	if len(s) == 0 {
		t.Error("expected non-empty string representation")
	}
}

func TestBaseModuleHooks(t *testing.T) {
	ctx := context.Background()
	bm := NewBaseModule(ModuleInfo{ID: "test"})

	called := false
	bm.RegisterHook(AfterScan, func(ctx context.Context, data interface{}) error {
		called = true
		return nil
	})

	err := bm.ExecuteHooks(ctx, AfterScan, nil)
	if err != nil {
		t.Fatalf("ExecuteHooks failed: %v", err)
	}
	if !called {
		t.Error("hook was not called")
	}
}

func TestBaseModuleValidate(t *testing.T) {
	bm := NewBaseModule(ModuleInfo{ID: "test"})
	err := bm.Validate(map[string]interface{}{"opt1": "val1"})
	if err != nil {
		t.Errorf("Validate should not fail: %v", err)
	}
}

func TestBaseModuleOptions(t *testing.T) {
	bm := NewBaseModule(ModuleInfo{ID: "test"})
	opts := bm.Options()
	if opts != nil {
		t.Errorf("expected nil options, got %v", opts)
	}
}

func TestNewModuleRegistry(t *testing.T) {
	r := NewModuleRegistry()
	if r == nil {
		t.Fatal("expected non-nil registry")
	}
	if r.Count() != 0 {
		t.Errorf("expected empty registry, got %d", r.Count())
	}
}

type testModule struct {
	BaseModule
}

func (m *testModule) Run(ctx context.Context, opts map[string]interface{}, auth *AuthContext) (*Result, error) {
	return m.NewResult("completed", "test data"), nil
}

func newTestModule(id, name string) *testModule {
	return &testModule{
		BaseModule: *NewBaseModule(ModuleInfo{
			ID:      id,
			Name:    name,
			Version: "1.0.0",
			Type:    TypeScanner,
		}),
	}
}

func TestRegistryRegisterAndGet(t *testing.T) {
	r := NewModuleRegistry()
	mod := newTestModule("test_mod", "Test Module")

	err := r.Register(mod)
	if err != nil {
		t.Fatalf("Register failed: %v", err)
	}

	got, ok := r.Get("test_mod")
	if !ok {
		t.Fatal("module not found")
	}
	if got.Info().ID != "test_mod" {
		t.Errorf("unexpected module ID: %s", got.Info().ID)
	}
}

func TestRegistryRegisterDuplicate(t *testing.T) {
	r := NewModuleRegistry()
	mod1 := newTestModule("dup_mod", "Module 1")
	mod2 := newTestModule("dup_mod", "Module 2")

	r.Register(mod1)
	err := r.Register(mod2)
	if err == nil {
		t.Error("expected error for duplicate registration")
	}
}

func TestRegistryRegisterEmptyID(t *testing.T) {
	r := NewModuleRegistry()
	mod := newTestModule("", "No ID")
	err := r.Register(mod)
	if err == nil {
		t.Error("expected error for empty module ID")
	}
}

func TestRegistryUnregister(t *testing.T) {
	r := NewModuleRegistry()
	mod := newTestModule("to_remove", "To Remove")
	r.Register(mod)

	err := r.Unregister("to_remove")
	if err != nil {
		t.Fatalf("Unregister failed: %v", err)
	}

	_, ok := r.Get("to_remove")
	if ok {
		t.Error("module should not exist after unregister")
	}
}

func TestRegistryUnregisterNotFound(t *testing.T) {
	r := NewModuleRegistry()
	err := r.Unregister("nonexistent")
	if err == nil {
		t.Error("expected error for unregistering nonexistent module")
	}
}

func TestRegistryList(t *testing.T) {
	r := NewModuleRegistry()
	r.Register(newTestModule("mod1", "Module 1"))
	r.Register(newTestModule("mod2", "Module 2"))

	modules := r.List()
	if len(modules) != 2 {
		t.Errorf("expected 2 modules, got %d", len(modules))
	}
}

func TestRegistryListByType(t *testing.T) {
	r := NewModuleRegistry()
	r.Register(newTestModule("scan1", "Scanner 1"))
	r.Register(newTestModule("scan2", "Scanner 2"))

	exploitMod := &testModule{
		BaseModule: *NewBaseModule(ModuleInfo{
			ID:   "exploit1",
			Name: "Exploit 1",
			Type: TypeExploit,
		}),
	}
	r.Register(exploitMod)

	scanners := r.ListByType(TypeScanner)
	if len(scanners) != 2 {
		t.Errorf("expected 2 scanners, got %d", len(scanners))
	}

	exploits := r.ListByType(TypeExploit)
	if len(exploits) != 1 {
		t.Errorf("expected 1 exploit, got %d", len(exploits))
	}
}

func TestRegistrySearch(t *testing.T) {
	r := NewModuleRegistry()
	r.Register(newTestModule("port_scan", "Port Scanner Tool"))
	r.Register(newTestModule("web_scan", "Web Scanner"))
	r.Register(newTestModule("exploit_kit", "Exploit Kit"))

	results := r.Search("scanner")
	if len(results) == 0 {
		t.Error("expected search results for 'scanner'")
	}

	results = r.Search("nonexistent")
	if len(results) != 0 {
		t.Errorf("expected 0 results, got %d", len(results))
	}
}

func TestRegistryCountByType(t *testing.T) {
	r := NewModuleRegistry()
	r.Register(newTestModule("scan1", "Scanner 1"))
	r.Register(newTestModule("scan2", "Scanner 2"))
	r.Register(&testModule{
		BaseModule: *NewBaseModule(ModuleInfo{ID: "recon1", Name: "Recon", Type: TypeRecon}),
	})

	counts := r.CountByType()
	if counts[TypeScanner] != 2 {
		t.Errorf("expected 2 scanners, got %d", counts[TypeScanner])
	}
	if counts[TypeRecon] != 1 {
		t.Errorf("expected 1 recon, got %d", counts[TypeRecon])
	}
}

func TestRegistryStats(t *testing.T) {
	r := NewModuleRegistry()
	r.Register(newTestModule("mod1", "Module 1"))

	stats := r.Stats()
	if stats["total"].(int) != 1 {
		t.Errorf("expected total 1, got %d", stats["total"])
	}
}

func TestRegistryInitAll(t *testing.T) {
	ctx := context.Background()
	r := NewModuleRegistry()
	mod := newTestModule("test_mod", "Test Module")
	r.Register(mod)

	err := r.InitAll(ctx)
	if err != nil {
		t.Fatalf("InitAll failed: %v", err)
	}
	if mod.Status() != StatusActive {
		t.Errorf("expected StatusActive, got %s", mod.Status())
	}
}

func TestRegistryRunModule(t *testing.T) {
	ctx := context.Background()
	r := NewModuleRegistry()
	mod := newTestModule("test_mod", "Test Module")
	r.Register(mod)

	result, err := r.RunModule(ctx, "test_mod", nil, nil)
	if err != nil {
		t.Fatalf("RunModule failed: %v", err)
	}
	if result.Status != "completed" {
		t.Errorf("expected status completed, got %s", result.Status)
	}
}

func TestRegistryRunModuleNotFound(t *testing.T) {
	ctx := context.Background()
	r := NewModuleRegistry()
	_, err := r.RunModule(ctx, "nonexistent", nil, nil)
	if err == nil {
		t.Error("expected error for nonexistent module")
	}
}

func TestRegistryStopAll(t *testing.T) {
	ctx := context.Background()
	r := NewModuleRegistry()
	mod := newTestModule("test_mod", "Test Module")
	r.Register(mod)
	r.InitAll(ctx)

	r.StopAll(ctx)
	if mod.Status() != StatusInactive {
		t.Errorf("expected StatusInactive after StopAll, got %s", mod.Status())
	}
}

func TestRegistryGlobalInstance(t *testing.T) {
	if GlobalRegistry == nil {
		t.Fatal("GlobalRegistry should not be nil")
	}
}

func TestRegistryGlobalHooks(t *testing.T) {
	ctx := context.Background()
	r := NewModuleRegistry()

	called := false
	r.RegisterHook(BeforeScan, func(ctx context.Context, data interface{}) error {
		called = true
		return nil
	})

	mod := newTestModule("test_mod", "Test Module")
	r.Register(mod)
	r.RunModule(ctx, "test_mod", nil, nil)

	if !called {
		t.Error("global hook was not called")
	}
}

func TestManifestValidate(t *testing.T) {
	tests := []struct {
		name    string
		manifest Manifest
		wantErr bool
	}{
		{
			name: "valid minimal manifest",
			manifest: Manifest{
				Module: ModuleManifest{
					ID:         "test_mod",
					Name:       "Test Module",
					Version:    "1.0.0",
					Type:       "scanner",
					EntryPoint: "main.go",
				},
			},
			wantErr: false,
		},
		{
			name: "missing ID",
			manifest: Manifest{
				Module: ModuleManifest{
					Name:       "Test Module",
					Version:    "1.0.0",
					Type:       "scanner",
					EntryPoint: "main.go",
				},
			},
			wantErr: true,
		},
		{
			name: "missing name",
			manifest: Manifest{
				Module: ModuleManifest{
					ID:         "test_mod",
					Version:    "1.0.0",
					Type:       "scanner",
					EntryPoint: "main.go",
				},
			},
			wantErr: true,
		},
		{
			name: "missing version",
			manifest: Manifest{
				Module: ModuleManifest{
					ID:         "test_mod",
					Name:       "Test",
					Type:       "scanner",
					EntryPoint: "main.go",
				},
			},
			wantErr: true,
		},
		{
			name: "missing type",
			manifest: Manifest{
				Module: ModuleManifest{
					ID:         "test_mod",
					Name:       "Test",
					Version:    "1.0.0",
					EntryPoint: "main.go",
				},
			},
			wantErr: true,
		},
		{
			name: "missing entry point",
			manifest: Manifest{
				Module: ModuleManifest{
					ID:      "test_mod",
					Name:    "Test",
					Version: "1.0.0",
					Type:    "scanner",
				},
			},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.manifest.Validate()
			if tc.wantErr && err == nil {
				t.Error("expected error, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

func TestManifestSchemaVersionDefault(t *testing.T) {
	m := Manifest{
		Module: ModuleManifest{
			ID:         "test",
			Name:       "Test",
			Version:    "1.0.0",
			Type:       "scanner",
			EntryPoint: "main.go",
		},
	}
	m.Validate()
	if m.SchemaVersion != "1.0" {
		t.Errorf("expected default schema version 1.0, got %s", m.SchemaVersion)
	}
}

func TestWriteManifest(t *testing.T) {
	m := &Manifest{
		SchemaVersion: "1.0",
		Module: ModuleManifest{
			ID:         "test",
			Name:       "Test",
			Version:    "1.0.0",
			Type:       "scanner",
			EntryPoint: "main.go",
		},
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	if len(data) == 0 {
		t.Fatal("expected non-empty data")
	}
}

func TestModuleTypeConstants(t *testing.T) {
	if TypeScanner != "scanner" {
		t.Errorf("unexpected TypeScanner: %s", TypeScanner)
	}
	if TypeExploit != "exploit" {
		t.Errorf("unexpected TypeExploit: %s", TypeExploit)
	}
	if TypePayload != "payload" {
		t.Errorf("unexpected TypePayload: %s", TypePayload)
	}
	if TypeRecon != "recon" {
		t.Errorf("unexpected TypeRecon: %s", TypeRecon)
	}
	if TypeBanking != "banking" {
		t.Errorf("unexpected TypeBanking: %s", TypeBanking)
	}
}

func TestModuleStatusConstants(t *testing.T) {
	if StatusInactive != "inactive" {
		t.Errorf("unexpected StatusInactive: %s", StatusInactive)
	}
	if StatusActive != "active" {
		t.Errorf("unexpected StatusActive: %s", StatusActive)
	}
	if StatusError != "error" {
		t.Errorf("unexpected StatusError: %s", StatusError)
	}
	if StatusLoading != "loading" {
		t.Errorf("unexpected StatusLoading: %s", StatusLoading)
	}
	if StatusDisabled != "disabled" {
		t.Errorf("unexpected StatusDisabled: %s", StatusDisabled)
	}
}

func TestHookTypeConstants(t *testing.T) {
	if BeforeScan != "before_scan" {
		t.Errorf("unexpected BeforeScan: %s", BeforeScan)
	}
	if AfterScan != "after_scan" {
		t.Errorf("unexpected AfterScan: %s", AfterScan)
	}
	if OnResult != "on_result" {
		t.Errorf("unexpected OnResult: %s", OnResult)
	}
	if OnError != "on_error" {
		t.Errorf("unexpected OnError: %s", OnError)
	}
}
