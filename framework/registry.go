package framework

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
)

type ModuleRegistry struct {
	mu      sync.RWMutex
	modules map[string]Module
	ordered []string
	hooks   map[HookType][]Hook
}

var GlobalRegistry = NewModuleRegistry()

func NewModuleRegistry() *ModuleRegistry {
	return &ModuleRegistry{
		modules: make(map[string]Module),
		hooks:   make(map[HookType][]Hook),
	}
}

func (r *ModuleRegistry) Register(mod Module) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	id := mod.Info().ID
	if id == "" {
		return fmt.Errorf("module ID cannot be empty")
	}
	if _, exists := r.modules[id]; exists {
		return fmt.Errorf("module %s already registered", id)
	}

	r.modules[id] = mod
	r.ordered = append(r.ordered, id)
	return nil
}

func (r *ModuleRegistry) Unregister(id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.modules[id]; !exists {
		return fmt.Errorf("module %s not found", id)
	}

	delete(r.modules, id)
	for i, v := range r.ordered {
		if v == id {
			r.ordered = append(r.ordered[:i], r.ordered[i+1:]...)
			break
		}
	}
	return nil
}

func (r *ModuleRegistry) Get(id string) (Module, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	mod, ok := r.modules[id]
	return mod, ok
}

func (r *ModuleRegistry) List() []Module {
	r.mu.RLock()
	defer r.mu.RUnlock()

	result := make([]Module, 0, len(r.modules))
	for _, id := range r.ordered {
		if mod, ok := r.modules[id]; ok {
			result = append(result, mod)
		}
	}
	return result
}

func (r *ModuleRegistry) ListByType(modType ModuleType) []Module {
	r.mu.RLock()
	defer r.mu.RUnlock()

	result := make([]Module, 0)
	for _, id := range r.ordered {
		if mod, ok := r.modules[id]; ok && mod.Info().Type == modType {
			result = append(result, mod)
		}
	}
	return result
}

func (r *ModuleRegistry) Search(query string) []Module {
	r.mu.RLock()
	defer r.mu.RUnlock()

	query = strings.ToLower(query)
	result := make([]Module, 0)

	for _, id := range r.ordered {
		mod, ok := r.modules[id]
		if !ok {
			continue
		}
		info := mod.Info()
		if strings.Contains(strings.ToLower(info.ID), query) ||
			strings.Contains(strings.ToLower(info.Name), query) ||
			strings.Contains(strings.ToLower(info.Description), query) ||
			strings.Contains(strings.ToLower(string(info.Type)), query) {
			result = append(result, mod)
		}
	}
	return result
}

func (r *ModuleRegistry) Count() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.modules)
}

func (r *ModuleRegistry) CountByType() map[ModuleType]int {
	r.mu.RLock()
	defer r.mu.RUnlock()

	counts := make(map[ModuleType]int)
	for _, mod := range r.modules {
		counts[mod.Info().Type]++
	}
	return counts
}

func (r *ModuleRegistry) InitAll(ctx context.Context) error {
	r.mu.RLock()
	modules := make([]Module, 0, len(r.modules))
	for _, id := range r.ordered {
		if mod, ok := r.modules[id]; ok {
			modules = append(modules, mod)
		}
	}
	r.mu.RUnlock()

	for _, mod := range modules {
		if err := mod.Init(ctx); err != nil {
			return fmt.Errorf("failed to init module %s: %w", mod.Info().ID, err)
		}
	}
	return nil
}

func (r *ModuleRegistry) RunModule(ctx context.Context, id string, opts map[string]interface{}, auth *AuthContext) (*Result, error) {
	r.mu.RLock()
	mod, ok := r.modules[id]
	r.mu.RUnlock()

	if !ok {
		return nil, fmt.Errorf("module %s not found", id)
	}

	if err := mod.Validate(opts); err != nil {
		return nil, fmt.Errorf("validation failed for %s: %w", id, err)
	}

	r.ExecuteHooks(ctx, BeforeScan, map[string]interface{}{
		"module_id": id,
		"options":   opts,
	})

	result, err := mod.Run(ctx, opts, auth)

	r.ExecuteHooks(ctx, AfterScan, map[string]interface{}{
		"module_id": id,
		"result":    result,
		"error":     err,
	})

	return result, err
}

func (r *ModuleRegistry) StopAll(ctx context.Context) {
	r.mu.RLock()
	modules := make([]Module, 0, len(r.modules))
	for _, id := range r.ordered {
		if mod, ok := r.modules[id]; ok {
			modules = append(modules, mod)
		}
	}
	r.mu.RUnlock()

	for _, mod := range modules {
		mod.Stop(ctx)
	}
}

func (r *ModuleRegistry) RegisterHook(hookType HookType, hook Hook) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.hooks[hookType] = append(r.hooks[hookType], hook)
}

func (r *ModuleRegistry) ExecuteHooks(ctx context.Context, hookType HookType, data interface{}) error {
	r.mu.RLock()
	hooks := make([]Hook, len(r.hooks[hookType]))
	copy(hooks, r.hooks[hookType])
	r.mu.RUnlock()

	for _, hook := range hooks {
		if err := hook(ctx, data); err != nil {
			return err
		}
	}
	return nil
}

func (r *ModuleRegistry) Stats() map[string]interface{} {
	r.mu.RLock()
	defer r.mu.RUnlock()

	total := len(r.modules)
	byType := make(map[ModuleType]int)
	for _, mod := range r.modules {
		byType[mod.Info().Type]++
	}

	byStatus := make(map[ModuleStatus]int)
	for _, mod := range r.modules {
		byStatus[mod.Status()]++
	}

	types := make([]ModuleType, 0, len(byType))
	for t := range byType {
		types = append(types, t)
	}
	sort.Slice(types, func(i, j int) bool { return types[i] < types[j] })

	typeSummary := make([]string, len(types))
	for i, t := range types {
		typeSummary[i] = fmt.Sprintf("%s:%d", t, byType[t])
	}

	return map[string]interface{}{
		"total":       total,
		"by_type":     byType,
		"by_status":   byStatus,
		"summary":     strings.Join(typeSummary, ", "),
		"hook_count":  len(r.hooks),
	}
}
