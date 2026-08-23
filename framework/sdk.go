package framework

import (
	"context"
	"fmt"
	"sync"
	"time"
)

type BaseModule struct {
	mu       sync.RWMutex
	info     ModuleInfo
	status   ModuleStatus
	started  time.Time
	progress float64
	output   []string
	hooks    map[HookType][]Hook
}

func NewBaseModule(info ModuleInfo) *BaseModule {
	return &BaseModule{
		info:   info,
		status: StatusInactive,
		hooks:  make(map[HookType][]Hook),
	}
}

func (bm *BaseModule) Info() ModuleInfo {
	bm.mu.RLock()
	defer bm.mu.RUnlock()
	return bm.info
}

func (bm *BaseModule) SetInfo(info ModuleInfo) {
	bm.mu.Lock()
	defer bm.mu.Unlock()
	bm.info = info
}

func (bm *BaseModule) Status() ModuleStatus {
	bm.mu.RLock()
	defer bm.mu.RUnlock()
	return bm.status
}

func (bm *BaseModule) SetStatus(status ModuleStatus) {
	bm.mu.Lock()
	defer bm.mu.Unlock()
	bm.status = status
}

func (bm *BaseModule) Init(ctx context.Context) error {
	bm.mu.Lock()
	defer bm.mu.Unlock()
	bm.status = StatusActive
	bm.started = time.Now()
	return nil
}

func (bm *BaseModule) Stop(ctx context.Context) error {
	bm.mu.Lock()
	defer bm.mu.Unlock()
	bm.status = StatusInactive
	return nil
}

func (bm *BaseModule) Validate(opts map[string]interface{}) error {
	for _, opt := range bm.info.Tags {
		_ = opt
	}
	return nil
}

func (bm *BaseModule) Options() []Option {
	return nil
}

func (bm *BaseModule) Run(ctx context.Context, opts map[string]interface{}, auth *AuthContext) (*Result, error) {
	return &Result{
		Status:    "success",
		StartTime: time.Now(),
		EndTime:   time.Now(),
	}, nil
}

func (bm *BaseModule) SetProgress(p float64) {
	bm.mu.Lock()
	defer bm.mu.Unlock()
	bm.progress = p
}

func (bm *BaseModule) Progress() float64 {
	bm.mu.RLock()
	defer bm.mu.RUnlock()
	return bm.progress
}

func (bm *BaseModule) LogOutput(line string) {
	bm.mu.Lock()
	defer bm.mu.Unlock()
	bm.output = append(bm.output, line)
}

func (bm *BaseModule) GetOutput() []string {
	bm.mu.RLock()
	defer bm.mu.RUnlock()
	result := make([]string, len(bm.output))
	copy(result, bm.output)
	return result
}

func (bm *BaseModule) RegisterHook(hookType HookType, hook Hook) {
	bm.mu.Lock()
	defer bm.mu.Unlock()
	bm.hooks[hookType] = append(bm.hooks[hookType], hook)
}

func (bm *BaseModule) ExecuteHooks(ctx context.Context, hookType HookType, data interface{}) error {
	bm.mu.RLock()
	hooks := make([]Hook, len(bm.hooks[hookType]))
	copy(hooks, bm.hooks[hookType])
	bm.mu.RUnlock()

	for _, hook := range hooks {
		if err := hook(ctx, data); err != nil {
			return err
		}
	}
	return nil
}

func (bm *BaseModule) NewResult(status string, data interface{}) *Result {
	return &Result{
		Status:    status,
		Data:      data,
		StartTime: bm.started,
		EndTime:   time.Now(),
		Output:    bm.GetOutput(),
	}
}

func (bm *BaseModule) ErrorResult(err error) *Result {
	return &Result{
		Status:    "error",
		Error:     err.Error(),
		StartTime: bm.started,
		EndTime:   time.Now(),
		Output:    bm.GetOutput(),
	}
}

func (bm *BaseModule) Uptime() time.Duration {
	bm.mu.RLock()
	defer bm.mu.RUnlock()
	if bm.started.IsZero() {
		return 0
	}
	return time.Since(bm.started)
}

func (bm *BaseModule) String() string {
	info := bm.Info()
	return fmt.Sprintf("%s [%s] v%s - %s", info.Name, info.Type, info.Version, info.Description)
}
