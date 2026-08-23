package framework

import (
	"context"
	"time"
)

type ModuleType string

const (
	TypeScanner    ModuleType = "scanner"
	TypeExploit    ModuleType = "exploit"
	TypePayload    ModuleType = "payload"
	TypeEncoder    ModuleType = "encoder"
	TypeEvasion    ModuleType = "evasion"
	TypeRecon      ModuleType = "recon"
	TypeBanking    ModuleType = "banking"
	TypeCompliance ModuleType = "compliance"
	TypeReporting  ModuleType = "reporting"
	TypeC2         ModuleType = "c2"
	TypeAD         ModuleType = "ad"
	TypeCloud      ModuleType = "cloud"
	TypeML         ModuleType = "ml"
	TypeSIEM       ModuleType = "siem"
	TypeIntegration ModuleType = "integration"
	TypeAuth       ModuleType = "auth"
	TypeCustom     ModuleType = "custom"
)

type ModuleStatus string

const (
	StatusInactive ModuleStatus = "inactive"
	StatusActive   ModuleStatus = "active"
	StatusError    ModuleStatus = "error"
	StatusLoading  ModuleStatus = "loading"
	StatusDisabled ModuleStatus = "disabled"
)

type Option struct {
	Name        string
	Type        string
	Default     interface{}
	Description string
	Required    bool
	Example     string
	Validator   func(interface{}) error
}

type Result struct {
	Status    string
	Data      interface{}
	Error     string
	StartTime time.Time
	EndTime   time.Time
	Output    []string
}

type AuthContext struct {
	TenantID   string
	UserID     string
	Username   string
	Role       string
	APIKey     string
	RemoteAddr string
}

type ModuleInfo struct {
	ID          string
	Name        string
	Version     string
	Author      string
	Description string
	Type        ModuleType
	Tags        []string
	Platforms   []string
	Dependencies []string
	MinVersion  string
	License     string
	Repository  string
	Icon        string
	Color       string
}

type Module interface {
	Info() ModuleInfo
	Init(ctx context.Context) error
	Run(ctx context.Context, opts map[string]interface{}, auth *AuthContext) (*Result, error)
	Stop(ctx context.Context) error
	Status() ModuleStatus
	Options() []Option
	Validate(opts map[string]interface{}) error
}

type HookType string

const (
	BeforeScan  HookType = "before_scan"
	AfterScan   HookType = "after_scan"
	BeforeExploit HookType = "before_exploit"
	AfterExploit  HookType = "after_exploit"
	OnResult    HookType = "on_result"
	OnError     HookType = "on_error"
	OnComplete  HookType = "on_complete"
)

type Hook func(ctx context.Context, data interface{}) error

type Hookable interface {
	RegisterHook(hookType HookType, hook Hook)
	ExecuteHooks(ctx context.Context, hookType HookType, data interface{}) error
}

type Configurable interface {
	Configure(config map[string]interface{}) error
}

type Reportable interface {
	Report(result *Result) (string, error)
}

type ProgressReporter interface {
	SetProgress(progress float64)
	Progress() float64
}

type Validatable interface {
	ValidateInput(opts map[string]interface{}) error
}

type Testable interface {
	Test(ctx context.Context) error
}

type Cleanable interface {
	Cleanup(ctx context.Context) error
}
