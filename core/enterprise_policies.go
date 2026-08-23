package core

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type ScanPolicy struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	Description     string    `json:"description"`
	ClientID        string    `json:"client_id"`
	CreatedBy       string    `json:"created_by"`
	CreatedAt       time.Time `json:"created_at"`
	UpdatedAt       time.Time `json:"updated_at"`
	Enabled         bool      `json:"enabled"`

	// Scope
	Targets         []string  `json:"targets"`
	ExcludeTargets  []string  `json:"exclude_targets"`
	PortRange       string    `json:"port_range"`
	Protocols       []string  `json:"protocols"`

	// Scanning depth
	DeepScan        bool      `json:"deep_scan"`
	WebScan         bool      `json:"web_scan"`
	SQLiScan        bool      `json:"sqli_scan"`
	BankingScan     bool      `json:"banking_scan"`
	ADScan          bool      `json:"ad_scan"`
	CloudScan       bool      `json:"cloud_scan"`
	ContainerScan   bool      `json:"container_scan"`

	// Timing
	MaxThreads      int       `json:"max_threads"`
	Timeout         int       `json:"timeout"`
	Delay           int       `json:"delay"`
	MaxRate         int       `json:"max_rate"`

	// Evasion
	StealthMode     bool      `json:"stealth_mode"`
	EvasionLevel   int       `json:"evasion_level"`
	WAFBypass      bool      `json:"waf_bypass"`
	ProxyChain      string    `json:"proxy_chain"`

	// Reporting
	ReportFormats   []string  `json:"report_formats"`
	ComplianceStd   []string  `json:"compliance_standards"`
	AutoReport      bool      `json:"auto_report"`
	ReportEmail     string    `json:"report_email"`

	// Schedule
	ScheduleEnabled bool      `json:"schedule_enabled"`
	ScheduleCron    string    `json:"schedule_cron"`
	ScheduleTime    string    `json:"schedule_time"`
	ScheduleDays    []string  `json:"schedule_days"`

	// Notifications
	NotifyOnComplete bool     `json:"notify_on_complete"`
	NotifyOnFindings bool     `json:"notify_on_findings"`
	NotifyThreshold  int      `json:"notify_threshold"`
	WebhookURL       string   `json:"webhook_url"`

	// Compliance mapping
	ComplianceMapping map[string][]string `json:"compliance_mapping"`
}

type PolicyManager struct {
	mu       sync.RWMutex
	policies map[string]*ScanPolicy
	dataDir  string
}

var GlobalPolicies *PolicyManager

func init() {
	homeDir, _ := os.UserHomeDir()
	dataDir := filepath.Join(homeDir, ".alfannan", "policies")
	os.MkdirAll(dataDir, 0700)
	GlobalPolicies = NewPolicyManager(dataDir)
	GlobalPolicies.Load()
}

func NewPolicyManager(dataDir string) *PolicyManager {
	return &PolicyManager{
		policies: make(map[string]*ScanPolicy),
		dataDir:  dataDir,
	}
}

func (pm *PolicyManager) Create(name, description, clientID, createdBy string) *ScanPolicy {
	pm.mu.Lock()

	policy := &ScanPolicy{
		ID:          generateID(),
		Name:        name,
		Description: description,
		ClientID:    clientID,
		CreatedBy:   createdBy,
		CreatedAt:   time.Now(),
		UpdatedAt:   time.Now(),
		Enabled:     true,
		PortRange:   "1-10000",
		Protocols:   []string{"tcp", "udp"},
		DeepScan:    true,
		WebScan:     true,
		SQLiScan:    true,
		MaxThreads:  200,
		Timeout:     10,
		StealthMode: false,
		EvasionLevel: 0,
		ReportFormats: []string{"pdf", "html", "json"},
		ComplianceMapping: make(map[string][]string),
	}
	pm.policies[policy.ID] = policy
	pm.mu.Unlock()
	pm.Save()
	return policy
}

func (pm *PolicyManager) Get(id string) *ScanPolicy {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	return pm.policies[id]
}

func (pm *PolicyManager) Update(policy *ScanPolicy) {
	pm.mu.Lock()
	policy.UpdatedAt = time.Now()
	pm.policies[policy.ID] = policy
	pm.mu.Unlock()
	pm.Save()
}

func (pm *PolicyManager) Delete(id string) {
	pm.mu.Lock()
	delete(pm.policies, id)
	pm.mu.Unlock()
	pm.Save()
}

func (pm *PolicyManager) List() []*ScanPolicy {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	var list []*ScanPolicy
	for _, p := range pm.policies {
		list = append(list, p)
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].CreatedAt.After(list[j].CreatedAt)
	})
	return list
}

func (pm *PolicyManager) ListByClient(clientID string) []*ScanPolicy {
	pm.mu.RLock()
	defer pm.mu.RUnlock()
	var list []*ScanPolicy
	for _, p := range pm.policies {
		if p.ClientID == clientID {
			list = append(list, p)
		}
	}
	return list
}

func (pm *PolicyManager) CreateDefaultPolicies() {
	defaults := []struct {
		name        string
		description string
		deep        bool
		banking     bool
		ad          bool
		stealth     bool
		evasion     int
		portRange   string
	}{
		{"Quick Scan", "Fast scan of common ports and basic web vulns", false, false, false, false, 0, "80,443,22,21,3306,3389"},
		{"Full Audit", "Comprehensive scan with deep web analysis", true, false, false, false, 0, "1-65535"},
		{"Stealth Assessment", "Low-and-slow stealth scan for IDS evasion", true, false, false, true, 3, "1-10000"},
		{"PCI-DSS Compliance", "Scan aligned with PCI-DSS requirement 11", true, false, false, false, 0, "1-65535"},
		{"Banking Security", "Banking-specific with 2FA and SWIFT testing", true, true, false, false, 1, "1-65535"},
		{"AD Enterprise", "Active Directory focused assessment", true, false, true, true, 2, "389,636,3268,3269,88,464"},
		{"Web Application", "Deep web application security scan", true, false, false, false, 0, "80,443,8080,8443"},
		{"External Perimeter", "External facing assets quick assessment", false, false, false, true, 2, "80,443,22,21"},
		{"Full Compliance", "All modules + compliance reporting", true, true, true, false, 0, "1-65535"},
		{"Cloud Infrastructure", "Cloud-hosted asset scanning", true, false, false, false, 0, "1-65535"},
	}

	for _, d := range defaults {
		policy := pm.Create(d.name, d.description, "default", "system")
		policy.DeepScan = d.deep
		policy.BankingScan = d.banking
		policy.ADScan = d.ad
		policy.StealthMode = d.stealth
		policy.EvasionLevel = d.evasion
		policy.PortRange = d.portRange
		if d.banking {
			policy.ComplianceStd = []string{"PCI-DSS", "ISO 27001"}
		}
		if d.name == "PCI-DSS Compliance" {
			policy.ComplianceStd = []string{"PCI-DSS"}
		}
		pm.Update(policy)
	}
}

func (pm *PolicyManager) ApplyPolicy(policyID, target string) map[string]interface{} {
	policy := pm.Get(policyID)
	if policy == nil {
		return nil
	}

	config := map[string]interface{}{
		"target":        target,
		"deep_scan":     policy.DeepScan,
		"web_scan":      policy.WebScan,
		"sqli_scan":     policy.SQLiScan,
		"banking_scan":  policy.BankingScan,
		"ad_scan":       policy.ADScan,
		"port_range":    policy.PortRange,
		"threads":       policy.MaxThreads,
		"timeout":       policy.Timeout,
		"delay":         policy.Delay,
		"stealth":       policy.StealthMode,
		"evasion_level": policy.EvasionLevel,
		"waf_bypass":    policy.WAFBypass,
	}

	return config
}

func (pm *PolicyManager) Save() {
	pm.mu.RLock()
	defer pm.mu.RUnlock()

	for id, policy := range pm.policies {
		path := filepath.Join(pm.dataDir, id+".json")
		data, _ := json.MarshalIndent(policy, "", "  ")
		if err := os.MkdirAll(pm.dataDir, 0700); err != nil {
			continue
		}
		os.WriteFile(path, data, 0600)
	}
}

func (pm *PolicyManager) Load() {
	files, _ := filepath.Glob(filepath.Join(pm.dataDir, "*.json"))
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var policy ScanPolicy
		if err := json.Unmarshal(data, &policy); err == nil {
			pm.mu.Lock()
			pm.policies[policy.ID] = &policy
			pm.mu.Unlock()
		}
	}

	if len(pm.policies) == 0 {
		pm.CreateDefaultPolicies()
	}
}

func (pm *PolicyManager) PrintPolicies() {
	policies := pm.List()
	if len(policies) == 0 {
		fmt.Printf("  %sNo scan policies defined%s\n", BrightBlack, Reset)
		return
	}

	fmt.Printf("\n  %sScan Policies (%d)%s\n", Bold+Cyan, len(policies), Reset)
	fmt.Printf("  %s\n", strings.Repeat("═", 70))
	fmt.Printf("  %s    %-25s %-15s %s%s\n", Bold, "Name", "Type", "Ports", Reset)
	fmt.Printf("  %s\n", strings.Repeat("─", 70))

	for i, p := range policies {
		id := fmt.Sprintf("%d", i+1)
		name := p.Name
		if len(name) > 24 {
			name = name[:21] + "..."
		}
		scanType := "Standard"
		if p.DeepScan {
			scanType = "Deep"
		}
		if p.BankingScan {
			scanType = "Banking"
		}
		if p.ADScan {
			scanType = "AD"
		}
		if p.DeepScan && p.BankingScan && p.ADScan {
			scanType = "Full"
		}
		enabled := Green + "●" + Reset
		if !p.Enabled {
			enabled = Red + "○" + Reset
		}
		fmt.Printf("  %s %-2s %s%-25s%s %-15s %s\n",
			enabled, id,
			Cyan, name, Reset, scanType, p.PortRange)
	}
	fmt.Println()
}

func (pm *PolicyManager) PrintPolicyDetail(id string) {
	policy := pm.Get(id)
	if policy == nil {
		// Try index-based lookup
		policies := pm.List()
		idx := 0
		if n, _ := fmt.Sscanf(id, "%d", &idx); n == 1 && idx > 0 && idx <= len(policies) {
			policy = policies[idx-1]
		}
	}
	if policy == nil {
		fmt.Printf("  %sPolicy not found%s\n", Yellow, Reset)
		return
	}

	fmt.Printf("\n  %sPolicy: %s%s\n", Bold+Cyan, policy.Name, Reset)
	fmt.Printf("  %s\n", strings.Repeat("═", 50))
	fmt.Printf("  ID:          %s\n", policy.ID)
	fmt.Printf("  Description: %s\n", policy.Description)
	fmt.Printf("  Created:     %s\n", policy.CreatedAt.Format(time.RFC1123))
	fmt.Printf("  Updated:     %s\n", policy.UpdatedAt.Format(time.RFC1123))
	fmt.Printf("  Enabled:     %v\n", policy.Enabled)
	fmt.Println()
	fmt.Printf("  %sScan Settings:%s\n", Bold, Reset)
	fmt.Printf("    Port Range:     %s\n", policy.PortRange)
	fmt.Printf("    Protocols:      %s\n", strings.Join(policy.Protocols, ", "))
	fmt.Printf("    Deep Scan:      %v\n", policy.DeepScan)
	fmt.Printf("    Web Scan:       %v\n", policy.WebScan)
	fmt.Printf("    SQLi Scan:      %v\n", policy.SQLiScan)
	fmt.Printf("    Banking Scan:   %v\n", policy.BankingScan)
	fmt.Printf("    AD Scan:        %v\n", policy.ADScan)
	fmt.Println()
	fmt.Printf("  %sTiming:%s\n", Bold, Reset)
	fmt.Printf("    Max Threads:    %d\n", policy.MaxThreads)
	fmt.Printf("    Timeout:        %ds\n", policy.Timeout)
	fmt.Printf("    Delay:          %dms\n", policy.Delay)
	fmt.Println()
	fmt.Printf("  %sEvasion:%s\n", Bold, Reset)
	fmt.Printf("    Stealth Mode:   %v\n", policy.StealthMode)
	fmt.Printf("    Evasion Level:  %d\n", policy.EvasionLevel)
	fmt.Printf("    WAF Bypass:     %v\n", policy.WAFBypass)
	fmt.Println()
	fmt.Printf("  %sReporting:%s\n", Bold, Reset)
	fmt.Printf("    Formats:        %s\n", strings.Join(policy.ReportFormats, ", "))
	fmt.Printf("    Compliance:     %s\n", strings.Join(policy.ComplianceStd, ", "))
	fmt.Printf("    Auto Report:    %v\n", policy.AutoReport)
	fmt.Println()
	if policy.ScheduleEnabled {
		fmt.Printf("  %sSchedule:%s\n", Bold, Reset)
		fmt.Printf("    Time:  %s\n", policy.ScheduleTime)
		fmt.Printf("    Days:  %s\n", strings.Join(policy.ScheduleDays, ", "))
		fmt.Println()
	}
}

func (pm *PolicyManager) CreateFromTemplate(name, templateID string) *ScanPolicy {
	template := pm.Get(templateID)
	if template == nil {
		return nil
	}

	policy := pm.Create(name, "Derived from: "+template.Name, template.ClientID, template.CreatedBy)
	policy.DeepScan = template.DeepScan
	policy.WebScan = template.WebScan
	policy.SQLiScan = template.SQLiScan
	policy.BankingScan = template.BankingScan
	policy.ADScan = template.ADScan
	policy.PortRange = template.PortRange
	policy.MaxThreads = template.MaxThreads
	policy.Timeout = template.Timeout
	policy.StealthMode = template.StealthMode
	policy.EvasionLevel = template.EvasionLevel
	policy.WAFBypass = template.WAFBypass
	policy.ReportFormats = template.ReportFormats
	policy.ComplianceStd = template.ComplianceStd
	pm.Update(policy)
	return policy
}

func (pm *PolicyManager) ScheduleScan(policyID string, target string, cronExpr string) error {
	policy := pm.Get(policyID)
	if policy == nil {
		return fmt.Errorf("policy not found")
	}
	policy.ScheduleEnabled = true
	policy.ScheduleCron = cronExpr
	policy.Targets = append(policy.Targets, target)
	pm.Update(policy)

	AuditLogEvent(EventPolicyChange, fmt.Sprintf("Scheduled scan: %s -> %s (%s)", policy.Name, target, cronExpr), "info")
	return nil
}

func ApplyScanPolicy(policyID string) map[string]interface{} {
	policy := GlobalPolicies.Get(policyID)
	if policy == nil {
		return nil
	}
	return GlobalPolicies.ApplyPolicy(policyID, strings.Join(policy.Targets, ","))
}
