package pipeline

import (
	"fmt"
	"time"
)

type PhaseID int

const (
	PhaseTargetIntake  PhaseID = iota
	PhaseOSINTRecon
	PhaseNetworkRecon
	PhaseVulnDetection
	PhaseExploitation
	PhasePostExploit
	PhaseC2
	PhaseReporting
	PhaseCleanup
)

var PhaseNames = map[PhaseID]string{
	PhaseTargetIntake:  "Target Intake - استقبال الهدف",
	PhaseOSINTRecon:    "OSINT Reconnaissance - استطلاع ذكي",
	PhaseNetworkRecon:  "Network Reconnaissance - استطلاع الشبكة",
	PhaseVulnDetection: "Vulnerability Detection - اكتشاف الثغرات",
	PhaseExploitation:  "Exploitation - استغلال",
	PhasePostExploit:   "Post-Exploitation - ما بعد الاستغلال",
	PhaseC2:            "C2 Persistence - التحكم الدائم",
	PhaseReporting:     "Reporting - التقرير",
	PhaseCleanup:       "Cleanup - التنظيف",
}

var PhaseEmojis = map[PhaseID]string{
	PhaseTargetIntake: "🎯",
	PhaseOSINTRecon:   "🌐",
	PhaseNetworkRecon: "🔍",
	PhaseVulnDetection: "⚡",
	PhaseExploitation:  "💥",
	PhasePostExploit:   "🔑",
	PhaseC2:            "📡",
	PhaseReporting:     "📊",
	PhaseCleanup:       "🧹",
}

type PhaseConfig struct {
	ID      PhaseID
	Enabled bool
	Timeout time.Duration
	Options map[string]interface{}
}

type PhaseResult struct {
	Phase     PhaseID
	StartTime time.Time
	EndTime   time.Time
	Success   bool
	Summary   string
	Error     string
	Artifacts []string
	Data      interface{}
}

type PipelineConfig struct {
	Target      string
	Lhost       string
	Lport       int
	Interactive bool
	Deep        bool
	Stealth     bool
	Verbose     bool
	Timeout     time.Duration
	Phases      []PhaseConfig
}

type Pipeline struct {
	Config    PipelineConfig
	Domain    string
	IP        string
	PhaseResults map[PhaseID]*PhaseResult
	Artifacts    []string
	StartTime    time.Time
	EndTime      time.Time
	OnPhaseStart func(phase PhaseID, name string)
	OnPhaseEnd   func(phase PhaseID, result *PhaseResult)
	OnConfirm    func(prompt string) bool
}

func (p *Pipeline) log(format string, args ...interface{}) {
	if p.Config.Verbose {
		p.emit("[+] " + format, args...)
	}
}

func (p *Pipeline) emit(format string, args ...interface{}) {
	if len(args) > 0 {
		fmt.Printf(format+"\n", args...)
	} else {
		fmt.Println(format)
	}
}

func (p *Pipeline) warn(format string, args ...interface{}) {
	p.emit("[!] "+format, args...)
}

func (p *Pipeline) success(format string, args ...interface{}) {
	p.emit("[✓] "+format, args...)
}

func New(target, lhost string, lport int, interactive bool) *Pipeline {
	return &Pipeline{
		Config: PipelineConfig{
			Target:      target,
			Lhost:       lhost,
			Lport:       lport,
			Interactive: interactive,
			Timeout:     10 * time.Minute,
			Phases:      defaultPhases(),
		},
		PhaseResults: make(map[PhaseID]*PhaseResult),
		StartTime:    time.Now(),
	}
}

func defaultPhases() []PhaseConfig {
	return []PhaseConfig{
		{ID: PhaseTargetIntake, Enabled: true, Timeout: 30 * time.Second},
		{ID: PhaseOSINTRecon, Enabled: true, Timeout: 3 * time.Minute},
		{ID: PhaseNetworkRecon, Enabled: true, Timeout: 5 * time.Minute},
		{ID: PhaseVulnDetection, Enabled: true, Timeout: 10 * time.Minute},
		{ID: PhaseExploitation, Enabled: true, Timeout: 10 * time.Minute},
		{ID: PhasePostExploit, Enabled: true, Timeout: 5 * time.Minute},
		{ID: PhaseC2, Enabled: false, Timeout: 5 * time.Minute},
		{ID: PhaseReporting, Enabled: true, Timeout: 1 * time.Minute},
		{ID: PhaseCleanup, Enabled: false, Timeout: 30 * time.Second},
	}
}
