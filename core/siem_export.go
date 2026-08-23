package core

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const (
	SIEMSentinel  SIEMType = "sentinel"
	SIEMCEF       SIEMType = "cef"
	SIEMJSON      SIEMType = "json"
)

type SIEMExportEvent struct {
	Timestamp   string `json:"timestamp"`
	EventType   string `json:"event_type"`
	SourceIP    string `json:"source_ip"`
	TargetIP    string `json:"target_ip"`
	TargetPort  int    `json:"target_port"`
	Protocol    string `json:"protocol"`
	Severity    string `json:"severity"`
	VulnID      string `json:"vulnerability_id"`
	VulnName    string `json:"vulnerability_name"`
	Description string `json:"description"`
	Remediation string `json:"remediation"`
	Reference   string `json:"reference"`
	RawData     string `json:"raw_data,omitempty"`
}

type SIEMExporter struct {
	OutputDir string
	Format    SIEMType
	Events    []SIEMExportEvent
}

func NewSIEMExporter(outputDir string, format SIEMType) *SIEMExporter {
	return &SIEMExporter{
		OutputDir: outputDir,
		Format:    format,
		Events:    make([]SIEMExportEvent, 0),
	}
}

func (s *SIEMExporter) AddVuln(v SIEMExportEvent) {
	s.Events = append(s.Events, v)
}

func (s *SIEMExporter) AddVulnerability(sourceIP, targetIP string, port int, sev, vulnType, desc, remediation, ref string) {
	s.AddVuln(SIEMExportEvent{
		Timestamp:   time.Now().UTC().Format(time.RFC3339),
		EventType:   "vulnerability_found",
		SourceIP:    sourceIP,
		TargetIP:    targetIP,
		TargetPort:  port,
		Protocol:    "tcp",
		Severity:    sev,
		VulnID:      vulnType,
		VulnName:    vulnType,
		Description: desc,
		Remediation: remediation,
		Reference:   ref,
	})
}

func (s *SIEMExporter) AddOpenPort(sourceIP, targetIP string, port int, service string) {
	s.AddVuln(SIEMExportEvent{
		Timestamp:   time.Now().UTC().Format(time.RFC3339),
		EventType:   "open_port",
		SourceIP:    sourceIP,
		TargetIP:    targetIP,
		TargetPort:  port,
		Protocol:    "tcp",
		Severity:    "Informational",
		Description: fmt.Sprintf("Open port %d/%s detected", port, service),
	})
}

func (s *SIEMExporter) Export() (string, error) {
	if err := os.MkdirAll(s.OutputDir, 0755); err != nil {
		return "", fmt.Errorf("create output dir: %w", err)
	}

	timestamp := time.Now().Format("20060102_150405")
	var outputPath string

	switch s.Format {
	case SIEMSplunk, SIEMELK:
		outputPath = filepath.Join(s.OutputDir, fmt.Sprintf("alfannan_splunk_%s.json", timestamp))
		if err := s.exportSplunk(outputPath); err != nil {
			return "", err
		}
	case SIEMQRadar:
		outputPath = filepath.Join(s.OutputDir, fmt.Sprintf("alfannan_qradar_%s.leef", timestamp))
		if err := s.exportQRadar(outputPath); err != nil {
			return "", err
		}
	case SIEMSentinel:
		outputPath = filepath.Join(s.OutputDir, fmt.Sprintf("alfannan_sentinel_%s.json", timestamp))
		if err := s.exportSentinel(outputPath); err != nil {
			return "", err
		}
	case SIEMCEF:
		outputPath = filepath.Join(s.OutputDir, fmt.Sprintf("alfannan_cef_%s.cef", timestamp))
		if err := s.exportCEF(outputPath); err != nil {
			return "", err
		}
	case SIEMJSON:
		outputPath = filepath.Join(s.OutputDir, fmt.Sprintf("alfannan_events_%s.json", timestamp))
		if err := s.exportJSON(outputPath); err != nil {
			return "", err
		}
	case SIEMSyslog:
		outputPath = filepath.Join(s.OutputDir, fmt.Sprintf("alfannan_syslog_%s.log", timestamp))
		if err := s.exportSyslog(outputPath); err != nil {
			return "", err
		}
	default:
		return "", fmt.Errorf("unsupported SIEM format: %s", s.Format)
	}

	return outputPath, nil
}

func (s *SIEMExporter) exportSplunk(path string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	for _, ev := range s.Events {
		data, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		if _, err := f.Write(data); err != nil {
			return err
		}
		if _, err := f.Write([]byte("\n")); err != nil {
			return err
		}
	}
	return nil
}

func (s *SIEMExporter) exportQRadar(path string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	header := "LEEF:2.0|Al-Fannan|Security|1.0|Vulnerability|devTime|srcIP|tgtIP|tgtPort|severity|vulnID|vulnName|msg\n"
	if _, err := f.WriteString(header); err != nil {
		return err
	}

	for _, ev := range s.Events {
		line := fmt.Sprintf("LEEF:2.0|Al-Fannan|Security|1.0|%s|%s|%s|%s|%d|%s|%s|%s|%s\n",
			ev.EventType, ev.Timestamp, ev.SourceIP, ev.TargetIP, ev.TargetPort,
			ev.Severity, ev.VulnID, ev.VulnName, 		EscapeLEEF(ev.Description))
		if _, err := f.WriteString(line); err != nil {
			return err
		}
	}
	return nil
}

func (s *SIEMExporter) exportSentinel(path string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	for _, ev := range s.Events {
		sentinel := map[string]interface{}{
			"TimeGenerated":    ev.Timestamp,
			"EventType":        ev.EventType,
			"Computer":         ev.TargetIP,
			"SourceIP":         ev.SourceIP,
			"TargetIP":         ev.TargetIP,
			"TargetPort":       ev.TargetPort,
			"Severity":         ev.Severity,
			"VulnerabilityID":  ev.VulnID,
			"VulnerabilityName": ev.VulnName,
			"Description":      ev.Description,
			"Remediation":      ev.Remediation,
			"SourceSystem":     "Al-Fannan",
			"Type":             "SecurityAlert",
		}
		data, err := json.Marshal(sentinel)
		if err != nil {
			return err
		}
		if _, err := f.Write(data); err != nil {
			return err
		}
		if _, err := f.Write([]byte("\n")); err != nil {
			return err
		}
	}
	return nil
}

func (s *SIEMExporter) exportCEF(path string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	sevMap := map[string]int{
		"Critical": 10, "High": 8, "Medium": 5, "Low": 3, "Informational": 1,
	}

	for _, ev := range s.Events {
		cef := fmt.Sprintf("CEF:0|Al-Fannan|SecurityScanner|1.0|%s|%s|%d|src=%s dst=%s dpt=%d msg=%s\n",
			ev.VulnID, ev.VulnName, sevMap[ev.Severity],
			ev.SourceIP, ev.TargetIP, ev.TargetPort,
			EscapeCEF(ev.Description))
		if _, err := f.WriteString(cef); err != nil {
			return err
		}
	}
	return nil
}

func (s *SIEMExporter) exportJSON(path string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	data, err := json.MarshalIndent(s.Events, "", "  ")
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return err
}

func EscapeLEEF(s string) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '|':
			b = append(b, '\\', '|')
		case '\\':
			b = append(b, '\\', '\\')
		case '\n':
			b = append(b, '\\', 'n')
		default:
			b = append(b, s[i])
		}
	}
	return string(b)
}

func (s *SIEMExporter) exportSyslog(path string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	facility := 1
	for _, ev := range s.Events {
		sev := 5
		switch ev.Severity {
		case "Critical":
			sev = 1
		case "High":
			sev = 2
		case "Medium":
			sev = 4
		case "Low":
			sev = 5
		}
		priority := facility*8 + sev
		line := fmt.Sprintf("<%d>%s %s Al-Fannan[%d]: [%s] %s - %s (target=%s port=%d)\n",
			priority, ev.Timestamp, ev.SourceIP, ev.TargetPort,
			ev.EventType, ev.VulnName, ev.Description, ev.TargetIP, ev.TargetPort)
		if _, err := f.WriteString(line); err != nil {
			return err
		}
	}
	return nil
}

func EscapeCEF(s string) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '=':
			b = append(b, '\\', '=')
		case '\\':
			b = append(b, '\\', '\\')
		case '\n':
			b = append(b, '\\', 'n')
		default:
			b = append(b, s[i])
		}
	}
	return string(b)
}

func ExportToSIEM(events []SIEMExportEvent, outputDir string, format SIEMType) (string, error) {
	exporter := NewSIEMExporter(outputDir, format)
	exporter.Events = events
	return exporter.Export()
}
