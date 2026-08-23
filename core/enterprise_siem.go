package core

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type SIEMType string

const (
	SIEMSplunk   SIEMType = "splunk"
	SIEMQRadar   SIEMType = "qradar"
	SIEMELK      SIEMType = "elastic"
	SIEMSyslog   SIEMType = "syslog"
	SIEMSumo     SIEMType = "sumologic"
	SIEMDatadog  SIEMType = "datadog"
)

type SIEMConfig struct {
	Type       SIEMType `json:"type"`
	Endpoint   string   `json:"endpoint"`
	Token      string   `json:"token"`
	Index      string   `json:"index"`
	Source     string   `json:"source"`
	Host       string   `json:"host"`
	Port       int      `json:"port"`
	Protocol   string   `json:"protocol"`
	Enabled    bool     `json:"enabled"`
}

type SIEMEvent struct {
	Timestamp  time.Time              `json:"@timestamp"`
	EventType  string                 `json:"event_type"`
	Severity   string                 `json:"severity"`
	Source     string                 `json:"source"`
	Hostname   string                 `json:"hostname"`
	Target     string                 `json:"target"`
	Detail     string                 `json:"detail"`
	User       string                 `json:"user"`
	SessionID  string                 `json:"session_id"`
	Findings   int                    `json:"findings"`
	Duration   string                 `json:"duration"`
	Tags       []string               `json:"tags"`
	Extra      map[string]interface{} `json:"extra"`
}

type SIEMClient struct {
	mu       sync.RWMutex
	configs  map[SIEMType]*SIEMConfig
	client   *http.Client
	hostname string
	eventsCh chan SIEMEvent
	stopCh   chan struct{}
	dataDir  string
}

var (
	GlobalSIEM   *SIEMClient
	siemInitOnce sync.Once
)

func StartSIEMClient() {
	siemInitOnce.Do(func() {
		homeDir, _ := os.UserHomeDir()
		dataDir := filepath.Join(homeDir, ".alfannan", "siem")
		os.MkdirAll(dataDir, 0700)

		GlobalSIEM = &SIEMClient{
			configs:  make(map[SIEMType]*SIEMConfig),
			client:   &http.Client{Timeout: 10 * time.Second},
			hostname: getHostname(),
			eventsCh: make(chan SIEMEvent, 10000),
			stopCh:   make(chan struct{}),
			dataDir:  dataDir,
		}
		GlobalSIEM.Start()
	})
}

func getHostname() string {
	h, _ := os.Hostname()
	return h
}

func (sc *SIEMClient) RegisterConfig(cfg SIEMConfig) {
	sc.mu.Lock()
	sc.configs[cfg.Type] = &cfg
	sc.mu.Unlock()

	fmt.Printf("  %sSIEM %s configured -> %s%s\n",
		Green+"✓"+Reset, cfg.Type, cfg.Endpoint, Reset)
}

func (sc *SIEMClient) Send(event SIEMEvent) {
	select {
	case sc.eventsCh <- event:
	default:
		// Drop if channel full
	}
}

func (sc *SIEMClient) Start() {
	go func() {
		for {
			select {
			case event := <-sc.eventsCh:
				sc.sendToAll(event)
			case <-sc.stopCh:
				return
			}
		}
	}()
}

func (sc *SIEMClient) Stop() {
	close(sc.stopCh)
}

func (sc *SIEMClient) sendToAll(event SIEMEvent) {
	sc.mu.RLock()
	defer sc.mu.RUnlock()

	for _, cfg := range sc.configs {
		if !cfg.Enabled {
			continue
		}
		switch cfg.Type {
		case SIEMSplunk:
			sc.sendSplunk(cfg, event)
		case SIEMELK:
			sc.sendElastic(cfg, event)
		case SIEMSyslog:
			sc.sendSyslog(cfg, event)
		case SIEMSumo:
			sc.sendSumo(cfg, event)
		case SIEMDatadog:
			sc.sendDatadog(cfg, event)
		case SIEMQRadar:
			sc.sendQRadar(cfg, event)
		}
	}
}

func (sc *SIEMClient) sendSplunk(cfg *SIEMConfig, event SIEMEvent) {
	payload := map[string]interface{}{
		"event":      event,
		"source":     cfg.Source,
		"sourcetype": "alfannan:security",
		"index":      cfg.Index,
		"host":       sc.hostname,
		"time":       event.Timestamp.Unix(),
	}

	data, _ := json.Marshal(payload)
	req, _ := http.NewRequest("POST", cfg.Endpoint+"/services/collector", bytes.NewBuffer(data))
	req.Header.Set("Authorization", "Splunk "+cfg.Token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := sc.client.Do(req)
	if err == nil {
		resp.Body.Close()
	}
}

func (sc *SIEMClient) sendElastic(cfg *SIEMConfig, event SIEMEvent) {
	action := map[string]interface{}{
		"index": map[string]string{
			"_index": cfg.Index,
			"_type":  "_doc",
		},
	}

	var buf bytes.Buffer
	actionData, _ := json.Marshal(action)
	buf.Write(actionData)
	buf.WriteByte('\n')
	eventData, _ := json.Marshal(event)
	buf.Write(eventData)
	buf.WriteByte('\n')

	req, _ := http.NewRequest("POST", cfg.Endpoint+"/_bulk", &buf)
	req.Header.Set("Content-Type", "application/x-ndjson")
	if cfg.Token != "" {
		req.Header.Set("Authorization", "ApiKey "+cfg.Token)
	}

	resp, err := sc.client.Do(req)
	if err == nil {
		resp.Body.Close()
	}
}

func (sc *SIEMClient) sendSyslog(cfg *SIEMConfig, event SIEMEvent) {
	severityMap := map[string]int{
		"critical": 2, "high": 3, "medium": 4, "low": 5, "info": 6,
	}
	sev := severityMap[strings.ToLower(event.Severity)]
	if sev == 0 {
		sev = 6
	}

	msg := fmt.Sprintf("<%d>%s alfannan[%d]: [%s] %s - %s",
		sev*8+10,
		event.Timestamp.Format(time.RFC3339),
		os.Getpid(),
		strings.ToUpper(event.EventType),
		event.Target,
		event.Detail,
	)

	addr := net.JoinHostPort(cfg.Host, fmt.Sprintf("%d", cfg.Port))
	conn, err := net.DialTimeout("udp", addr, 5*time.Second)
	if err == nil {
		conn.Write([]byte(msg))
		conn.Close()
	}
}

func (sc *SIEMClient) sendSumo(cfg *SIEMConfig, event SIEMEvent) {
	data, _ := json.Marshal(event)
	req, _ := http.NewRequest("POST", cfg.Endpoint, bytes.NewBuffer(data))
	req.Header.Set("Content-Type", "application/json")
	if cfg.Token != "" {
		req.Header.Set("X-Sumo-Key", cfg.Token)
	}
	resp, err := sc.client.Do(req)
	if err == nil {
		resp.Body.Close()
	}
}

func (sc *SIEMClient) sendDatadog(cfg *SIEMConfig, event SIEMEvent) {
	payload := []map[string]interface{}{
		{
			"title": fmt.Sprintf("Alfannan: %s", event.EventType),
			"text":  fmt.Sprintf("%s\nTarget: %s\nDetail: %s", event.EventType, event.Target, event.Detail),
			"alert_type": map[string]string{
				"critical": "error", "high": "warning", "medium": "info", "low": "info",
			}[strings.ToLower(event.Severity)],
			"source_type_name": "alfannan",
			"date_happened":    event.Timestamp.Unix(),
			"tags":             []string{fmt.Sprintf("severity:%s", event.Severity), fmt.Sprintf("type:%s", event.EventType)},
		},
	}

	data, _ := json.Marshal(payload)
	req, _ := http.NewRequest("POST", cfg.Endpoint+"/api/v1/events", bytes.NewBuffer(data))
	req.Header.Set("DD-API-KEY", cfg.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := sc.client.Do(req)
	if err == nil {
		resp.Body.Close()
	}
}

func (sc *SIEMClient) sendQRadar(cfg *SIEMConfig, event SIEMEvent) {
	payload := SIEMEventToCEF(event)
	req, _ := http.NewRequest("POST", cfg.Endpoint+"/api/events", bytes.NewBufferString(payload))
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set("Authorization", "Bearer "+cfg.Token)
	resp, err := sc.client.Do(req)
	if err == nil {
		resp.Body.Close()
	}
}

func SIEMEventToCEF(event SIEMEvent) string {
	sevMap := map[string]int{"critical": 10, "high": 8, "medium": 5, "low": 3, "info": 1}
	sev := sevMap[strings.ToLower(event.Severity)]
	hostname := getHostname()

	return fmt.Sprintf("CEF:0|Alfannan|Security|%s|%s|%s|%d|src=%s dst=%s msg=%s",
		Version,
		event.EventType,
		event.Detail,
		sev,
		hostname,
		event.Target,
		event.Detail,
	)
}

func SIEMLogScan(target, scanType string, findings int, duration time.Duration) {
	StartSIEMClient()
	event := SIEMEvent{
		Timestamp: time.Now(),
		EventType: "scan_complete",
		Severity:  "info",
		Source:    "alfannan",
		Hostname:  getHostname(),
		Target:    target,
		Detail:    fmt.Sprintf("%s scan completed: %d findings in %s", scanType, findings, duration),
		Findings:  findings,
		Duration:  duration.String(),
		Tags:      []string{"scan", scanType},
	}
	GlobalSIEM.Send(event)
}

func SIEMLogFinding(target, vulnType, severity, detail string) {
	StartSIEMClient()
	event := SIEMEvent{
		Timestamp: time.Now(),
		EventType: "finding_" + vulnType,
		Severity:  severity,
		Source:    "alfannan",
		Hostname:  getHostname(),
		Target:    target,
		Detail:    detail,
		Tags:      []string{"finding", vulnType, severity},
	}
	GlobalSIEM.Send(event)
}

func SIEMLoginEvent(username, target string, success bool) {
	StartSIEMClient()
	sev := "medium"
	if !success {
		sev = "high"
	}
	event := SIEMEvent{
		Timestamp: time.Now(),
		EventType: "login_attempt",
		Severity:  sev,
		Source:    "alfannan",
		Hostname:  getHostname(),
		Target:    target,
		Detail:    fmt.Sprintf("Login attempt by %s: %v", username, success),
		User:      username,
		Tags:      []string{"auth", "login"},
	}
	GlobalSIEM.Send(event)
}

func InitSplunk(endpoint, token, index string) {
	StartSIEMClient()
	GlobalSIEM.RegisterConfig(SIEMConfig{
		Type: SIEMSplunk, Endpoint: endpoint, Token: token,
		Index: index, Source: "alfannan", Enabled: true,
	})
}

func InitELK(endpoint, apiKey, index string) {
	StartSIEMClient()
	GlobalSIEM.RegisterConfig(SIEMConfig{
		Type: SIEMELK, Endpoint: endpoint, Token: apiKey,
		Index: index, Enabled: true,
	})
}

func InitSyslog(host string, port int) {
	StartSIEMClient()
	GlobalSIEM.RegisterConfig(SIEMConfig{
		Type: SIEMSyslog, Host: host, Port: port,
		Protocol: "udp", Enabled: true,
	})
}

func PrintSIEMStatus() {
	StartSIEMClient()
	GlobalSIEM.mu.RLock()
	defer GlobalSIEM.mu.RUnlock()

	fmt.Printf("\n  %sSIEM Integration Status%s\n", Bold+Cyan, Reset)
	fmt.Printf("  %s\n", strings.Repeat("═", 40))
	for _, cfg := range GlobalSIEM.configs {
		status := Green + "enabled" + Reset
		if !cfg.Enabled {
			status = Red + "disabled" + Reset
		}
		fmt.Printf("  %s%-12s%s %s %s\n", Cyan, cfg.Type, Reset, status, BrightBlack+cfg.Endpoint+Reset)
	}
	if len(GlobalSIEM.configs) == 0 {
		fmt.Printf("  %sNo SIEM configured%s\n", BrightBlack, Reset)
	}
	fmt.Println()
}
