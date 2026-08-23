package scanner

import (
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"

	"alfannan/core"
)

type BankingIssue struct {
	Endpoint   string `json:"endpoint"`
	Type       string `json:"type"`
	Detail     string `json:"detail"`
	Severity   string `json:"severity"`
	Ref        string `json:"ref,omitempty"`
	DetectedBy string `json:"detected_by"`
	Timestamp  string `json:"timestamp"`
}

type BankingResults struct {
	BankingEndpoints  []BankingIssue `json:"banking_endpoints"`
	PCICompliance     []BankingIssue `json:"pci_compliance"`
	SWIFTSecurity     []BankingIssue `json:"swift_security"`
	ISO20022Security  []BankingIssue `json:"iso20022_security"`
	OpenBanking       []BankingIssue `json:"open_banking"`
	CoreBanking       []BankingIssue `json:"core_banking"`
	TransferSecurity  []BankingIssue `json:"transfer_security"`
	FraudDetection    []BankingIssue `json:"fraud_detection"`
	CardSecurity      []BankingIssue `json:"card_security"`
	Tokenization      []BankingIssue `json:"tokenization"`
	LoanSecurity      []BankingIssue `json:"loan_security"`
	ForexSecurity     []BankingIssue `json:"forex_security"`
	EnterpriseAuth    []BankingIssue `json:"enterprise_auth"`
	CloudMetadata     []BankingIssue `json:"cloud_metadata"`
	APIGateway        []BankingIssue `json:"api_gateway"`
	RateLimiting      []BankingIssue `json:"rate_limiting"`
	EncryptionAudit   []BankingIssue `json:"encryption_audit"`
	SupplyChain       []BankingIssue `json:"supply_chain"`
}

type EnterpriseResults struct {
	SupplyChain        []BankingIssue `json:"supply_chain"`
	ContainerSecurity  []BankingIssue `json:"container_security"`
	Infrastructure     []BankingIssue `json:"infrastructure"`
	SSRFDeep           []BankingIssue `json:"ssrf_deep"`
	JWTSecurity        []BankingIssue `json:"jwt_security"`
	OAuthDeep          []BankingIssue `json:"oauth_deep"`
	WAFBypass          []BankingIssue `json:"waf_bypass"`
	Log4j              []BankingIssue `json:"log4j"`
	MemoryAudit        []BankingIssue `json:"memory_audit"`
	ComplianceEnterprise []BankingIssue `json:"compliance_enterprise"`
}

var ScanBankingData BankingResults
var ScanEnterpriseData EnterpriseResults

func findPluginScript(name string) string {
	paths := []string{
		filepath.Join("scripts", name),
		filepath.Join("..", "scripts", name),
		filepath.Join(core.CFG.OutputDir, "..", "scripts", name),
	}
	for _, p := range paths {
		abs, err := filepath.Abs(p)
		if err == nil {
			if _, err := exec.Command("test", "-f", abs).CombinedOutput(); err == nil {
				return abs
			}
		}
	}
	return ""
}

func RunBankingScan(target string) *BankingResults {
	ScanBankingData = BankingResults{}

	script := findPluginScript("banking_scanner.py")
	if script == "" {
		script = findPluginScript("plugin_runner.py")
		if script == "" {
			return &ScanBankingData
		}
		cmd := exec.Command("python3", script, "run", "banking", target)
		output, err := cmd.Output()
		if err != nil {
			return &ScanBankingData
		}
		var pluginResult map[string]interface{}
		if err := json.Unmarshal(output, &pluginResult); err != nil {
			return &ScanBankingData
		}
		fillBankingResults(pluginResult)
		return &ScanBankingData
	}

	cmd := exec.Command("python3", script, target)
	output, err := cmd.Output()
	if err != nil {
		return &ScanBankingData
	}

	var rawResults map[string]interface{}
	if err := json.Unmarshal(output, &rawResults); err != nil {
		return &ScanBankingData
	}
	fillBankingResults(rawResults)
	return &ScanBankingData
}

func fillBankingResults(raw map[string]interface{}) {
	for key, val := range raw {
		issues := parseIssues(val)
		switch key {
		case "banking_endpoints":
			ScanBankingData.BankingEndpoints = issues
		case "pci_compliance":
			ScanBankingData.PCICompliance = issues
		case "swift_security":
			ScanBankingData.SWIFTSecurity = issues
		case "iso20022_security":
			ScanBankingData.ISO20022Security = issues
		case "open_banking":
			ScanBankingData.OpenBanking = issues
		case "core_banking":
			ScanBankingData.CoreBanking = issues
		case "transfer_security":
			ScanBankingData.TransferSecurity = issues
		case "fraud_detection":
			ScanBankingData.FraudDetection = issues
		case "card_security":
			ScanBankingData.CardSecurity = issues
		case "tokenization":
			ScanBankingData.Tokenization = issues
		case "loan_security":
			ScanBankingData.LoanSecurity = issues
		case "forex_security":
			ScanBankingData.ForexSecurity = issues
		case "enterprise_auth":
			ScanBankingData.EnterpriseAuth = issues
		case "cloud_metadata":
			ScanBankingData.CloudMetadata = issues
		case "api_gateway":
			ScanBankingData.APIGateway = issues
		case "rate_limiting":
			ScanBankingData.RateLimiting = issues
		case "encryption_audit":
			ScanBankingData.EncryptionAudit = issues
		case "supply_chain":
			ScanBankingData.SupplyChain = issues
		}
	}
}

func RunEnterpriseScan(target string) *EnterpriseResults {
	ScanEnterpriseData = EnterpriseResults{}

	script := findPluginScript("enterprise_scanner.py")
	if script == "" {
		return &ScanEnterpriseData
	}

	cmd := exec.Command("python3", script, target)
	output, err := cmd.Output()
	if err != nil {
		return &ScanEnterpriseData
	}

	var rawResults map[string]interface{}
	if err := json.Unmarshal(output, &rawResults); err != nil {
		return &ScanEnterpriseData
	}

	for key, val := range rawResults {
		issues := parseIssues(val)
		switch key {
		case "supply_chain":
			ScanEnterpriseData.SupplyChain = issues
		case "container_security":
			ScanEnterpriseData.ContainerSecurity = issues
		case "infrastructure":
			ScanEnterpriseData.Infrastructure = issues
		case "ssrf_deep":
			ScanEnterpriseData.SSRFDeep = issues
		case "jwt_security":
			ScanEnterpriseData.JWTSecurity = issues
		case "oauth_deep":
			ScanEnterpriseData.OAuthDeep = issues
		case "waf_bypass":
			ScanEnterpriseData.WAFBypass = issues
		case "log4j":
			ScanEnterpriseData.Log4j = issues
		case "memory_audit":
			ScanEnterpriseData.MemoryAudit = issues
		case "compliance_enterprise":
			ScanEnterpriseData.ComplianceEnterprise = issues
		}
	}
	return &ScanEnterpriseData
}

func parseIssues(val interface{}) []BankingIssue {
	var issues []BankingIssue
	switch v := val.(type) {
	case []interface{}:
		for _, item := range v {
			if m, ok := item.(map[string]interface{}); ok {
				issue := BankingIssue{
					Endpoint:   getString(m, "endpoint"),
					Type:       getString(m, "type"),
					Detail:     getString(m, "detail"),
					Severity:   getString(m, "severity"),
					Ref:        getString(m, "ref"),
					DetectedBy: getString(m, "detected_by"),
					Timestamp:  getString(m, "timestamp"),
				}
				issues = append(issues, issue)
			}
		}
	}
	return issues
}

func getString(m map[string]interface{}, key string) string {
	if v, ok := m[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

func (r *BankingResults) Total() int {
	t := 0
	t += len(r.BankingEndpoints)
	t += len(r.PCICompliance)
	t += len(r.SWIFTSecurity)
	t += len(r.ISO20022Security)
	t += len(r.OpenBanking)
	t += len(r.CoreBanking)
	t += len(r.TransferSecurity)
	t += len(r.FraudDetection)
	t += len(r.CardSecurity)
	t += len(r.Tokenization)
	t += len(r.LoanSecurity)
	t += len(r.ForexSecurity)
	t += len(r.EnterpriseAuth)
	t += len(r.CloudMetadata)
	t += len(r.APIGateway)
	t += len(r.RateLimiting)
	t += len(r.EncryptionAudit)
	t += len(r.SupplyChain)
	return t
}

func (r *BankingResults) CriticalCount() int {
	return countSeverity(r, "critical")
}

func (r *BankingResults) HighCount() int {
	return countSeverity(r, "high")
}

func countSeverity(r *BankingResults, sev string) int {
	count := 0
	allIssues := [][]BankingIssue{
		r.BankingEndpoints, r.PCICompliance, r.SWIFTSecurity,
		r.ISO20022Security, r.OpenBanking, r.CoreBanking,
		r.TransferSecurity, r.FraudDetection, r.CardSecurity,
		r.Tokenization, r.LoanSecurity, r.ForexSecurity,
		r.EnterpriseAuth, r.CloudMetadata, r.APIGateway,
		r.RateLimiting, r.EncryptionAudit, r.SupplyChain,
	}
	for _, issues := range allIssues {
		for _, i := range issues {
			if strings.EqualFold(i.Severity, sev) {
				count++
			}
		}
	}
	return count
}

func (r *EnterpriseResults) Total() int {
	t := 0
	t += len(r.SupplyChain)
	t += len(r.ContainerSecurity)
	t += len(r.Infrastructure)
	t += len(r.SSRFDeep)
	t += len(r.JWTSecurity)
	t += len(r.OAuthDeep)
	t += len(r.WAFBypass)
	t += len(r.Log4j)
	t += len(r.MemoryAudit)
	t += len(r.ComplianceEnterprise)
	return t
}

func PhaseBanking(s *ScanSession) {
	if !core.CFG.BankingScan {
		return
	}
	fmt.Printf("  [*] Running Banking Security Scan (Python plugin)...\n")
	bankingResults := RunBankingScan(s.Target)
	s.Banking = bankingResults
	fmt.Printf("  [+] Banking scan complete: %d issues found (%d critical, %d high)\n",
		bankingResults.Total(), bankingResults.CriticalCount(), bankingResults.HighCount())
}

func PhaseEnterprise(s *ScanSession) {
	if !core.CFG.EnterpriseScan {
		return
	}
	fmt.Printf("  [*] Running Enterprise Security Scan (Python plugin)...\n")
	enterpriseResults := RunEnterpriseScan(s.Target)
	s.Enterprise = enterpriseResults
	fmt.Printf("  [+] Enterprise scan complete: %d issues found\n", enterpriseResults.Total())
}
