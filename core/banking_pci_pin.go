package core

import (
	"fmt"
	"strings"
)

type PCIPINControl struct {
	ID          string `json:"id"`
	Requirement string `json:"requirement"`
	Severity    string `json:"severity"`
}

type PCIPINAssessment struct {
	controls []PCIPINControl
}

var GlobalPCIPIN *PCIPINAssessment

func init() {
	GlobalPCIPIN = &PCIPINAssessment{
		controls: []PCIPINControl{
			{ID: "PIN-1", Requirement: "PIN encryption using TR-31 key blocks", Severity: "CRITICAL"},
			{ID: "PIN-2", Requirement: "PIN block format (ISO 9564-1) compliance", Severity: "CRITICAL"},
			{ID: "PIN-3", Requirement: "PIN length minimum 4, maximum 12 digits", Severity: "MEDIUM"},
			{ID: "PIN-4", Requirement: "PIN verification offset not stored in clear", Severity: "CRITICAL"},
			{ID: "PIN-5", Requirement: "PIN translation between zones encrypted", Severity: "CRITICAL"},
			{ID: "PIN-6", Requirement: "PIN change/selection in secure environment", Severity: "HIGH"},
			{ID: "PIN-7", Requirement: "PIN mailers printed and mailed securely", Severity: "MEDIUM"},
			{ID: "PIN-8", Requirement: "PIN generation using approved RNG (FIPS 140-2)", Severity: "HIGH"},
			{ID: "PIN-9", Requirement: "PIN verification key (PVK/PVV) split knowledge", Severity: "CRITICAL"},
			{ID: "PIN-10", Requirement: "Online PIN verification timeout and lockout", Severity: "MEDIUM"},
			{ID: "PIN-11", Requirement: "HSM used for all PIN operations", Severity: "CRITICAL"},
			{ID: "PIN-12", Requirement: "PIN truncation not reversible", Severity: "HIGH"},
			{ID: "PIN-13", Requirement: "Clear PIN never in log/audit/error messages", Severity: "CRITICAL"},
			{ID: "PIN-14", Requirement: "Zone control: P2PE encrypting devices certified", Severity: "HIGH"},
			{ID: "PIN-15", Requirement: "POI (Point of Interaction) device tamper resistance", Severity: "CRITICAL"},
		},
	}
}

func (p *PCIPINAssessment) GetControls() []PCIPINControl {
	return p.controls
}

func (p *PCIPINAssessment) AttackVectors() map[string]string {
	return map[string]string{
		"PIN Block Translation":     "Intercept ISO 9564-1 PIN block → decrypt → reveal PIN",
		"PVV Offset Extraction":     "Recover PVV offset → verify arbitrary PINs offline",
		"PIN Mailer Interception":   "Redirect mailed PIN → account takeover",
		"Key Injection Subversion":  "Replace HSM PIN key → decrypt all PINs in transit",
		"PIN Verification Bypass":   "Forge PIN block with known PVV → bypass PIN check",
		"TR-31 Key Block Downgrade": "Downgrade key block → remove usage restrictions",
	}
}

func PrintPCIPINStatus() {
	fmt.Printf("\n  %sPCI PIN Security%s\n", Bold+Cyan, Reset)
	fmt.Printf("  %s\n", strings.Repeat("═", 50))
	fmt.Printf("  Controls:          %d (PIN-1 through PIN-15)\n", len(GlobalPCIPIN.controls))
	fmt.Printf("  Attack Vectors:    %d (PIN block, PVV, key injection...)\n", len(GlobalPCIPIN.AttackVectors()))
	severities := map[string]int{}
	for _, c := range GlobalPCIPIN.controls {
		severities[c.Severity]++
	}
	fmt.Printf("  CRITICAL:          %d\n", severities["CRITICAL"])
	fmt.Printf("  HIGH:              %d\n", severities["HIGH"])
	fmt.Printf("  MEDIUM:            %d\n", severities["MEDIUM"])
	fmt.Println()
}
