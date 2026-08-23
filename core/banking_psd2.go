package core

import (
	"fmt"
	"strings"
)

type PSD2Endpoint struct {
	Path        string `json:"path"`
	Method      string `json:"method"`
	Description string `json:"description"`
	Auth        string `json:"auth"`
}

type PSD2Test struct {
	Name        string `json:"name"`
	Endpoint    string `json:"endpoint"`
	Severity    string `json:"severity"`
}

type PSD2Scanner struct {
	endpoints []PSD2Endpoint
}

var GlobalPSD2 *PSD2Scanner

func init() {
	GlobalPSD2 = &PSD2Scanner{
		endpoints: []PSD2Endpoint{
			{Path: "/v1/payments", Method: "POST", Description: "Initiate payment", Auth: "OAuth2 + SCA"},
			{Path: "/v1/payments/{id}", Method: "GET", Description: "Payment status", Auth: "OAuth2"},
			{Path: "/v1/accounts", Method: "GET", Description: "List accounts", Auth: "OAuth2 + SCA"},
			{Path: "/v1/accounts/{id}/transactions", Method: "GET", Description: "Transaction history", Auth: "OAuth2"},
			{Path: "/v1/accounts/{id}/balance", Method: "GET", Description: "Account balance", Auth: "OAuth2"},
			{Path: "/v1/consents", Method: "POST", Description: "Create AISP consent", Auth: "OAuth2"},
			{Path: "/v1/consents/{id}", Method: "DELETE", Description: "Revoke consent", Auth: "OAuth2"},
			{Path: "/v1/funds-confirmation", Method: "POST", Description: "Confirm available funds", Auth: "OAuth2 + SCA"},
			{Path: "/v1/bulk-payments", Method: "POST", Description: "Bulk payment initiation", Auth: "OAuth2 + SCA"},
			{Path: "/v1/signing-baskets", Method: "POST", Description: "Multiple payment signing", Auth: "OAuth2 + SCA"},
			{Path: "/.well-known/openid-configuration", Method: "GET", Description: "OIDC discovery", Auth: "None"},
			{Path: "/oauth2/authorize", Method: "GET", Description: "Authorization endpoint", Auth: "None"},
			{Path: "/oauth2/token", Method: "POST", Description: "Token endpoint", Auth: "Basic"},
		},
	}
}

func (p *PSD2Scanner) GetEndpoints() []PSD2Endpoint {
	return p.endpoints
}

func (p *PSD2Scanner) GetTests() []PSD2Test {
	return []PSD2Test{
		{Name: "SCA bypass via API manipulation", Endpoint: "/v1/payments", Severity: "CRITICAL"},
		{Name: "Redirect URI open redirect", Endpoint: "/oauth2/authorize", Severity: "CRITICAL"},
		{Name: "Token replay/interception", Endpoint: "/oauth2/token", Severity: "CRITICAL"},
		{Name: "Consent ID enumeration", Endpoint: "/v1/consents/{id}", Severity: "HIGH"},
		{Name: "Insufficient sender verification", Endpoint: "/v1/payments", Severity: "HIGH"},
		{Name: "Certificate pinning missing", Endpoint: "OIDC discovery", Severity: "HIGH"},
		{Name: "Rate limiting on token endpoint", Endpoint: "/oauth2/token", Severity: "MEDIUM"},
		{Name: "PKCE not enforced", Endpoint: "/oauth2/authorize", Severity: "HIGH"},
		{Name: "No consent expiry check", Endpoint: "/v1/consents/{id}", Severity: "MEDIUM"},
		{Name: "Transaction amount tampering", Endpoint: "/v1/payments", Severity: "CRITICAL"},
		{Name: "TPP authentication bypass", Endpoint: "/oauth2/token", Severity: "CRITICAL"},
		{Name: "CORS misconfiguration", Endpoint: "All endpoints", Severity: "MEDIUM"},
	}
}

func PrintPSD2Status() {
	fmt.Printf("\n  %sPSD2 / Open Banking API Security%s\n", Bold+Cyan, Reset)
	fmt.Printf("  %s\n", strings.Repeat("═", 55))
	fmt.Printf("  Endpoints:         %d (payments, accounts, consents, auth)\n", len(GlobalPSD2.endpoints))
	fmt.Printf("  OAuth2 flows:      Authorization Code, PKCE, Client Credentials\n")
	fmt.Printf("  SCA methods:       Embedded, Redirect, Decoupled\n")
	fmt.Printf("  Test cases:        %d (SCA bypass, token replay, consent enum...)\n", len(GlobalPSD2.GetTests()))
	fmt.Println()
}
