package scanner

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

type STResult struct {
	Domain     string   `json:"domain"`
	Subdomains []string `json:"subdomains,omitempty"`
	DNSRecords []struct {
		Type  string `json:"type"`
		Value string `json:"value"`
	} `json:"dns_records,omitempty"`
}

type stAPIResponse struct {
	Success    bool     `json:"success"`
	Subdomains []string `json:"subdomains"`
	Records    []struct {
		Type  string `json:"type"`
		Value string `json:"value"`
	} `json:"records"`
	Endpoint string `json:"endpoint"`
}

func SecurityTrailsSubdomains(domain, apiKey string, timeout int) *STResult {
	if apiKey == "" {
		return nil
	}

	url := fmt.Sprintf("https://api.securitytrails.com/v1/domain/%s/subdomains", domain)
	client := &http.Client{Timeout: time.Duration(timeout) * time.Second}

	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("APIKEY", apiKey)
	req.Header.Set("User-Agent", "Alfannan/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return nil
	}

	body, _ := io.ReadAll(resp.Body)
	var apiResp stAPIResponse
	if err := json.Unmarshal(body, &apiResp); err != nil {
		return nil
	}

	result := &STResult{
		Domain: domain,
	}

	for _, sub := range apiResp.Subdomains {
		fullDomain := sub + "." + domain
		result.Subdomains = append(result.Subdomains, fullDomain)
	}

	result.DNSRecords = apiResp.Records

	return result
}

func SecurityTrailsDNSHistory(domain, apiKey string, timeout int) *STResult {
	if apiKey == "" {
		return nil
	}

	url := fmt.Sprintf("https://api.securitytrails.com/v1/history/%s/dns/a", domain)
	client := &http.Client{Timeout: time.Duration(timeout) * time.Second}

	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("APIKEY", apiKey)
	req.Header.Set("User-Agent", "Alfannan/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return nil
	}

	body, _ := io.ReadAll(resp.Body)
	var apiResp stAPIResponse
	if err := json.Unmarshal(body, &apiResp); err != nil {
		return nil
	}

	result := &STResult{
		Domain:     domain,
		DNSRecords: apiResp.Records,
	}

	return result
}
