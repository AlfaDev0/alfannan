package scanner

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

type VTResult struct {
	Domain      string   `json:"domain"`
	Categories  []string `json:"categories,omitempty"`
	Resolutions []struct {
		IP      string `json:"ip_address"`
		Date    string `json:"date"`
	} `json:"resolutions,omitempty"`
	Subdomains []string `json:"subdomains,omitempty"`
	LastDNSRecords []struct {
		Type  string `json:"type"`
		Value string `json:"value"`
	} `json:"last_dns_records,omitempty"`
	Reputation int `json:"reputation,omitempty"`
}

type vtAPIResponse struct {
	Data struct {
		ID         string `json:"id"`
		Type       string `json:"type"`
		Attributes struct {
			Categories  map[string]string `json:"categories"`
			LastDNSRecords []struct {
				Type  string `json:"type"`
				Value string `json:"value"`
			} `json:"last_dns_records"`
			Reputation    int      `json:"reputation"`
			Tags          []string `json:"tags"`
			Subdomains    []string `json:"subdomains"`
			Resolutions []struct {
				IP   string `json:"ip_address"`
				Date int64  `json:"date"`
			} `json:"resolutions"`
		} `json:"attributes"`
	} `json:"data"`
}

func VirusTotalLookup(domain, apiKey string, timeout int) *VTResult {
	if apiKey == "" {
		return nil
	}

	url := fmt.Sprintf("https://www.virustotal.com/api/v3/domains/%s", domain)
	client := &http.Client{Timeout: time.Duration(timeout) * time.Second}

	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("x-apikey", apiKey)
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
	var apiResp vtAPIResponse
	if err := json.Unmarshal(body, &apiResp); err != nil {
		return nil
	}

	attr := apiResp.Data.Attributes
	result := &VTResult{
		Domain:     domain,
		Subdomains: attr.Subdomains,
		Reputation: attr.Reputation,
	}

	for _, r := range attr.Resolutions {
		result.Resolutions = append(result.Resolutions, struct {
			IP   string `json:"ip_address"`
			Date string `json:"date"`
		}{
			IP:   r.IP,
			Date: time.Unix(r.Date, 0).Format(time.RFC3339),
		})
	}

	for _, v := range attr.Categories {
		result.Categories = append(result.Categories, v)
	}

	result.LastDNSRecords = attr.LastDNSRecords

	return result
}
