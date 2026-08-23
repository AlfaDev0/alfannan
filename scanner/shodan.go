package scanner

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

type ShodanHost struct {
	IP       string   `json:"ip_str"`
	Ports    []int    `json:"ports"`
	Hostnames []string `json:"hostnames"`
	Org      string   `json:"org"`
	Country  string   `json:"country_name"`
	OS       string   `json:"os"`
	Vulns    []string `json:"vulns"`
}

type shodanAPISearch struct {
	Matches []struct {
		IP        string   `json:"ip_str"`
		Port      int      `json:"port"`
		Hostnames []string `json:"hostnames"`
		Org       string   `json:"org"`
		Country   string   `json:"country_name"`
		OS        string   `json:"os"`
	} `json:"matches"`
	Total int `json:"total"`
}

type ShodanDNSResult struct {
	Domain string   `json:"domain"`
	Tags   []string `json:"tags,omitempty"`
	Subdomains []string `json:"subdomains,omitempty"`
}

func ShodanHostLookup(ip, apiKey string, timeout int) *ShodanHost {
	if apiKey == "" {
		return nil
	}

	url := fmt.Sprintf("https://api.shodan.io/shodan/host/%s?key=%s", ip, apiKey)
	client := &http.Client{Timeout: time.Duration(timeout) * time.Second}

	resp, err := client.Get(url)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return nil
	}

	body, _ := io.ReadAll(resp.Body)
	var host ShodanHost
	if err := json.Unmarshal(body, &host); err != nil {
		return nil
	}

	return &host
}

func ShodanDomainLookup(domain, apiKey string, timeout int) *ShodanDNSResult {
	if apiKey == "" {
		return nil
	}

	url := fmt.Sprintf("https://api.shodan.io/dns/domain/%s?key=%s", domain, apiKey)
	client := &http.Client{Timeout: time.Duration(timeout) * time.Second}

	resp, err := client.Get(url)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return nil
	}

	body, _ := io.ReadAll(resp.Body)
	var result ShodanDNSResult
	if err := json.Unmarshal(body, &result); err != nil {
		return nil
	}

	return &result
}

func ShodanSearch(query, apiKey string, timeout int) *shodanAPISearch {
	if apiKey == "" {
		return nil
	}

	url := fmt.Sprintf("https://api.shodan.io/shodan/host/search?key=%s&query=%s", apiKey, query)
	client := &http.Client{Timeout: time.Duration(timeout) * time.Second}

	resp, err := client.Get(url)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return nil
	}

	body, _ := io.ReadAll(resp.Body)
	var result shodanAPISearch
	if err := json.Unmarshal(body, &result); err != nil {
		return nil
	}

	return &result
}
