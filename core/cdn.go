package core

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

type CDNResult struct {
	Domain      string `json:"domain"`
	CDN         string `json:"cdn,omitempty"`
	OriginIP    string `json:"origin_ip,omitempty"`
	OriginFound bool   `json:"origin_found"`
	Method      string `json:"method,omitempty"`
}

var cdnSignatures = map[string][]string{
	"Cloudflare":       {"cloudflare", "__cfduid", "cf-ray", "server: cloudflare"},
	"CloudFront":       {"x-amz-cf-id", "x-amz-cf-pop", "cloudfront"},
	"Akamai":           {"x-akamai", "akamaighost", "akamai"},
	"Fastly":           {"x-served-by", "fastly", "x-cache-hits"},
	"Incapsula":        {"incapsula", "x-iinfo"},
	"Sucuri":           {"x-sucuri-id", "sucuri"},
	"StackPath":        {"stackpath"},
	"Azure Front Door": {"x-azure-ref", "azure-frontdoor"},
	"GCP Cloud Armor":  {"x-goog", "cloud-armor"},
}

var cdnOriginMethods = []struct {
	name string
	fn   func(domain string, timeout int) (string, error)
}{
	{"DNS A Records", findOriginDNS},
	{"Historical DNS", findOriginHistorical},
	{"Certificate Transparency", findOriginCertTransparency},
	{"Direct IP Scan", findOriginDirectScan},
}

func DiscoverOrigin(domain string, timeout int) *CDNResult {
	result := &CDNResult{Domain: domain}

	cdn := detectCDN(domain, timeout)
	if cdn == "" {
		return result
	}
	result.CDN = cdn

	for _, method := range cdnOriginMethods {
		ip, err := method.fn(domain, timeout)
		if err == nil && ip != "" {
			if !isCDNIP(ip) {
				result.OriginIP = ip
				result.OriginFound = true
				result.Method = method.name
				return result
			}
		}
	}

	return result
}

func detectCDN(domain string, timeout int) string {
	client := &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, _ := http.NewRequest("GET", fmt.Sprintf("https://%s/", domain), nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")

	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()

	headers := ""
	for k, v := range resp.Header {
		headers += fmt.Sprintf("%s: %s\n", strings.ToLower(k), strings.Join(v, " "))
	}

	for cdn, sigs := range cdnSignatures {
		for _, sig := range sigs {
			if strings.Contains(headers, strings.ToLower(sig)) {
				return cdn
			}
		}
	}

	return ""
}

func findOriginDNS(domain string, timeout int) (string, error) {
	ips, err := net.LookupHost(domain)
	if err != nil {
		return "", err
	}
	for _, ip := range ips {
		if !isCDNIP(ip) {
			return ip, nil
		}
	}
	return "", fmt.Errorf("all IPs are CDN")
}

func findOriginHistorical(domain string, timeout int) (string, error) {
	sub := "www." + domain
	ips, err := net.LookupHost(sub)
	if err == nil {
		for _, ip := range ips {
			if !isCDNIP(ip) && net.ParseIP(ip) != nil {
				return ip, nil
			}
		}
	}

	nsRecords, err := net.LookupNS(domain)
	if err == nil {
		for _, ns := range nsRecords {
			nsHost := strings.TrimSuffix(ns.Host, ".")
			nsIPs, err := net.LookupHost(nsHost)
			if err == nil {
				for _, ip := range nsIPs {
					if !isCDNIP(ip) {
						return ip, nil
					}
				}
			}
		}
	}

	mxRecords, err := net.LookupMX(domain)
	if err == nil {
		for _, mx := range mxRecords {
			mxHost := strings.TrimSuffix(mx.Host, ".")
			mxIPs, err := net.LookupHost(mxHost)
			if err == nil {
				for _, ip := range mxIPs {
					if !isCDNIP(ip) {
						return ip, nil
					}
				}
			}
		}
	}

	return "", fmt.Errorf("no historical origin found")
}

type ctEntry struct {
	NameValue string `json:"name_value"`
}

func findOriginCertTransparency(domain string, timeout int) (string, error) {
	client := &http.Client{Timeout: time.Duration(timeout) * time.Second}

	url := fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json", domain)
	resp, err := client.Get(url)
	if err != nil {
		return "", fmt.Errorf("crt.sh request failed: %v", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("crt.sh read failed: %v", err)
	}

	var entries []ctEntry
	if err := json.Unmarshal(body, &entries); err != nil {
		return "", fmt.Errorf("crt.sh parse failed: %v", err)
	}

	seen := make(map[string]bool)
	for _, entry := range entries {
		name := strings.TrimPrefix(entry.NameValue, "*.")
		name = strings.TrimSpace(name)
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true

		ips, err := net.LookupHost(name)
		if err != nil {
			continue
		}
		for _, ip := range ips {
			if !isCDNIP(ip) && net.ParseIP(ip) != nil {
				return ip, nil
			}
		}
	}

	return "", fmt.Errorf("no origin found via certificate transparency")
}

func findOriginDirectScan(domain string, timeout int) (string, error) {
	baseIPs, err := net.LookupHost(domain)
	if err != nil {
		return "", err
	}

	originPorts := []int{80, 443, 8080, 8443, 3000, 5000, 8000, 8888, 9000, 9090}

	for _, base := range baseIPs {
		ip := net.ParseIP(base)
		if ip == nil {
			continue
		}
		ip4 := ip.To4()
		if ip4 == nil {
			continue
		}

		prefix := ip4[0:3]

		scanIPs := []string{
			fmt.Sprintf("%d.%d.%d.%d", prefix[0], prefix[1], prefix[2], 1),
			fmt.Sprintf("%d.%d.%d.%d", prefix[0], prefix[1], prefix[2], 2),
			fmt.Sprintf("%d.%d.%d.%d", prefix[0], prefix[1], prefix[2], 254),
			fmt.Sprintf("%d.%d.%d.%d", prefix[0], prefix[1], prefix[2], 253),
		}

		for i := 3; i <= 250; i += 8 {
			scanIPs = append(scanIPs,
				fmt.Sprintf("%d.%d.%d.%d", prefix[0], prefix[1], prefix[2], i),
				fmt.Sprintf("%d.%d.%d.%d", prefix[0], prefix[1], prefix[2], i+1),
				fmt.Sprintf("%d.%d.%d.%d", prefix[0], prefix[1], prefix[2], i+2),
			)
		}

		for _, candidate := range scanIPs {
			if candidate == base {
				continue
			}
			if isCDNIP(candidate) {
				continue
			}

			for _, port := range originPorts {
				addr := net.JoinHostPort(candidate, fmt.Sprintf("%d", port))
				conn, err := net.DialTimeout("tcp", addr, time.Duration(timeout)*time.Second)
				if err != nil {
					continue
				}
				conn.Close()

				if !isCDNIP(candidate) {
					return candidate, nil
				}
			}
		}
	}

	return "", fmt.Errorf("no origin found via direct scan")
}

var cdnIPRanges = []string{
	"103.21.244.", "103.22.200.", "103.31.4.", "104.16.", "104.17.", "104.18.",
	"104.19.", "104.20.", "104.21.", "104.22.", "104.23.", "104.24.", "104.25.",
	"104.26.", "104.27.", "104.28.", "104.29.", "104.30.", "104.31.",
	"108.162.", "131.0.72.", "141.101.", "162.158.", "172.64.", "172.65.",
	"172.66.", "172.67.", "172.68.", "172.69.", "172.70.", "172.71.",
	"173.245.", "188.114.", "190.93.", "197.234.",
	"198.41.", "199.27.",
}

func isCDNIP(ip string) bool {
	for _, prefix := range cdnIPRanges {
		if strings.HasPrefix(ip, prefix) {
			return true
		}
	}
	return false
}
