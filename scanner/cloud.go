package scanner

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

type CloudResult struct {
	Provider  string `json:"provider"`
	Detected  bool   `json:"detected"`
	Region    string `json:"region,omitempty"`
	InstanceID string `json:"instance_id,omitempty"`
	Metadata  bool   `json:"metadata,omitempty"`
	Evidence  string `json:"evidence,omitempty"`
}

var cloudRanges = []struct {
	provider string
	cidrs    []string
}{
	{"AWS", []string{"13.32.0.0/15", "13.33.0.0/16", "15.0.0.0/10", "15.177.0.0/16",
		"18.0.0.0/8", "35.0.0.0/8", "52.0.0.0/8", "54.0.0.0/8", "63.0.0.0/8"}},
	{"Azure", []string{"13.64.0.0/11", "13.96.0.0/13", "20.0.0.0/8", "40.0.0.0/8",
		"52.128.0.0/13", "52.224.0.0/11", "65.52.0.0/14", "104.40.0.0/13"}},
	{"GCP", []string{"8.34.0.0/16", "8.35.0.0/16", "23.236.48.0/20", "23.251.128.0/19",
		"34.0.0.0/8", "35.0.0.0/8", "104.154.0.0/15", "108.59.80.0/20"}},
	{"Cloudflare", []string{"103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
		"104.16.0.0/12", "108.162.192.0/18", "131.0.72.0/22", "141.101.64.0/18",
		"162.158.0.0/15", "172.64.0.0/13", "173.245.48.0/20", "188.114.96.0/20",
		"190.93.240.0/20", "197.234.240.0/22", "198.41.128.0/17"}},
	{"DigitalOcean", []string{"104.131.0.0/16", "104.236.0.0/16", "107.170.0.0/16",
		"128.199.0.0/16", "138.68.0.0/16", "139.59.0.0/16", "146.185.128.0/18",
		"159.203.0.0/16", "162.243.0.0/16", "165.227.0.0/16", "167.99.0.0/16",
		"174.138.0.0/16", "178.62.0.0/16"}},
	{"OVH", []string{"141.94.0.0/16", "142.4.0.0/16", "145.239.0.0/16", "146.0.0.0/16",
		"147.135.0.0/16", "149.202.0.0/16", "151.80.0.0/16", "158.69.0.0/16",
		"164.132.0.0/16", "167.114.0.0/16", "178.33.0.0/16", "188.165.0.0/16",
		"192.95.0.0/16", "193.70.0.0/16", "198.100.0.0/16", "198.245.0.0/16",
		"213.186.0.0/16", "213.251.0.0/16", "217.182.0.0/16", "37.187.0.0/16",
		"46.105.0.0/16", "5.135.0.0/16", "51.68.0.0/16", "51.75.0.0/16",
		"51.77.0.0/16", "51.81.0.0/16", "51.83.0.0/16", "54.36.0.0/16",
		"54.37.0.0/16", "91.121.0.0/16", "92.222.0.0/16"}},
	{"Linode", []string{"104.200.20.0/20", "106.187.0.0/19", "109.74.192.0/20",
		"139.162.0.0/16", "172.104.0.0/16", "172.105.0.0/16", "173.230.128.0/19",
		"173.255.192.0/18", "176.58.96.0/19", "178.79.128.0/18", "184.106.0.0/16",
		"185.3.0.0/19", "192.155.0.0/16", "192.81.128.0/21", "192.237.0.0/16",
		"194.195.0.0/16", "198.58.0.0/16", "23.239.0.0/16", "23.92.16.0/20",
		"45.33.0.0/16", "45.56.0.0/16", "45.79.0.0/16", "50.116.0.0/16",
		"66.175.208.0/20", "69.164.192.0/17", "72.14.176.0/20", "74.207.224.0/19",
		"85.90.240.0/20", "96.126.96.0/19"}},
	{"Hetzner", []string{"116.202.0.0/16", "136.243.0.0/16", "144.76.0.0/16",
		"148.251.0.0/16", "157.90.0.0/16", "159.69.0.0/16", "162.55.0.0/16",
		"167.235.0.0/16", "171.244.0.0/16", "176.9.0.0/16", "178.63.0.0/16",
		"188.40.0.0/16", "195.201.0.0/16", "213.133.0.0/16", "213.239.0.0/16",
		"23.88.0.0/16", "46.4.0.0/16", "49.12.0.0/16", "5.9.0.0/16",
		"65.21.0.0/16", "78.46.0.0/16", "88.198.0.0/16", "95.216.0.0/16"}},
}

var metadataEndpoints = []struct {
	provider string
	url      string
	header   string
	value    string
}{
	{"AWS", "http://169.254.169.254/latest/meta-data/", "", ""},
	{"AWS", "http://169.254.169.254/latest/dynamic/instance-identity/document", "", ""},
	{"GCP", "http://metadata.google.internal/computeMetadata/v1/", "Metadata-Flavor", "Google"},
	{"Azure", "http://169.254.169.254/metadata/instance?api-version=2021-02-01", "Metadata", "true"},
	{"DigitalOcean", "http://169.254.169.254/metadata/v1.json", "", ""},
	{"Alibaba", "http://100.100.100.200/latest/meta-data/", "", ""},
}

func DetectCloudEnvironment(ip string, target string, timeout int) []CloudResult {
	var results []CloudResult

	ip = strings.TrimSpace(ip)
	parsedIP := net.ParseIP(ip)
	if parsedIP != nil && parsedIP.To4() != nil {
		for _, cloud := range cloudRanges {
			for _, cidr := range cloud.cidrs {
				_, network, err := net.ParseCIDR(cidr)
				if err != nil {
					continue
				}
				if network.Contains(parsedIP) {
					results = append(results, CloudResult{
						Provider: cloud.provider,
						Detected: true,
						Evidence: fmt.Sprintf("IP %s falls within %s range %s", ip, cloud.provider, cidr),
					})
					break
				}
			}
		}
	}

	// Check via DNS
	hostname := strings.TrimPrefix(strings.TrimPrefix(target, "https://"), "http://")
	hostname = strings.Split(hostname, "/")[0]
	addrs, err := net.LookupHost(hostname)
	if err == nil {
		for _, addr := range addrs {
			pIP := net.ParseIP(addr)
			if pIP != nil && pIP.To4() != nil {
				for _, cloud := range cloudRanges {
					for _, cidr := range cloud.cidrs {
						_, network, err := net.ParseCIDR(cidr)
						if err != nil {
							continue
						}
						if network.Contains(pIP) {
							results = append(results, CloudResult{
								Provider: cloud.provider,
								Detected: true,
								Evidence: fmt.Sprintf("DNS resolved %s to %s (%s range %s)",
									hostname, addr, cloud.provider, cidr),
							})
							break
						}
					}
				}
			}
		}
	}

	client := &http.Client{Timeout: time.Duration(timeout) * time.Second}
	for _, ep := range metadataEndpoints {
		req, err := http.NewRequest("GET", ep.url, nil)
		if err != nil {
			continue
		}
		if ep.header != "" {
			req.Header.Set(ep.header, ep.value)
		}

		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body := make([]byte, 4096)
		n, _ := resp.Body.Read(body)
		resp.Body.Close()

		if resp.StatusCode == 200 {
			found := false
			for i, r := range results {
				if r.Provider == ep.provider {
					results[i].Metadata = true
					results[i].Evidence += fmt.Sprintf(" | Metadata accessible: %s", ep.url)
					found = true
					break
				}
			}
			if !found {
				result := CloudResult{
					Provider: ep.provider,
					Detected: true,
					Metadata: true,
					Evidence: fmt.Sprintf("Metadata accessible at %s", ep.url),
				}
				bodyStr := string(body[:n])
				if strings.Contains(bodyStr, "instanceId") || strings.Contains(bodyStr, "instance-id") {
					for _, line := range strings.Split(bodyStr, "\n") {
						if strings.Contains(line, "instance") {
							result.InstanceID = strings.TrimSpace(line)
							break
						}
					}
				}
				if strings.Contains(bodyStr, "region") || strings.Contains(bodyStr, "availabilityZone") {
					for _, line := range strings.Split(bodyStr, "\n") {
						if strings.Contains(line, "region") || strings.Contains(line, "zone") {
							result.Region = strings.TrimSpace(line)
							break
						}
					}
				}
				results = append(results, result)
			}
		}
	}

	return results
}

