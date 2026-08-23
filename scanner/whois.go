package scanner

import (
	"fmt"
	"net"
	"strings"
	"time"
)

type WHOISResult struct {
	Domain     string `json:"domain"`
	Registrar  string `json:"registrar,omitempty"`
	Org        string `json:"org,omitempty"`
	Country    string `json:"country,omitempty"`
	Email      string `json:"email,omitempty"`
	Created    string `json:"created,omitempty"`
	Expires    string `json:"expires,omitempty"`
	Nameservers []string `json:"nameservers,omitempty"`
	ASN        int    `json:"asn,omitempty"`
	ASNOrg     string `json:"asn_org,omitempty"`
	CIDR       string `json:"cidr,omitempty"`
	IP         string `json:"ip,omitempty"`
}

var whoisServers = []string{
	"whois.verisign-grs.com:43",
	"whois.arin.net:43",
	"whois.ripe.net:43",
	"whois.apnic.net:43",
	"whois.lacnic.net:43",
	"whois.afrinic.net:43",
}

func WHOISLookup(domain string, timeout int) *WHOISResult {
	result := &WHOISResult{
		Domain: domain,
	}

	domain = strings.TrimPrefix(strings.TrimPrefix(domain, "https://"), "http://")
	domain = strings.Split(domain, "/")[0]
	domain = strings.Split(domain, ":")[0]

	addrs, err := net.LookupHost(domain)
	if err == nil && len(addrs) > 0 {
		result.IP = addrs[0]
		// ASN lookup via whois
		asnResult := queryWHOIS(addrs[0], "whois.arin.net:43", timeout)
		if asnResult != "" {
			lines := strings.Split(asnResult, "\n")
			for _, line := range lines {
				if strings.HasPrefix(line, "OriginAS:") || strings.HasPrefix(line, "ASNumber:") {
					fmt.Sscanf(line, "%s %d", &line, &result.ASN)
				}
				if strings.Contains(line, "ASName:") || strings.Contains(line, "OrgName:") {
					result.ASNOrg = strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
				}
				if strings.Contains(line, "CIDR:") {
					result.CIDR = strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
				}
			}
		}
	}

	for _, server := range whoisServers {
		resp := queryWHOIS(domain, server, timeout)
		if resp == "" {
			continue
		}

		lines := strings.Split(resp, "\n")
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(strings.ToLower(line), "registrar:") {
				result.Registrar = strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
			}
			if strings.Contains(strings.ToLower(line), "orgname:") ||
				strings.Contains(strings.ToLower(line), "org name:") ||
				strings.Contains(strings.ToLower(line), "organisation:") {
				result.Org = strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
			}
			if strings.Contains(strings.ToLower(line), "country:") {
				result.Country = strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
			}
			if strings.Contains(strings.ToLower(line), "email:") && !strings.Contains(line, "whois") {
				email := strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
				if strings.Contains(email, "@") {
					result.Email = email
				}
			}
			if strings.Contains(line, "Creation Date:") || strings.Contains(line, "created:") ||
				strings.HasPrefix(strings.ToLower(line), "created:") {
				result.Created = strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
			}
			if strings.Contains(line, "Registry Expiry Date:") || strings.Contains(line, "expire:") ||
				strings.HasPrefix(strings.ToLower(line), "expiration:") {
				result.Expires = strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
			}
			if strings.Contains(strings.ToLower(line), "name server:") {
				ns := strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
				if ns != "" {
					result.Nameservers = append(result.Nameservers, ns)
				}
			}
		}

		if result.Registrar != "" || result.Org != "" {
			break
		}
	}

	if result.IP != "" {
		cidr := ipToCIDR(result.IP)
		if cidr != "" {
			result.CIDR = cidr
		}
	}

	return result
}

func queryWHOIS(query, server string, timeout int) string {
	conn, err := (&net.Dialer{Timeout: time.Duration(timeout) * time.Second}).Dial("tcp", server)
	if err != nil {
		return ""
	}
	defer conn.Close()

	conn.SetDeadline(time.Now().Add(time.Duration(timeout) * time.Second))
	_, err = conn.Write([]byte(query + "\r\n"))
	if err != nil {
		return ""
	}

	buf := make([]byte, 32768)
	n, err := conn.Read(buf)
	if err != nil {
		return ""
	}

	return string(buf[:n])
}

func ipToCIDR(ip string) string {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return ""
	}
	ip4 := parsed.To4()
	if ip4 == nil {
		return ""
	}
	return fmt.Sprintf("%d.%d.0.0/16", ip4[0], ip4[1])
}
