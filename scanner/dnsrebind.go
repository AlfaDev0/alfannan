package scanner

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"
)

type DNSRebindResult struct {
	Domain      string `json:"domain"`
	IP          string `json:"ip"`
	ARecord     string `json:"a_record,omitempty"`
	Vulnerable  bool   `json:"vulnerable"`
	Evidence    string `json:"evidence,omitempty"`
	TTL         int    `json:"ttl,omitempty"`
}

func DetectDNSRebinding(target string, timeout int) []DNSRebindResult {
	var results []DNSRebindResult

	host := strings.TrimPrefix(strings.TrimPrefix(target, "https://"), "http://")
	host = strings.Split(host, "/")[0]

	ips, err := net.LookupHost(host)
	if err != nil || len(ips) == 0 {
		return results
	}

	resolver := &net.Resolver{}

	for _, ip := range ips {
		ttl := lookupTTL(host, timeout)
		if ttl >= 0 && ttl < 300 {
			results = append(results, DNSRebindResult{
				Domain:     host,
				IP:         ip,
				ARecord:    ip,
				Vulnerable: true,
				Evidence:   fmt.Sprintf("Low TTL (%ds) — suitable for DNS rebinding", ttl),
				TTL:        ttl,
			})
			break
		}

		if isPrivateIP(ip) {
			results = append(results, DNSRebindResult{
				Domain:     host,
				IP:         ip,
				ARecord:    ip,
				Vulnerable: true,
				Evidence:   fmt.Sprintf("Private IP returned for public domain: %s — DNS rebinding possible", ip),
			})
			break
		}
	}

	if len(results) == 0 {
		testDomain := fmt.Sprintf("test.%s", host)
		testIPs, _ := resolver.LookupHost(context.Background(), testDomain)
		if len(testIPs) > 0 && isPrivateIP(testIPs[0]) {
			results = append(results, DNSRebindResult{
				Domain:     host,
				Vulnerable: true,
				Evidence:   "Subdomain resolves to private IP — rebinding possible",
			})
		}
	}

	if len(results) == 0 {
		multiIPs, _ := net.LookupHost(host)
		if len(multiIPs) > 3 {
			results = append(results, DNSRebindResult{
				Domain:     host,
				Vulnerable: false,
				Evidence:   fmt.Sprintf("Multiple A records (%d) — potential round-robin but TTL may be short", len(multiIPs)),
			})
		}
	}

	return results
}

func lookupTTL(host string, timeout int) int {
	addr, err := net.LookupHost(host)
	if err != nil || len(addr) == 0 {
		return -1
	}
	ns := []string{"8.8.8.8:53", "1.1.1.1:53"}
	for _, n := range ns {
		conn, err := net.DialTimeout("udp", n, time.Duration(timeout)*time.Second)
		if err != nil {
			continue
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(time.Duration(timeout) * time.Second))
		dnsQuery := buildDNSQuery(host)
		conn.Write(dnsQuery)
		resp := make([]byte, 512)
		nRead, _ := conn.Read(resp)
		if nRead > 0 {
			if len(resp) > 8 {
				ttl := int(resp[6])<<24 | int(resp[7])<<16 | int(resp[8])<<8 | int(resp[9])
				if ttl > 0 {
					return ttl
				}
			}
		}
	}
	return 3600
}

func buildDNSQuery(host string) []byte {
	q := []byte{0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	for _, part := range strings.Split(host, ".") {
		q = append(q, byte(len(part)))
		q = append(q, []byte(part)...)
	}
	q = append(q, 0x00, 0x00, 0x01, 0x00, 0x01)
	return q
}

func isPrivateIP(ip string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	if parsed.IsPrivate() || parsed.IsLoopback() || parsed.IsLinkLocalUnicast() ||
		parsed.IsUnspecified() || strings.HasPrefix(ip, "169.254.") ||
		strings.HasPrefix(ip, "100.") {
		return true
	}
	return false
}
