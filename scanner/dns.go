package scanner

import (
	"fmt"
	"net"
	"strings"
)

type DNSRecord struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type DNSResult struct {
	Records      []DNSRecord `json:"records"`
	ZoneTransfer bool        `json:"zone_transfer"`
	Nameservers  []string    `json:"nameservers,omitempty"`
}

func EnumerateDNS(host string) DNSResult {
	result := DNSResult{}

	ips, err := net.LookupHost(host)
	if err == nil {
		for _, ip := range ips {
			result.Records = append(result.Records, DNSRecord{Type: "A", Value: ip})
		}
	}

	mxRecords, err := net.LookupMX(host)
	if err == nil {
		for _, mx := range mxRecords {
			result.Records = append(result.Records, DNSRecord{Type: "MX", Value: fmt.Sprintf("%s (priority %d)", mx.Host, mx.Pref)})
		}
	}

	nsRecords, err := net.LookupNS(host)
	if err == nil {
		for _, ns := range nsRecords {
			result.Nameservers = append(result.Nameservers, strings.TrimSuffix(ns.Host, "."))
			result.Records = append(result.Records, DNSRecord{Type: "NS", Value: ns.Host})
		}
	}

	txtRecords, err := net.LookupTXT(host)
	if err == nil {
		for _, txt := range txtRecords {
			if len(txt) > 200 {
				txt = txt[:200] + "..."
			}
			result.Records = append(result.Records, DNSRecord{Type: "TXT", Value: txt})
		}
	}

	cname, err := net.LookupCNAME(host)
	if err == nil && cname != "" {
		result.Records = append(result.Records, DNSRecord{Type: "CNAME", Value: cname})
	}

	return result
}
