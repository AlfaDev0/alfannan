package scanner

import (
	"fmt"
	"net"
	"strings"
	"time"
)

type ZoneTransferResult struct {
	Domain    string   `json:"domain"`
	Servers   []string `json:"servers,omitempty"`
	Success   bool     `json:"success"`
	Records   []string `json:"records,omitempty"`
	Vulnerable bool    `json:"vulnerable"`
}

func CheckZoneTransfer(domain string, timeout int) *ZoneTransferResult {
	result := &ZoneTransferResult{
		Domain: domain,
	}

	domain = strings.TrimPrefix(strings.TrimPrefix(domain, "https://"), "http://")
	domain = strings.Split(domain, "/")[0]
	domain = strings.Split(domain, ":")[0]

	nameservers, err := net.LookupNS(domain)
	if err != nil || len(nameservers) == 0 {
		// Try to get from root hints
		return result
	}

	for _, ns := range nameservers {
		nsHost := strings.TrimSuffix(ns.Host, ".")
		result.Servers = append(result.Servers, nsHost)

		conn, err := (&net.Dialer{Timeout: time.Duration(timeout) * time.Second}).Dial("tcp",
			net.JoinHostPort(nsHost, "53"))
		if err != nil {
			continue
		}

		// Build AXFR request
		id := []byte{0x00, 0x01}
		flags := []byte{0x01, 0x00}
		qdcount := []byte{0x00, 0x01}
		ancount := []byte{0x00, 0x00}
		nscount := []byte{0x00, 0x00}
		arcount := []byte{0x00, 0x00}

		var dnsName []byte
		for _, label := range strings.Split(domain, ".") {
			dnsName = append(dnsName, byte(len(label)))
			dnsName = append(dnsName, []byte(label)...)
		}
		dnsName = append(dnsName, 0x00)

		qtype := []byte{0x00, 0xFC} // AXFR = 252
		qclass := []byte{0x00, 0x01}

		query := append(id, flags...)
		query = append(query, qdcount...)
		query = append(query, ancount...)
		query = append(query, nscount...)
		query = append(query, arcount...)
		query = append(query, dnsName...)
		query = append(query, qtype...)
		query = append(query, qclass...)

		conn.SetDeadline(time.Now().Add(time.Duration(timeout) * time.Second))
		_, err = conn.Write(query)
		if err != nil {
			conn.Close()
			continue
		}

		buf := make([]byte, 65536)
		n, err := conn.Read(buf)
		conn.Close()
		if err != nil {
			continue
		}

		if n > 12 {
			answers := int(buf[6])<<8 | int(buf[7])
			if answers > 0 {
				offset := 12 + len(dnsName) + 4
				for i := 0; i < answers && offset < n-5; i++ {
					if offset >= n {
						break
					}
					if buf[offset] == 0xC0 {
						offset += 2
					} else {
						for offset < n && buf[offset] != 0 {
							offset += int(buf[offset]) + 1
						}
						offset++
					}
					if offset+10 > n {
						break
					}
					rtype := int(buf[offset])<<8 | int(buf[offset+1])
					_ = rtype
					offset += 10

					if offset+2 > n {
						break
					}
					dlen := int(buf[offset])<<8 | int(buf[offset+1])
					offset += 2

					if offset+dlen > n {
						break
					}
					rdata := buf[offset : offset+dlen]

					var recordStr string
					switch {
					case rtype == 1: // A
						if len(rdata) >= 4 {
							recordStr = fmt.Sprintf("A %d.%d.%d.%d", rdata[0], rdata[1], rdata[2], rdata[3])
						}
					case rtype == 2: // NS
						recordStr = fmt.Sprintf("NS %s", decodeDNSName(rdata))
					case rtype == 5: // CNAME
						recordStr = fmt.Sprintf("CNAME %s", decodeDNSName(rdata))
					case rtype == 15: // MX
						if len(rdata) > 2 {
							recordStr = fmt.Sprintf("MX %d %s", int(rdata[0])<<8|int(rdata[1]), decodeDNSName(rdata[2:]))
						}
					case rtype == 16: // TXT
						txtLen := int(rdata[0])
						if len(rdata) > txtLen {
							recordStr = fmt.Sprintf("TXT %s", string(rdata[1:1+txtLen]))
						}
					}

					if recordStr != "" {
						result.Records = append(result.Records, recordStr)
					}

					offset += dlen
				}

				if len(result.Records) > 0 {
					result.Success = true
					result.Vulnerable = true
					break
				}
			}
		}
	}

	return result
}

func decodeDNSName(data []byte) string {
	var parts []string
	i := 0
	for i < len(data) {
		if data[i] == 0 {
			break
		}
		if data[i]&0xC0 == 0xC0 {
			break
		}
		length := int(data[i])
		i++
		if i+length <= len(data) {
			parts = append(parts, string(data[i:i+length]))
			i += length
		} else {
			break
		}
	}
	return strings.Join(parts, ".")
}
