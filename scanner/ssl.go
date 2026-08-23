package scanner

import (
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"
)

type SSLResult struct {
	Host           string   `json:"host"`
	Port           int      `json:"port"`
	Valid          bool     `json:"valid"`
	Expired        bool     `json:"expired"`
	ExpiryDate     string   `json:"expiry_date,omitempty"`
	Issuer         string   `json:"issuer,omitempty"`
	Subject        string   `json:"subject,omitempty"`
	DNSNames       []string `json:"dns_names,omitempty"`
	Version        string   `json:"version,omitempty"`
	SelfSigned     bool     `json:"self_signed"`
	Wildcard       bool     `json:"wildcard"`
	Protocols      []string `json:"protocols,omitempty"`
	WeakCiphers    []string `json:"weak_ciphers,omitempty"`
}

func ScanSSL(host string, port int, timeout int) *SSLResult {
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))

	dialer := &net.Dialer{Timeout: time.Duration(timeout) * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		InsecureSkipVerify: true,
	})
	if err != nil {
		return nil
	}
	defer conn.Close()

	state := conn.ConnectionState()
	cert := state.PeerCertificates[0]

	result := &SSLResult{
		Host:       host,
		Port:       port,
		Valid:      true,
		Issuer:     cert.Issuer.CommonName,
		Subject:    cert.Subject.CommonName,
		DNSNames:   cert.DNSNames,
		SelfSigned: cert.IsCA,
	}

	now := time.Now()
	if now.After(cert.NotAfter) {
		result.Expired = true
		result.Valid = false
	}
	result.ExpiryDate = cert.NotAfter.Format(time.RFC3339)

	for _, name := range cert.DNSNames {
		if strings.HasPrefix(name, "*.") {
			result.Wildcard = true
			break
		}
	}

	switch state.Version {
	case tls.VersionTLS10:
		result.Version = "TLS 1.0"
		result.Protocols = append(result.Protocols, "TLSv1.0")
		result.WeakCiphers = append(result.WeakCiphers, "TLS 1.0 (deprecated)")
	case tls.VersionTLS11:
		result.Version = "TLS 1.1"
		result.Protocols = append(result.Protocols, "TLSv1.1")
		result.WeakCiphers = append(result.WeakCiphers, "TLS 1.1 (deprecated)")
	case tls.VersionTLS12:
		result.Version = "TLS 1.2"
		result.Protocols = append(result.Protocols, "TLSv1.2")
	case tls.VersionTLS13:
		result.Version = "TLS 1.3"
		result.Protocols = append(result.Protocols, "TLSv1.3")
	default:
		result.Version = fmt.Sprintf("Unknown (0x%04X)", state.Version)
	}

	cipherID := state.CipherSuite
	if cipherName := tls.CipherSuiteName(cipherID); cipherName != "" {
		weakPrefixes := []string{"RC4", "DES", "3DES", "MD5", "CBC", "NULL", "EXPORT", "LOW"}
		cipherUpper := strings.ToUpper(cipherName)
		for _, wp := range weakPrefixes {
			if strings.Contains(cipherUpper, wp) {
				result.WeakCiphers = append(result.WeakCiphers, cipherName)
				break
			}
		}
	}

	return result
}

func ProbeSSLProtocols(host string, port int, timeout int) []string {
	var supported []string
	versions := map[uint16]string{
		tls.VersionSSL30: "SSLv3",
		tls.VersionTLS10: "TLSv1.0",
		tls.VersionTLS11: "TLSv1.1",
		tls.VersionTLS12: "TLSv1.2",
		tls.VersionTLS13: "TLSv1.3",
	}

	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))

	for ver, name := range versions {
		conn, err := tls.DialWithDialer(
			&net.Dialer{Timeout: time.Duration(timeout) * time.Second},
			"tcp", addr,
			&tls.Config{
				InsecureSkipVerify: true,
				MinVersion:         ver,
				MaxVersion:         ver,
			},
		)
		if err == nil {
			conn.Close()
			supported = append(supported, name)
		}
	}

	return supported
}
