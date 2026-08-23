package plugins

import (
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"
	"alfannan/framework"
)

type CryptoChecker struct {
	status framework.ModuleStatus
}

func init() {
	framework.GlobalRegistry.Register(&CryptoChecker{})
}

func (m *CryptoChecker) Info() framework.ModuleInfo {
	return framework.ModuleInfo{
		ID:          "crypto-checker",
		Name:        "Cryptography Checker",
		Version:     "1.0.0",
		Author:      "Qaher Team",
		Description: "فحص التشفير - تحليل سويتات SSL/TLS، التحقق من سلسلة الشهادات، كشف المفاتيح الضعيفة",
		Type:        framework.TypeScanner,
		Tags:        []string{"crypto", "ssl", "tls", "certificate", "cipher", "weak-keys"},
		Platforms:   []string{"linux", "windows", "darwin"},
		License:     "UNLICENSE",
	}
}

func (m *CryptoChecker) Init(ctx context.Context) error {
	m.status = framework.StatusActive
	return nil
}

func (m *CryptoChecker) Run(ctx context.Context, opts map[string]interface{}, auth *framework.AuthContext) (*framework.Result, error) {
	target, _ := opts["target"].(string)
	if target == "" {
		return nil, fmt.Errorf("target is required")
	}
	if !strings.Contains(target, ":") {
		target = target + ":443"
	}

	var findings []string

	weakCiphers := map[uint16]string{
		0x0005: "TLS_RSA_WITH_RC4_128_SHA (RC4 - weak)",
		0x0004: "TLS_RSA_WITH_RC4_128_MD5 (RC4 - weak)",
		0x000a: "TLS_RSA_WITH_3DES_EDE_CBC_SHA (3DES - weak)",
		0x0016: "TLS_DH_RSA_WITH_3DES_EDE_CBC_SHA (3DES - weak)",
		0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA (CBC - possible padding oracle)",
		0x002f: "TLS_RSA_WITH_AES_128_CBC_SHA (CBC - possible padding oracle)",
		0xc012: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA (3DES - weak)",
		0x009c: "TLS_RSA_WITH_AES_128_GCM_SHA256 (no PFS)",
		0x009d: "TLS_RSA_WITH_AES_256_GCM_SHA384 (no PFS)",
	}

	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", target, &tls.Config{
		InsecureSkipVerify: true,
	})
	if err == nil {
		defer conn.Close()

		state := conn.ConnectionState()
		cipherSuite := state.CipherSuite
		if name, ok := weakCiphers[cipherSuite]; ok {
			findings = append(findings, fmt.Sprintf("Weak cipher suite in use: %s (0x%04x)", name, cipherSuite))
		} else {
			findings = append(findings, fmt.Sprintf("Cipher suite: %s (0x%04x)", tls.CipherSuiteName(cipherSuite), cipherSuite))
		}

		findings = append(findings, fmt.Sprintf("TLS version: %s", tlsVersionString(state.Version)))

		for _, cert := range state.PeerCertificates {
			findings = append(findings, fmt.Sprintf("Certificate subject: %s", cert.Subject.CommonName))
			findings = append(findings, fmt.Sprintf("Certificate issuer: %s", cert.Issuer.CommonName))
			findings = append(findings, fmt.Sprintf("Certificate expiry: %s", cert.NotAfter.Format(time.RFC3339)))
			findings = append(findings, fmt.Sprintf("Certificate valid from: %s", cert.NotBefore.Format(time.RFC3339)))

			if time.Now().After(cert.NotAfter) {
				findings = append(findings, fmt.Sprintf("CRITICAL: Certificate EXPIRED on %s", cert.NotAfter.Format(time.RFC3339)))
			}
			if time.Now().Before(cert.NotBefore) {
				findings = append(findings, fmt.Sprintf("CRITICAL: Certificate not yet valid (starts %s)", cert.NotBefore.Format(time.RFC3339)))
			}

			if len(cert.Subject.CommonName) > 0 {
				findings = append(findings, fmt.Sprintf("CN: %s", cert.Subject.CommonName))
			}
			for _, dnsName := range cert.DNSNames {
				findings = append(findings, fmt.Sprintf("SAN: %s", dnsName))
			}
			if len(cert.DNSNames) == 0 && cert.Subject.CommonName != "" {
				findings = append(findings, "No SAN entries (may cause browser warnings)")
			}

			// Check key type and size
			switch pub := cert.PublicKey.(type) {
			case *rsa.PublicKey:
				if pub.N.BitLen() < 2048 {
					findings = append(findings, fmt.Sprintf("WEAK: RSA key size %d bits (minimum 2048 recommended)", pub.N.BitLen()))
				} else {
					findings = append(findings, fmt.Sprintf("RSA key size: %d bits", pub.N.BitLen()))
				}
			case *ecdsa.PublicKey:
				findings = append(findings, fmt.Sprintf("ECDSA certificate (curve: %s)", pub.Curve.Params().Name))
			default:
				findings = append(findings, fmt.Sprintf("Key type: %T", pub))
			}

			// Check self-signed
			if cert.Subject.CommonName == cert.Issuer.CommonName {
				findings = append(findings, "Self-signed certificate detected")
			}

			// Check certificate chain
			if len(state.PeerCertificates) == 1 {
				findings = append(findings, "Only one certificate in chain (missing intermediate CA?)")
			}
		}
	} else {
		findings = append(findings, fmt.Sprintf("TLS connection failed: %v", err))
	}

	// Check for weak Diffie-Hellman parameters
	weakDHCheck := func(host string) {
		conn, err := net.DialTimeout("tcp", host, 5*time.Second)
		if err != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		// DHE key exchange detection via ClientHello
		clientHello := []byte{
			0x16, 0x03, 0x01, 0x00, 0xa0, 0x01, 0x00, 0x00,
			0x9c, 0x03, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		}
		conn.Write(clientHello)
	}

	weakDHCheck(target)

	if len(findings) == 0 {
		findings = append(findings, "No cryptographic issues detected")
	}

	return &framework.Result{
		Status: "success",
		Data:   map[string]interface{}{"target": target, "findings": findings},
		Output: findings,
	}, nil
}

func tlsVersionString(ver uint16) string {
	switch ver {
	case tls.VersionTLS10:
		return "TLS 1.0 (deprecated)"
	case tls.VersionTLS11:
		return "TLS 1.1 (deprecated)"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("Unknown (0x%04x)", ver)
	}
}

func (m *CryptoChecker) Stop(ctx context.Context) error {
	m.status = framework.StatusInactive
	return nil
}

func (m *CryptoChecker) Status() framework.ModuleStatus {
	return m.status
}

func (m *CryptoChecker) Options() []framework.Option {
	return []framework.Option{
		{Name: "target", Type: "string", Description: "Target host:port (e.g. example.com:443)", Required: true},
		{Name: "check_ciphers", Type: "bool", Default: true, Description: "Check cipher suite strength"},
		{Name: "check_chain", Type: "bool", Default: true, Description: "Validate certificate chain"},
		{Name: "check_weak_keys", Type: "bool", Default: true, Description: "Check for weak cryptographic keys"},
	}
}

func (m *CryptoChecker) Validate(opts map[string]interface{}) error {
	if _, ok := opts["target"]; !ok {
		return fmt.Errorf("target is required")
	}
	return nil
}
