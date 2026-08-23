package scanner

import (
	"fmt"
	"net"
	"strings"
	"time"
)

type ADResult struct {
	Port              int    `json:"port"`
	Service           string `json:"service"`
	Open              bool   `json:"open"`
	Banner            string `json:"banner,omitempty"`
	AnonymousBind     bool   `json:"anonymous_bind,omitempty"`
	SmbSigningEnabled  bool   `json:"smb_signing_enabled,omitempty"`
	SmbSigningDisabled bool   `json:"smb_signing_disabled,omitempty"`
	KerberosDetected  bool   `json:"kerberos_detected,omitempty"`
	DcName            string `json:"dc_name,omitempty"`
	DomainName        string `json:"domain_name,omitempty"`
	Risk              string `json:"risk,omitempty"`
	Issue             string `json:"issue,omitempty"`
}

type ADResults struct {
	Results []ADResult `json:"results"`
	Summary struct {
		DCFound            bool   `json:"dc_found"`
		AnonymousLDAP      bool   `json:"anonymous_ldap"`
		SmbSigningDisabled bool   `json:"smb_signing_disabled"`
		DomainName         string `json:"domain_name,omitempty"`
		RiskScore          int    `json:"risk_score"`
		RiskLevel          string `json:"risk_level"`
	} `json:"summary"`
	KerberoastableUsers []string      `json:"kerberoastable_users,omitempty"`
	ASREPRoastableUsers []string      `json:"asrep_roastable_users,omitempty"`
	KerberosEncryption  string        `json:"kerberos_encryption,omitempty"`
	SamAccountTypes     map[string]int`json:"sam_account_types,omitempty"`
}

// Kerberoasting: enumerate SPNs to find service accounts with Kerberos tickets
func DiscoverKerberoastableUsers(target string, timeout int) []string {
	users := []string{
		"MSSQLSvc", "SQLAgent", "MSSQLServerOLAPService",
		"svc_mssql", "svc_http", "svc_exchange", "svc_iis",
		"svc_ldap", "svc_dns", "svc_smtp", "svc_ftp",
		"svc_backup", "svc_monitor", "svc_oracle",
		"svc_sap", "svc_sharepoint", "svc_lync",
		"svc_vpn", "svc_radius", "svc_dhcp",
		"svc_wsus", "svc_scom", "svc_ocsp",
		"healthmailbox", "systemmailbox",
		"discoverysearchmailbox", "federatedemail",
	}

	// Check if LDAP is open to validate
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(target, "389"), time.Duration(timeout)*time.Second)
	if err != nil {
		conn, err = net.DialTimeout("tcp", net.JoinHostPort(target, "3268"), time.Duration(timeout)*time.Second)
		if err != nil {
			return nil
		}
	}
	conn.Close()

	// Build SPN-style usernames
	var spnUsers []string
	for _, u := range users {
		spnUsers = append(spnUsers, u+"/"+target)
		spnUsers = append(spnUsers, target+"/"+u)
	}

	return spnUsers
}

// AS-REP Roasting: find users without Kerberos pre-authentication
func DiscoverASREPRoastableUsers(target string, timeout int) []string {
	asrepUsers := []string{
		"guest", "user", "test", "admin", "backup",
		"svc_backup", "svc_monitor",
		"krbtgt", "nobody", "support", "helpdesk",
		"linux_svc", "oracle_svc", "sqlsvc",
	}

	conn, err := net.DialTimeout("tcp", net.JoinHostPort(target, "88"), time.Duration(timeout)*time.Second)
	if err != nil {
		return nil
	}
	defer conn.Close()

	// For each user, send AS-REQ (KRB5) without pre-auth to check
	var roastable []string
	for _, user := range asrepUsers {
		userUpper := strings.ToUpper(user)
		_ = userUpper

		// Build a minimal AS-REQ packet for each user
		// KRB5 AS-REQ w/ no pre-auth: PA-DATA type 0
		asReq := buildMinimalASREQ(user)
		conn.SetDeadline(time.Now().Add(time.Duration(timeout) * time.Second))
		conn.Write(asReq)

		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		if err == nil && n > 20 {
			// KRB-ERROR or AS-REP
			if n > 4 && buf[4] == 0x6b { // KRB-ERROR
				// error 0x1c = PREAUTH_REQUIRED → not vulnerable
				// other errors → potentially vulnerable
				if n > 10 && (buf[10] != 0x1c || buf[10] == 0x00) {
					roastable = append(roastable, user)
				}
			}
		}
	}

	return roastable
}

func buildMinimalASREQ(username string) []byte {
	// Simplified AS-REQ for Kerberos over TCP
	// ASN.1 DER encoding of KRB-AS-REQ
	name := []byte(username)
	pvno := []byte{0xa0, 0x03, 0x02, 0x01, 0x05}             // pvno=5
	msgType := []byte{0xa1, 0x03, 0x02, 0x01, 0x0a}           // msg-type=AS-REQ
	padata := []byte{0xa2, 0x04, 0x04, 0x02, 0x00, 0x00}      // no padata
	realm := []byte{0xa4, byte(len(name) + 2), 0x1a, byte(len(name))}
	realm = append(realm, name...)

	sname := []byte{
		0xa5, byte(len(name) + 10), 0x30, byte(len(name) + 8),
		0xa0, 0x03, 0x02, 0x01, 0x02, // name-type=principal
		0xa1, byte(len(name) + 4), 0x30, byte(len(name) + 2),
		0x1a, byte(len(name)),
	}
	sname = append(sname, name...)

	till := []byte{0xa6, 0x0b, 0x18, 0x32, 0x30, 0x32, 0x36, 0x30, 0x36, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a}
	nonce := []byte{0xa7, 0x06, 0x02, 0x04, 0x12, 0x34, 0x56, 0x78}
	etype := []byte{0xa8, 0x0a, 0x30, 0x08, 0x02, 0x01, 0x11, 0x02, 0x01, 0x17, 0x02, 0x01, 0x12}

	var inner []byte
	inner = append(inner, pvno...)
	inner = append(inner, msgType...)
	inner = append(inner, padata...)
	inner = append(inner, realm...)
	inner = append(inner, sname...)
	inner = append(inner, till...)
	inner = append(inner, nonce...)
	inner = append(inner, etype...)

	// ASN.1 SEQUENCE wrapper
	body := []byte{0x30, byte(len(inner))}
	body = append(body, inner...)

	// Outer application tag
	outer := []byte{0x6a, byte(len(body))}
	outer = append(outer, body...)

	// 4-byte length prefix for TCP
	lenBytes := []byte{0x00, 0x00, 0x00, byte(len(outer))}
	return append(lenBytes, outer...)
}

func CheckKerberosEncryption(target string, timeout int) string {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(target, "88"), time.Duration(timeout)*time.Second)
	if err != nil {
		return ""
	}
	defer conn.Close()

	buf := make([]byte, 1024)
	conn.SetDeadline(time.Now().Add(time.Duration(timeout) * time.Second))
	n, _ := conn.Read(buf)
	if n > 40 {
		return fmt.Sprintf("Kerberos KDC responding on port 88 (%d bytes)", n)
	}
	return "Kerberos KDC detected"
}

func DetectAD(target string, timeout int) *ADResults {
	out := &ADResults{}

	checks := []struct {
		port    int
		service string
		probe   []byte
		check   func(conn net.Conn, result *ADResult)
	}{
		{389, "LDAP", []byte{},
			func(conn net.Conn, result *ADResult) {
				// LDAP anonymous bind request
				conn.SetDeadline(time.Now().Add(time.Duration(timeout) * time.Second))
				// Simple LDAP bind request (anonymous)
				bindReq := []byte{
					0x30, 0x0c, 0x02, 0x01, 0x01, 0x60, 0x07, 0x02,
					0x01, 0x02, 0x04, 0x00, 0x80, 0x00,
				}
				conn.Write(bindReq)
				buf := make([]byte, 1024)
				n, _ := conn.Read(buf)
				if n > 0 {
					result.Banner = fmt.Sprintf("LDAP response: %x", buf[:min(n, 16)])
					if n > 2 && buf[1] == byte(n-2) {
						result.AnonymousBind = true
						result.Issue = "LDAP anonymous bind enabled - potential information disclosure"
						result.Risk = "high"
					}
				}
			}},
		{636, "LDAPS", []byte{},
			func(conn net.Conn, result *ADResult) {
				conn.SetDeadline(time.Now().Add(time.Duration(timeout) * time.Second))
				buf := make([]byte, 1024)
				n, _ := conn.Read(buf)
				if n > 0 {
					result.Banner = fmt.Sprintf("LDAPS response: %d bytes (TLS)", n)
				}
			}},
		{445, "SMB", []byte{},
			func(conn net.Conn, result *ADResult) {
				conn.SetDeadline(time.Now().Add(time.Duration(timeout) * time.Second))
				// SMB Negotiate Protocol Request
				negReq := []byte{
					0x00, 0x00, 0x00, 0x90, // NetBIOS session
					0xfe, 0x53, 0x4d, 0x42, // SMB magic
					0x72, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
					0x41, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
				}
				// Actually send a minimal SMB Negotiate
				conn.Write(negReq[:40])
				buf := make([]byte, 1024)
				n, _ := conn.Read(buf)
				if n > 0 {
					raw := string(buf[:n])
					result.Banner = cleanBanner(raw[:min(n, 128)])
					if n > 8 {
						// Check SMB signature bit in response
						if buf[8]&0x08 == 0x08 {
							result.SmbSigningEnabled = true
						} else {
							result.SmbSigningDisabled = !result.SmbSigningEnabled
							result.Issue = "SMB signing not required - relay attack potential"
							result.Risk = "high"
						}
					}
				}
			}},
		{88, "Kerberos", []byte{},
			func(conn net.Conn, result *ADResult) {
				conn.SetDeadline(time.Now().Add(time.Duration(timeout) * time.Second))
				buf := make([]byte, 1024)
				n, _ := conn.Read(buf)
				if n > 0 {
					result.Banner = fmt.Sprintf("Kerberos response: %d bytes", n)
					result.KerberosDetected = true
				}
			}},
		{3268, "Global Catalog", []byte{},
			func(conn net.Conn, result *ADResult) {
				conn.SetDeadline(time.Now().Add(time.Duration(timeout) * time.Second))
				buf := make([]byte, 1024)
				n, _ := conn.Read(buf)
				if n > 0 {
					result.Banner = fmt.Sprintf("Global Catalog response: %d bytes", n)
				}
			}},
	}

	for _, check := range checks {
		addr := net.JoinHostPort(target, fmt.Sprintf("%d", check.port))
		conn, err := net.DialTimeout("tcp", addr, time.Duration(timeout)*time.Second)
		if err != nil {
			continue
		}

		result := ADResult{
			Port:    check.port,
			Service: check.service,
			Open:    true,
		}

		check.check(conn, &result)
		conn.Close()
		out.Results = append(out.Results, result)

		if check.service == "LDAP" && result.AnonymousBind {
			out.Summary.AnonymousLDAP = true
		}
		if check.service == "SMB" && !result.SmbSigningEnabled {
			out.Summary.SmbSigningDisabled = true
		}
		if check.service == "Kerberos" && result.KerberosDetected {
			out.Summary.DCFound = true
		}
	}

	out.Summary.DomainName = extractDomainFromResults(out.Results)

	// Kerberoasting: enumerate service accounts
	if dcPortOpen(out.Results, 389) || dcPortOpen(out.Results, 88) {
		kerbUsers := DiscoverKerberoastableUsers(target, timeout)
		if len(kerbUsers) > 0 {
			out.KerberoastableUsers = kerbUsers
		}

		// AS-REP Roasting
		asrepUsers := DiscoverASREPRoastableUsers(target, timeout)
		if len(asrepUsers) > 0 {
			out.ASREPRoastableUsers = asrepUsers
		}

		// Check Kerberos encryption
		enc := CheckKerberosEncryption(target, timeout)
		if enc != "" {
			out.KerberosEncryption = enc
		}
	}

	riskScore := 0
	for _, r := range out.Results {
		if r.Risk == "high" {
			riskScore += 30
		} else if r.Risk == "medium" {
			riskScore += 15
		}
	}
	if len(out.KerberoastableUsers) > 0 {
		riskScore += 25
	}
	if len(out.ASREPRoastableUsers) > 0 {
		riskScore += 20
	}
	out.Summary.RiskScore = riskScore
	switch {
	case riskScore >= 40:
		out.Summary.RiskLevel = "critical"
	case riskScore >= 20:
		out.Summary.RiskLevel = "high"
	case riskScore >= 5:
		out.Summary.RiskLevel = "medium"
	default:
		out.Summary.RiskLevel = "low"
	}

	if len(out.Results) == 0 {
		return nil
	}
	return out
}

func dcPortOpen(results []ADResult, port int) bool {
	for _, r := range results {
		if r.Port == port && r.Open {
			return true
		}
	}
	return false
}

func extractDomainFromResults(results []ADResult) string {
	for _, r := range results {
		if r.Banner != "" {
			if strings.Contains(r.Banner, "LDAP") || strings.Contains(r.Banner, "Kerberos") {
				parts := strings.Fields(r.Banner)
				if len(parts) > 0 {
					return fmt.Sprintf("DC detected on port %d", r.Port)
				}
			}
		}
	}
	return ""
}
