package scanner

import (
	"fmt"
	"net"
	"strings"
	"time"
)

type ServiceResult struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Service  string `json:"service"`
	Banner   string `json:"banner,omitempty"`
	Open     bool   `json:"open"`
	Auth     string `json:"auth,omitempty"`
	Details  string `json:"details,omitempty"`
}

type serviceCheck struct {
	port    int
	service string
	probe   []byte
	expect  []string
}

var serviceChecks = []serviceCheck{
	{21, "FTP", []byte("HELP\r\n"), []string{"220", "FTP", "ProFTPD", "vsFTPd", "FileZilla"}},
	{22, "SSH", []byte(""), []string{"SSH-", "OpenSSH"}},
	{23, "Telnet", []byte("\r\n"), []string{"Telnet", "login:", "Password:", "Welcome"}},
	{25, "SMTP", []byte("EHLO scanner\r\n"), []string{"220", "250", "SMTP", "ESMTP", "Postfix", "Sendmail"}},
	{53, "DNS", []byte(""), []string{""}},
	{110, "POP3", []byte(""), []string{"+OK", "POP3"}},
	{143, "IMAP", []byte("a001 LOGIN\r\n"), []string{"* OK", "IMAP"}},
	{389, "LDAP", []byte(""), []string{""}},
	{445, "SMB", []byte(""), []string{"SMB", "smb"}},
	{465, "SMTPS", []byte("EHLO scanner\r\n"), []string{"220", "SMTP"}},
	{587, "SMTP Submission", []byte("EHLO scanner\r\n"), []string{"220", "250", "SMTP"}},
	{636, "LDAPS", []byte(""), []string{""}},
	{993, "IMAPS", []byte(""), []string{"* OK", "IMAP"}},
	{995, "POP3S", []byte(""), []string{"+OK", "POP3"}},
	{1433, "MSSQL", []byte{0x02}, []string{"SQL", "mssql"}},
	{1521, "Oracle", []byte{0x00}, []string{"Oracle"}},
	{2049, "NFS", []byte(""), []string{""}},
	{2375, "Docker", []byte("GET /version HTTP/1.1\r\nHost: localhost\r\n\r\n"), []string{"Version", "ApiVersion", "docker"}},
	{2376, "Docker TLS", []byte(""), []string{""}},
	{3306, "MySQL", []byte(""), []string{"mysql", "MariaDB", "5.", "8.", "10."}},
	{3389, "RDP", []byte(""), []string{"RDP", "rdp"}},
	{5432, "PostgreSQL", []byte(""), []string{"PostgreSQL"}},
	{5900, "VNC", []byte(""), []string{"RFB", "VNC"}},
	{6379, "Redis", []byte("PING\r\n"), []string{"+PONG", "-ERR", "redis"}},
	{8080, "HTTP-Proxy", []byte("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"), []string{"HTTP", "200", "400", "404"}},
	{8443, "HTTPS-Alt", []byte(""), []string{""}},
	{9000, "PHP-FPM", []byte(""), []string{""}},
	{9200, "Elasticsearch", []byte("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"), []string{"cluster_name", "cluster_uuid", "Elasticsearch"}},
	{11211, "Memcached", []byte("stats\r\n"), []string{"STAT", "pid", "uptime", "version"}},
	{27017, "MongoDB", []byte(""), []string{"MongoDB", "mongo"}},
	{50070, "Hadoop", []byte("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"), []string{"hadoop", "Hadoop"}},
	{61616, "ActiveMQ", []byte(""), []string{"ActiveMQ"}},
}

func ScanServices(host string, timeout int) []ServiceResult {
	var results []ServiceResult
	dialer := &net.Dialer{Timeout: time.Duration(timeout) * time.Second}

	for _, check := range serviceChecks {
		addr := net.JoinHostPort(host, fmt.Sprintf("%d", check.port))
		conn, err := dialer.Dial("tcp", addr)
		if err != nil {
			continue
		}

		result := ServiceResult{
			Host:    host,
			Port:    check.port,
			Service: check.service,
			Open:    true,
		}

		if len(check.probe) > 0 {
			conn.SetDeadline(time.Now().Add(time.Duration(timeout) * time.Second))
			conn.Write(check.probe)

			buf := make([]byte, 1024)
			n, _ := conn.Read(buf)
			if n > 0 {
				banner := string(buf[:n])
				result.Banner = strings.TrimSpace(cleanBanner(banner))
			}
		} else {
			conn.SetDeadline(time.Now().Add(time.Duration(timeout) * time.Second))
			buf := make([]byte, 1024)
			n, _ := conn.Read(buf)
			if n > 0 {
				banner := string(buf[:n])
				result.Banner = strings.TrimSpace(cleanBanner(banner))
			}
		}

		result.Details = detectServiceDetails(result.Banner, check.service)

		if check.service == "Redis" && result.Banner != "" {
			if strings.Contains(result.Banner, "+PONG") || strings.Contains(result.Banner, "-ERR") {
				result.Auth = "No authentication required"
			} else if strings.Contains(result.Banner, "NOAUTH") {
				result.Auth = "Authentication required"
			}
		}

		if check.service == "MySQL" && result.Banner != "" {
			if !strings.Contains(result.Banner, "mysql_native_password") &&
				!strings.Contains(result.Banner, "caching_sha2") {
				result.Auth = "Check credentials"
			}
		}

		if check.service == "Elasticsearch" && result.Banner != "" {
			if strings.Contains(result.Banner, "cluster_name") {
				result.Auth = "No authentication"
			}
		}

		if check.service == "Docker" && result.Banner != "" {
			if strings.Contains(result.Banner, "Version") || strings.Contains(result.Banner, "docker") {
				result.Auth = "Docker API exposed - potential RCE"
			}
		}

		if check.service == "Memcached" && result.Banner != "" {
			if strings.Contains(result.Banner, "STAT") || strings.Contains(result.Banner, "pid") {
				result.Auth = "No authentication - potential DDoS amplifier"
			}
		}

		if check.service == "MongoDB" && (result.Banner == "" || strings.Contains(result.Banner, "MongoDB")) {
			if result.Banner == "" {
				result.Auth = "No authentication - potential data exposure"
			}
		}

		conn.Close()
		results = append(results, result)
	}

	return results
}

func cleanBanner(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " | ")
	s = strings.ReplaceAll(s, "\n", " | ")
	s = strings.ReplaceAll(s, "\r", " | ")
	s = strings.ReplaceAll(s, "\x00", "")
	cleaned := make([]rune, 0, len(s))
	for _, r := range s {
		if r >= 32 || r == '\t' {
			cleaned = append(cleaned, r)
		}
	}
	result := string(cleaned)
	if len(result) > 200 {
		result = result[:200]
	}
	return result
}

func detectServiceDetails(banner, service string) string {
	bannerLower := strings.ToLower(banner)

	switch service {
	case "SSH":
		if strings.Contains(bannerLower, "openssh") {
			parts := strings.Split(banner, " ")
			for _, p := range parts {
				if strings.Contains(p, ".") && strings.ContainsAny(p, "0123456789") {
					return fmt.Sprintf("OpenSSH %s", strings.TrimSpace(p))
				}
			}
			return "OpenSSH"
		}
	case "FTP":
		for _, s := range []string{"vsFTPd", "ProFTPD", "FileZilla", "Pure-FTPd"} {
			if strings.Contains(bannerLower, strings.ToLower(s)) {
				return s
			}
		}
	case "SMTP", "SMTP Submission", "SMTPS":
		for _, s := range []string{"Postfix", "Sendmail", "Exim", "Exchange", "Qmail"} {
			if strings.Contains(bannerLower, strings.ToLower(s)) {
				return s
			}
		}
	case "MySQL":
		if strings.Contains(bannerLower, "mariadb") {
			return "MariaDB"
		}
		if strings.Contains(bannerLower, "5.") || strings.Contains(bannerLower, "8.") || strings.Contains(bannerLower, "10.") {
			return fmt.Sprintf("MySQL %s", bannerLower[:10])
		}
	}

	return ""
}
