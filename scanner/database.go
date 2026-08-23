package scanner

import (
	"fmt"
	"net"
	"strings"
	"time"
)

type DBResult struct {
	Port       int    `json:"port"`
	Type       string `json:"type"`
	Open       bool   `json:"open"`
	Version    string `json:"version,omitempty"`
	Banner     string `json:"banner,omitempty"`
	AuthMethod string `json:"auth_method,omitempty"`
	HasAuth    bool   `json:"has_auth"`
	Issue      string `json:"issue,omitempty"`
	Risk       string `json:"risk,omitempty"`
}

type DBResults struct {
	Results     []DBResult `json:"results"`
	ExposedDBs  int        `json:"exposed_dbs"`
	NoAuthCount int        `json:"no_auth_count"`
	RiskScore   int        `json:"risk_score"`
	RiskLevel   string     `json:"risk_level"`
}

func DetectDatabases(target string, timeout int) *DBResults {
	out := &DBResults{}

	checks := []struct {
		port    int
		dbType  string
		probe   []byte
		analyze func(banner string, result *DBResult)
	}{
		{3306, "MySQL", []byte{},
			func(banner string, result *DBResult) {
				if strings.Contains(banner, "mysql_native_password") ||
					strings.Contains(banner, "caching_sha2") {
					result.HasAuth = true
					result.AuthMethod = "password"
				} else if strings.Contains(banner, "mysql") {
					result.HasAuth = false
					result.Issue = "MySQL allows connections without clear auth challenge"
					result.Risk = "high"
				}
				if strings.Contains(banner, "MariaDB") {
					result.Version = extractMariaDBVersion(banner)
				} else {
					result.Version = extractMySQLVersion(banner)
				}
			}},
		{5432, "PostgreSQL", []byte{},
			func(banner string, result *DBResult) {
				if strings.Contains(banner, "authentication") ||
					strings.Contains(banner, "password") ||
					strings.Contains(banner, "PgSQL") {
					result.HasAuth = true
					result.AuthMethod = "password"
				}
				if strings.Contains(banner, "FATAL") {
					result.HasAuth = true
					result.AuthMethod = "password"
				}
				if strings.Contains(banner, "startup") {
					result.HasAuth = false
					result.Issue = "PostgreSQL allows connections without authentication"
					result.Risk = "high"
				}
				result.Version = extractPGVersion(banner)
			}},
		{6379, "Redis", []byte("PING\r\n"),
			func(banner string, result *DBResult) {
				if strings.Contains(banner, "+PONG") {
					result.HasAuth = false
					result.AuthMethod = "none"
					result.Issue = "Redis allows PING without auth - possible data exposure"
					result.Risk = "critical"
				} else if strings.Contains(banner, "-NOAUTH") {
					result.HasAuth = true
					result.AuthMethod = "password"
				} else if strings.Contains(banner, "-ERR") {
					result.HasAuth = false
					result.AuthMethod = "none"
					result.Issue = "Redis responds without auth - possible data exposure"
					result.Risk = "high"
				}
				result.Version = extractRedisVersion(banner)
			}},
		{27017, "MongoDB", []byte{},
			func(banner string, result *DBResult) {
				if strings.Contains(banner, "MongoDB") || strings.Contains(banner, "mongo") {
					if strings.Contains(banner, "authentication") ||
						strings.Contains(banner, "SCRAM") {
						result.HasAuth = true
						result.AuthMethod = "SCRAM"
					} else {
						result.HasAuth = false
						result.Issue = "MongoDB exposed without authentication"
						result.Risk = "critical"
					}
					result.Version = extractMongoVersion(banner)
				}
			}},
		{1433, "MSSQL", []byte{0x02},
			func(banner string, result *DBResult) {
				if strings.Contains(banner, "SQL") || strings.Contains(banner, "mssql") {
					result.HasAuth = true
					result.AuthMethod = "SQL Server Auth"
					result.Version = extractMSSQLVersion(banner)
				}
			}},
		{1521, "Oracle", []byte{0x00},
			func(banner string, result *DBResult) {
				if strings.Contains(banner, "Oracle") {
					result.HasAuth = true
					result.AuthMethod = "Oracle Net"
					result.Version = extractOracleVersion(banner)
				}
			}},
		{9200, "Elasticsearch", []byte("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"),
			func(banner string, result *DBResult) {
				if strings.Contains(banner, "cluster_name") ||
					strings.Contains(banner, "Elasticsearch") {
					result.HasAuth = false
					result.Issue = "Elasticsearch exposed without authentication"
					result.Risk = "critical"
					result.Version = extractESVersion(banner)
				}
			}},
		{11211, "Memcached", []byte("stats\r\n"),
			func(banner string, result *DBResult) {
				if strings.Contains(banner, "STAT") || strings.Contains(banner, "pid") {
					result.HasAuth = false
					result.Issue = "Memcached exposed without authentication - DDoS amplifier"
					result.Risk = "critical"
				}
			}},
	}

	for _, check := range checks {
		addr := net.JoinHostPort(target, fmt.Sprintf("%d", check.port))
		conn, err := net.DialTimeout("tcp", addr, time.Duration(timeout)*time.Second)
		if err != nil {
			continue
		}

		result := DBResult{
			Port: check.port,
			Type: check.dbType,
			Open: true,
		}

		conn.SetDeadline(time.Now().Add(time.Duration(timeout) * time.Second))
		if len(check.probe) > 0 {
			conn.Write(check.probe)
		}

		buf := make([]byte, 1024)
		n, _ := conn.Read(buf)
		conn.Close()

		if n > 0 {
			banner := string(buf[:n])
			result.Banner = cleanBanner(banner)
			check.analyze(banner, &result)
		} else {
			check.analyze("", &result)
		}

		out.Results = append(out.Results, result)
	}

	for _, r := range out.Results {
		if r.Open {
			out.ExposedDBs++
		}
		if !r.HasAuth {
			out.NoAuthCount++
		}
		switch r.Risk {
		case "critical":
			out.RiskScore += 40
		case "high":
			out.RiskScore += 25
		case "medium":
			out.RiskScore += 10
		}
	}
	switch {
	case out.RiskScore >= 60:
		out.RiskLevel = "critical"
	case out.RiskScore >= 30:
		out.RiskLevel = "high"
	case out.RiskScore >= 10:
		out.RiskLevel = "medium"
	default:
		out.RiskLevel = "low"
	}

	if len(out.Results) == 0 {
		return nil
	}
	return out
}

func extractMySQLVersion(banner string) string {
	if strings.Contains(banner, "5.") {
		return "MySQL 5.x (potentially EOL)"
	}
	if strings.Contains(banner, "8.") {
		return "MySQL 8.x"
	}
	if strings.Contains(banner, "10.") {
		return "MySQL 10.x (MariaDB)"
	}
	return ""
}

func extractMariaDBVersion(banner string) string {
	for _, s := range strings.Fields(banner) {
		if strings.Contains(s, "10.") || strings.Contains(s, "11.") {
			return "MariaDB " + s
		}
	}
	return "MariaDB"
}

func extractPGVersion(banner string) string {
	for _, s := range strings.Fields(banner) {
		if strings.Contains(s, "PostgreSQL") {
			return s
		}
	}
	return ""
}

func extractRedisVersion(banner string) string {
	if len(banner) > 10 {
		parts := strings.SplitN(banner, " ", 3)
		if len(parts) >= 2 {
			return strings.TrimSpace(parts[1])
		}
	}
	return ""
}

func extractMongoVersion(banner string) string {
	for _, s := range strings.Fields(banner) {
		if strings.Contains(s, ".") && len(s) < 10 {
			return s
		}
	}
	return ""
}

func extractMSSQLVersion(banner string) string {
	if len(banner) > 0 {
		return fmt.Sprintf("MSSQL (%d bytes banner)", len(banner))
	}
	return ""
}

func extractOracleVersion(banner string) string {
	for _, s := range strings.Fields(banner) {
		if strings.Contains(s, "Release") || strings.Contains(s, "Oracle") {
			return s
		}
	}
	return "Oracle Database"
}

func extractESVersion(banner string) string {
	if strings.Contains(banner, `"number"`) {
		idx := strings.Index(banner, `"number"`)
		rest := banner[idx+8:]
		end := strings.Index(rest, `"`)
		if end > 0 {
			return "Elasticsearch " + rest[:end]
		}
	}
	return "Elasticsearch"
}
