package scanner

import (
	"net"
	"net/url"
	"strings"
)

type ParsedTarget struct {
	Raw      string
	Host     string
	Domain   string
	Scheme   string
	Port     string
	Path     string
	IsIP     bool
	IsDomain bool
	IsURL    bool
}

func ParseTarget(raw string) *ParsedTarget {
	result := &ParsedTarget{Raw: raw}

	if strings.Contains(raw, "://") {
		result.IsURL = true
		u, err := url.Parse(raw)
		if err == nil {
			result.Host = u.Hostname()
			result.Scheme = u.Scheme
			result.Port = u.Port()
			result.Path = u.Path
			if result.Port == "" {
				if result.Scheme == "https" {
					result.Port = "443"
				} else {
					result.Port = "80"
				}
			}
		}
	} else {
		result.Host = raw
	}

	if result.Host == "" {
		result.Host = raw
	}

	if netIP := net.ParseIP(result.Host); netIP != nil {
		result.IsIP = true
	}

	if !result.IsIP {
		parts := strings.Split(result.Host, ".")
		if len(parts) >= 2 {
			result.IsDomain = true
			result.Domain = result.Host
		}
	}

	if !result.IsIP && result.Domain == "" {
		dotCount := strings.Count(result.Host, ".")
		if dotCount >= 2 {
			parts := strings.SplitN(result.Host, ".", 2)
			if len(parts) == 2 {
				result.Domain = parts[1]
			}
		}
	}

	if result.Domain == "" && result.IsDomain {
		result.Domain = result.Host
	}

	if result.Port == "" {
		result.Port = "443"
	}

	return result
}

func GetRootDomain(host string) string {
	host = strings.TrimPrefix(host, "www.")
	parts := strings.Split(host, ".")
	if len(parts) >= 2 {
		return strings.Join(parts[len(parts)-2:], ".")
	}
	return host
}
