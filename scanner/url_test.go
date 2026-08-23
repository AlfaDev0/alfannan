package scanner

import (
	"testing"
)

func TestParseTarget_Domain(t *testing.T) {
	pt := ParseTarget("example.com")

	if pt.Raw != "example.com" {
		t.Errorf("Raw = %q, want %q", pt.Raw, "example.com")
	}
	if pt.Host != "example.com" {
		t.Errorf("Host = %q, want %q", pt.Host, "example.com")
	}
	if pt.Domain != "example.com" {
		t.Errorf("Domain = %q, want %q", pt.Domain, "example.com")
	}
	if pt.Scheme != "" {
		t.Errorf("Scheme = %q, want %q", pt.Scheme, "")
	}
	if pt.Port != "443" {
		t.Errorf("Port = %q, want %q", pt.Port, "443")
	}
	if pt.Path != "" {
		t.Errorf("Path = %q, want %q", pt.Path, "")
	}
	if pt.IsIP {
		t.Error("IsIP should be false for a domain")
	}
	if !pt.IsDomain {
		t.Error("IsDomain should be true for a domain")
	}
	if pt.IsURL {
		t.Error("IsURL should be false for a bare domain")
	}
}

func TestParseTarget_URL(t *testing.T) {
	pt := ParseTarget("https://example.com/path")

	if pt.Raw != "https://example.com/path" {
		t.Errorf("Raw = %q", pt.Raw)
	}
	if pt.Host != "example.com" {
		t.Errorf("Host = %q", pt.Host)
	}
	if pt.Domain != "example.com" {
		t.Errorf("Domain = %q", pt.Domain)
	}
	if pt.Scheme != "https" {
		t.Errorf("Scheme = %q", pt.Scheme)
	}
	if pt.Port != "443" {
		t.Errorf("Port = %q", pt.Port)
	}
	if pt.Path != "/path" {
		t.Errorf("Path = %q", pt.Path)
	}
	if pt.IsIP {
		t.Error("IsIP should be false")
	}
	if !pt.IsDomain {
		t.Error("IsDomain should be true")
	}
	if !pt.IsURL {
		t.Error("IsURL should be true")
	}
}

func TestParseTarget_URL_DefaultPort(t *testing.T) {
	pt := ParseTarget("http://example.com")
	if pt.Scheme != "http" {
		t.Errorf("Scheme = %q", pt.Scheme)
	}
	if pt.Port != "80" {
		t.Errorf("Port = %q, want 80 for http", pt.Port)
	}
}

func TestParseTarget_IP(t *testing.T) {
	pt := ParseTarget("192.168.1.1")

	if pt.Raw != "192.168.1.1" {
		t.Errorf("Raw = %q", pt.Raw)
	}
	if pt.Host != "192.168.1.1" {
		t.Errorf("Host = %q", pt.Host)
	}
	if !pt.IsIP {
		t.Error("IsIP should be true")
	}
	if pt.IsDomain {
		t.Error("IsDomain should be false for an IP")
	}
	if pt.IsURL {
		t.Error("IsURL should be false")
	}
}

func TestParseTarget_WithPort(t *testing.T) {
	pt := ParseTarget("example.com:8080")

	if pt.Host != "example.com:8080" {
		t.Errorf("Host = %q", pt.Host)
	}
	if !pt.IsDomain {
		t.Error("IsDomain should be true")
	}
	pt2 := ParseTarget("http://example.com:9090/path")
	if pt2.Port != "9090" {
		t.Errorf("Port = %q, want 9090", pt2.Port)
	}
	if pt2.Scheme != "http" {
		t.Errorf("Scheme = %q", pt2.Scheme)
	}
	if pt2.Path != "/path" {
		t.Errorf("Path = %q", pt2.Path)
	}
}

func TestParseTarget_IPv6(t *testing.T) {
	pt := ParseTarget("::1")
	if !pt.IsIP {
		t.Error("IsIP should be true for IPv6 loopback")
	}

	pt2 := ParseTarget("http://[::1]:8080/path")
	if !pt2.IsURL {
		t.Error("IsURL should be true")
	}
	if pt2.Host != "::1" {
		t.Errorf("Host = %q, want ::1", pt2.Host)
	}
	if pt2.Port != "8080" {
		t.Errorf("Port = %q", pt2.Port)
	}
}

func TestParseTarget_Subdomain(t *testing.T) {
	pt := ParseTarget("sub.example.com")
	if !pt.IsDomain {
		t.Error("IsDomain should be true")
	}
	if pt.Domain != "sub.example.com" {
		t.Errorf("Domain = %q, want sub.example.com (ParseTarget does not strip subdomains)", pt.Domain)
	}
}

func TestParseTarget_Empty(t *testing.T) {
	pt := ParseTarget("")
	if pt.Host != "" {
		t.Errorf("Host = %q, want \"\"", pt.Host)
	}
	if pt.Port != "443" {
		t.Errorf("Port = %q, want \"443\"", pt.Port)
	}
}

func TestGetRootDomain(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"example.com", "example.com"},
		{"www.example.com", "example.com"},
		{"sub.sub.example.com", "example.com"},
		{"example.co.uk", "co.uk"},
		{"localhost", "localhost"},
		{"192.168.1.1", "1.1"},
		{"", ""},
	}
	for _, tc := range tests {
		got := GetRootDomain(tc.input)
		if got != tc.want {
			t.Errorf("GetRootDomain(%q) = %q, want %q", tc.input, got, tc.want)
		}
	}
}
