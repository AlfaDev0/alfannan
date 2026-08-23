package scanner

import (
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"testing"

	"alfannan/core"
)

func TestPortServices(t *testing.T) {
	tests := []struct {
		port    int
		service string
	}{
		{21, "FTP"},
		{22, "SSH"},
		{80, "HTTP"},
		{443, "HTTPS"},
		{3306, "MySQL"},
		{6379, "Redis"},
	}

	for _, tc := range tests {
		got, ok := PortServices[tc.port]
		if !ok {
			t.Errorf("PortServices[%d] not found, want %q", tc.port, tc.service)
			continue
		}
		if got != tc.service {
			t.Errorf("PortServices[%d] = %q, want %q", tc.port, got, tc.service)
		}
	}
}

func TestCommonPorts_ContainsExpected(t *testing.T) {
	expected := []int{21, 22, 23, 25, 53, 80, 443, 3306, 6379, 8080, 8443}
	portSet := make(map[int]bool)
	for _, p := range CommonPorts {
		portSet[p] = true
	}
	for _, p := range expected {
		if !portSet[p] {
			t.Errorf("CommonPorts missing expected port %d", p)
		}
	}
}

func TestCommonPorts_Sorted(t *testing.T) {
	if len(CommonPorts) == 0 {
		t.Fatal("CommonPorts is empty")
	}
	isSorted := sort.SliceIsSorted(CommonPorts, func(i, j int) bool {
		return CommonPorts[i] < CommonPorts[j]
	})
	if !isSorted {
		t.Error("CommonPorts is not sorted in ascending order")
	}
}

func TestCommonPorts_NoDuplicates(t *testing.T) {
	seen := make(map[int]bool)
	for _, p := range CommonPorts {
		if seen[p] {
			t.Errorf("Duplicate port found: %d", p)
		}
		seen[p] = true
	}
}

func TestResolveHost_Localhost(t *testing.T) {
	ip, err := ResolveHost("localhost")
	if err != nil {
		t.Fatalf("ResolveHost(\"localhost\") error: %v", err)
	}
	if ip == "" {
		t.Fatal("ResolveHost returned empty IP")
	}
	if net.ParseIP(ip) == nil {
		t.Errorf("ResolveHost returned invalid IP: %q", ip)
	}
}

func TestResolveHost_Loopback(t *testing.T) {
	ip, err := ResolveHost("127.0.0.1")
	if err != nil {
		t.Fatalf("ResolveHost(\"127.0.0.1\") error: %v", err)
	}
	if ip != "127.0.0.1" {
		t.Errorf("ResolveHost(\"127.0.0.1\") = %q, want \"127.0.0.1\"", ip)
	}
}

func TestScanPorts_WithLocalListener(t *testing.T) {
	candidates := []int{10000, 10050, 10080, 11211, 61616}
	var listener net.Listener
	var port int
	for _, p := range candidates {
		var err error
		listener, err = net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err == nil {
			port = p
			break
		}
	}
	if listener == nil {
		t.Skip("no candidate port available to bind")
	}
	defer listener.Close()

	go func() {
		conn, _ := listener.Accept()
		if conn != nil {
			conn.Close()
		}
	}()

	cfg := &core.Config{
		PortRange: "common",
		Timeout:   1,
		Threads:   5,
		DeepScan:  true,
	}

	results, err := ScanPorts("127.0.0.1", cfg)
	if err != nil {
		t.Fatalf("ScanPorts error: %v", err)
	}

	found := false
	for _, r := range results {
		if r.Port == port {
			found = true
			if r.State != "open" {
				t.Errorf("Port %d state = %q, want \"open\"", port, r.State)
			}
			break
		}
	}
	if !found {
		t.Errorf("ScanPorts did not find open port %d", port)
	}
}

func TestPortResult_JSONMarshal(t *testing.T) {
	pr := PortResult{Port: 80, Service: "HTTP", State: "open"}
	jsonBytes, err := json.Marshal(pr)
	if err != nil {
		t.Fatalf("json.Marshal error: %v", err)
	}
	expected := `{"port":80,"service":"HTTP","state":"open"}`
	if string(jsonBytes) != expected {
		t.Errorf("JSON = %s, want %s", string(jsonBytes), expected)
	}
}
