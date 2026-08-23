package scanner

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

type GRPCResult struct {
	Endpoint string `json:"endpoint"`
	Service  string `json:"service,omitempty"`
	Method   string `json:"method,omitempty"`
	Issue    string `json:"issue"`
	Severity string `json:"severity"`
	Detail   string `json:"detail"`
	Detected bool   `json:"detected"`
}

type GRPCResults struct {
	Results       []GRPCResult `json:"results"`
	ServicesFound []string     `json:"services_found"`
	Summary       struct {
		TotalVulns int    `json:"total_vulns"`
		RiskScore  int    `json:"risk_score"`
		RiskLevel  string `json:"risk_level"`
	} `json:"summary"`
}

func DetectGRPC(target string) *GRPCResults {
	var results []GRPCResult
	var services []string

	services = append(services, detectGRPCReflection(target, &results)...)
	services = append(services, detectGRPCWeb(target, &results)...)
	detectGRPCAuthBypass(target, &results)
	detectGRPCMalformedRequests(target, &results)
	detectGRPCTLS(target, &results)

	riskScore := 0
	for _, r := range results {
		if !r.Detected {
			continue
		}
		switch r.Severity {
		case "critical":
			riskScore += 30
		case "high":
			riskScore += 18
		case "medium":
			riskScore += 10
		case "low":
			riskScore += 4
		}
	}

	riskLevel := "low"
	if riskScore >= 40 {
		riskLevel = "critical"
	} else if riskScore >= 20 {
		riskLevel = "high"
	} else if riskScore >= 8 {
		riskLevel = "medium"
	}

	return &GRPCResults{
		Results:       results,
		ServicesFound: services,
		Summary: struct {
			TotalVulns int    `json:"total_vulns"`
			RiskScore  int    `json:"risk_score"`
			RiskLevel  string `json:"risk_level"`
		}{
			TotalVulns: len(results),
			RiskScore:  riskScore,
			RiskLevel:  riskLevel,
		},
	}
}

func detectGRPCReflection(target string, results *[]GRPCResult) []string {
	var services []string
	client := &http.Client{Timeout: 10 * time.Second}

	reflectionEndpoints := []string{
		"/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo",
		"/grpc.reflection.v1.ServerReflection/ServerReflectionInfo",
	}

	listServiceReq := buildGRPCReflectionRequest("list_services")

	for _, ep := range reflectionEndpoints {
		u := target + ep
		req, err := http.NewRequest("POST", u, bytes.NewReader(listServiceReq))
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/grpc")
		req.Header.Set("TE", "trailers")

		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		resp.Body.Close()

		if resp.StatusCode == 200 && len(body) > 5 {
			detectedServices := parseGRPCReflectionResponse(body)
			services = append(services, detectedServices...)
			severity := "high"
			if len(detectedServices) > 5 {
				severity = "critical"
			}
			*results = append(*results, GRPCResult{
				Endpoint: u,
				Issue:    "gRPC Reflection Enabled",
				Severity: severity,
				Detail:   fmt.Sprintf("gRPC reflection exposes %d services: %s", len(detectedServices), strings.Join(detectedServices, ", ")),
				Detected: true,
			})
		} else if resp.StatusCode == 200 {
			*results = append(*results, GRPCResult{
				Endpoint: u,
				Issue:    "gRPC Reflection Available",
				Severity: "medium",
				Detail:   "gRPC reflection endpoint responds but no services parsed",
				Detected: true,
			})
		}
	}

	return services
}

func detectGRPCWeb(target string, results *[]GRPCResult) []string {
	var services []string
	client := &http.Client{Timeout: 10 * time.Second}

	grpcWebPaths := []string{
		"/grpc-web",
		"/grpcweb",
		"/api/grpc",
		"/v1/grpc",
	}

	for _, path := range grpcWebPaths {
		u := target + path

		req, err := http.NewRequest("OPTIONS", u, nil)
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/grpc-web")
		req.Header.Set("Access-Control-Request-Method", "POST")
		req.Header.Set("Origin", "https://evil.com")

		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		resp.Body.Close()

		ac := resp.Header.Get("Access-Control-Allow-Origin")
		if ac == "*" || strings.Contains(ac, "evil") {
			*results = append(*results, GRPCResult{
				Endpoint: u,
				Issue:    "gRPC-Web CORS Misconfiguration",
				Severity: "high",
				Detail:   fmt.Sprintf("gRPC-Web allows arbitrary origins: %s", ac),
				Detected: true,
			})
			services = append(services, fmt.Sprintf("grpc-web at %s", path))
		}
		if resp.StatusCode == 200 || resp.StatusCode == 404 {
			if strings.Contains(string(body), "grpc") || strings.Contains(string(body), "Grpc") || strings.Contains(string(body), "GRPC") {
				*results = append(*results, GRPCResult{
					Endpoint: u,
					Issue:    "gRPC-Web Endpoint Detected",
					Severity: "low",
					Detail:   fmt.Sprintf("Potential gRPC-Web endpoint at %s", path),
					Detected: true,
				})
				services = append(services, fmt.Sprintf("grpc-web at %s", path))
			}
		}

		req2, _ := http.NewRequest("OPTIONS", u, nil)
		req2.Header.Set("Content-Type", "application/grpc-web")
		req2.Header.Set("Access-Control-Request-Method", "POST")
		req2.Header.Set("Origin", "null")
		resp2, _ := client.Do(req2)
		if resp2 != nil {
			resp2.Body.Close()
			ac2 := resp2.Header.Get("Access-Control-Allow-Origin")
			if ac2 == "null" || ac2 == "*" {
				*results = append(*results, GRPCResult{
					Endpoint: u,
					Issue:    "gRPC-Web Null Origin Allowed",
					Severity: "medium",
					Detail:   "gRPC-Web allows null origin via CORS",
					Detected: true,
				})
			}
		}
	}

	return services
}

func detectGRPCAuthBypass(target string, results *[]GRPCResult) {
	client := &http.Client{Timeout: 10 * time.Second}

	bypassPaths := []string{
		"/grpc.health.v1.Health/Check",
		"/grpc.health.v1alpha.Health/Check",
	}

	for _, path := range bypassPaths {
		u := target + path
		payload := buildGRPCHealthCheckRequest()

		req, err := http.NewRequest("POST", u, bytes.NewReader(payload))
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/grpc")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if resp.StatusCode == 200 && len(body) > 0 {
			*results = append(*results, GRPCResult{
				Endpoint: u,
				Issue:    "gRPC Health Check Unauthenticated",
				Severity: "medium",
				Detail:   "gRPC health check endpoint accessible without authentication",
				Detected: true,
			})
		}
	}

	noAuthPaths := []string{
		"/google.bytestream.ByteStream/Read",
		"/google.iam.v1.IAMPolicy/GetIamPolicy",
		"/google.cloud.secretmanager.v1.SecretManagerService/AccessSecretVersion",
	}

	for _, path := range noAuthPaths {
		u := target + path
		req, _ := http.NewRequest("POST", u, bytes.NewReader([]byte{0, 0, 0, 0, 0}))
		req.Header.Set("Content-Type", "application/grpc")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		resp.Body.Close()
		if resp.StatusCode == 200 {
			*results = append(*results, GRPCResult{
				Endpoint: u,
				Issue:    "Potential gRPC Auth Bypass",
				Severity: "critical",
				Detail:   fmt.Sprintf("gRPC method %s returned 200 without authentication", path),
				Detected: true,
			})
		}
	}

	for _, path := range []string{"/", "/api", "/v1", "/v2"} {
		u := target + path
		req, _ := http.NewRequest("POST", u, bytes.NewReader([]byte{0, 0, 0, 0, 1}))
		req.Header.Set("Content-Type", "application/grpc")
		req.Header.Set("Authorization", "invalid-token-0000000000000000")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		resp.Body.Close()

		if resp.StatusCode != 401 && resp.StatusCode != 403 {
			*results = append(*results, GRPCResult{
				Endpoint: u,
				Issue:    "gRPC Improper Auth Handling",
				Severity: "high",
				Detail:   fmt.Sprintf("Invalid auth token accepted at %s (status: %d)", path, resp.StatusCode),
				Detected: true,
			})
		}
	}
}

func detectGRPCMalformedRequests(target string, results *[]GRPCResult) {
	client := &http.Client{Timeout: 10 * time.Second}

	malformedTests := []struct {
		name    string
		payload []byte
	}{
		{"Decompression bomb", buildGRPCDecompressionBomb()},
		{"Negative length prefix", buildGRPCNegativeLength()},
		{"Extremely large length", buildGRPCOverflowLength()},
		{"Invalid flags", buildGRPCInvalidFlags()},
		{"Trailing data", buildGRPCTrailingGarbage()},
	}

	for _, test := range malformedTests {
		u := target + "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo"
		req, err := http.NewRequest("POST", u, bytes.NewReader(test.payload))
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/grpc")
		req.Header.Set("Content-Encoding", "gzip")

		start := time.Now()
		resp, err := client.Do(req)
		duration := time.Since(start)

		if err != nil {
			if strings.Contains(err.Error(), "timeout") || strings.Contains(err.Error(), "refused") {
				*results = append(*results, GRPCResult{
					Endpoint: u,
					Issue:    fmt.Sprintf("gRPC %s - Service Disruption", test.name),
					Severity: "critical",
					Detail:   fmt.Sprintf("Malformed gRPC request caused connection error: %v", err),
					Detected: true,
				})
			}
			continue
		}
		resp.Body.Close()

		if duration > 5*time.Second {
			*results = append(*results, GRPCResult{
				Endpoint: u,
				Issue:    fmt.Sprintf("gRPC %s - Potential CPU Exhaustion", test.name),
				Severity: "high",
				Detail:   fmt.Sprintf("Request took %v to process", duration.Round(time.Millisecond)),
				Detected: true,
			})
		}
	}

	bombSizeTests := []int{65536, 262144, 1048576}
	for _, size := range bombSizeTests {
		u := target + "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo"
		payload := make([]byte, size)
		binary.BigEndian.PutUint32(payload[1:5], uint32(size-5))
		payload[0] = 0

		req, _ := http.NewRequest("POST", u, bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/grpc")

		resp, err := client.Do(req)
		if err != nil {
			if strings.Contains(err.Error(), "refused") || strings.Contains(err.Error(), "timeout") {
				*results = append(*results, GRPCResult{
					Endpoint: u,
					Issue:    fmt.Sprintf("gRPC Message Size DoS (%d bytes)", size),
					Severity: "high",
					Detail:   fmt.Sprintf("Large gRPC message (%d bytes) caused DoS", size),
					Detected: true,
				})
			}
			continue
		}
		resp.Body.Close()
	}
}

func detectGRPCTLS(target string, results *[]GRPCResult) {
	tlsTarget := strings.Replace(target, "http://", "https://", 1)

	client := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	grpcPaths := []string{
		"/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo",
		"/",
		"/api",
	}

	for _, path := range grpcPaths {
		u := tlsTarget + path
		req, _ := http.NewRequest("POST", u, bytes.NewReader([]byte{0, 0, 0, 0, 0}))
		req.Header.Set("Content-Type", "application/grpc")

		resp, err := client.Do(req)
		if err != nil {
			if strings.Contains(err.Error(), "certificate") || strings.Contains(err.Error(), "handshake") {
				*results = append(*results, GRPCResult{
					Endpoint: u,
					Issue:    "gRPC TLS Certificate Issue",
					Severity: "medium",
					Detail:   fmt.Sprintf("TLS certificate problem: %v", err),
					Detected: true,
				})
			}
			continue
		}
		resp.Body.Close()

		if resp.StatusCode == 200 || resp.StatusCode == 404 {
			*results = append(*results, GRPCResult{
				Endpoint: u,
				Issue:    "gRPC Available Over TLS",
				Severity: "low",
				Detail:   fmt.Sprintf("gRPC endpoint accessible via HTTPS at %s", path),
				Detected: true,
			})
		}
	}
}

func buildGRPCReflectionRequest(reqType string) []byte {
	var buf bytes.Buffer

	buf.Write([]byte{0, 0, 0, 0, 0})

	grpcPayload := []byte(reqType)
	msgLen := len(grpcPayload) + 2
	header := make([]byte, 5)
	header[0] = 0
	binary.BigEndian.PutUint32(header[1:], uint32(msgLen))
	buf.Write(header)

	buf.Write([]byte{0x0a})
	protoLen := byte(len(reqType))
	buf.Write([]byte{protoLen})
	buf.Write(grpcPayload)

	return buf.Bytes()
}

func buildGRPCHealthCheckRequest() []byte {
	return []byte{
		0x00, 0x00, 0x00, 0x00, 0x00,
	}
}

func buildGRPCDecompressionBomb() []byte {
	var buf bytes.Buffer

	nestedPayload := bytes.Repeat([]byte{0x61}, 65536)
	for i := 0; i < 10; i++ {
		header := make([]byte, 5)
		header[0] = 0
		binary.BigEndian.PutUint32(header[1:], uint32(len(nestedPayload)))
		buf.Write(header)
		buf.Write(nestedPayload)
	}

	return buf.Bytes()
}

func buildGRPCNegativeLength() []byte {
	payload := make([]byte, 5)
	payload[0] = 0
	binary.BigEndian.PutUint32(payload[1:], 0xFFFFFFFF)
	return payload
}

func buildGRPCOverflowLength() []byte {
	payload := make([]byte, 5)
	payload[0] = 0
	binary.BigEndian.PutUint32(payload[1:], 0x7FFFFFFF)
	return payload
}

func buildGRPCInvalidFlags() []byte {
	payload := make([]byte, 5)
	payload[0] = 0x1F
	binary.BigEndian.PutUint32(payload[1:], 0x00000000)
	return payload
}

func buildGRPCTrailingGarbage() []byte {
	var buf bytes.Buffer
	payload := []byte{0, 0, 0, 0, 5, 0x0a, 0x03, 0x66, 0x6f, 0x6f}
	buf.Write(payload)
	buf.Write(bytes.Repeat([]byte{0x41}, 4096))
	return buf.Bytes()
}

func parseGRPCReflectionResponse(data []byte) []string {
	var services []string
	if len(data) < 5 {
		return services
	}

	text := string(data)
	lines := strings.Split(text, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "name: \"") {
			svc := strings.TrimPrefix(line, "name: \"")
			svc = strings.TrimSuffix(svc, "\"")
			if svc != "" && !strings.Contains(svc, "grpc.reflection") {
				services = append(services, svc)
			}
		}
	}

	if len(services) == 0 {
		fields := strings.Fields(text)
		for _, f := range fields {
			f = strings.Trim(f, "\"")
			if strings.Contains(f, ".") && !strings.Contains(f, " ") && len(f) > 5 {
				services = append(services, f)
			}
		}
	}

	return services
}
