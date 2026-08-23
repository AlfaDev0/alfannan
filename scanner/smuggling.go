package scanner

import (
	"fmt"
	"net"
	"strings"
	"time"
)

type SmugglingResult struct {
	URL       string `json:"url"`
	Type      string `json:"type"`
	Detected  bool   `json:"detected"`
	Evidence  string `json:"evidence,omitempty"`
	Vulnerable bool  `json:"vulnerable"`
}

type smugTest struct {
	name   string
	clBody string
	teBody string
	cl     string
	te     string
}

var smugTests = []smugTest{
	{
		name:   "CL.TE",
		clBody: "GET /nothing HTTP/1.1\r\nHost: %s\r\n\r\n",
		teBody: "GET /404 HTTP/1.1\r\nHost: %s\r\n\r\n",
		cl:     "13",
		te:     "chunked",
	},
	{
		name:   "TE.CL",
		clBody: "GET /nothing HTTP/1.1\r\nHost: %s\r\n\r\n",
		teBody: "",
		cl:     "5",
		te:     "chunked",
	},
	{
		name:   "TE.TE",
		clBody: "",
		teBody: "",
		cl:     "",
		te:     "chunked",
	},
}

func DetectSmuggling(target string, timeout int) []SmugglingResult {
	var results []SmugglingResult

	host := strings.TrimPrefix(strings.TrimPrefix(target, "https://"), "http://")
	host = strings.Split(host, "/")[0]

	conn, err := (&net.Dialer{Timeout: time.Duration(timeout) * time.Second}).Dial("tcp", host+":443")
	if err != nil {
		conn, err = (&net.Dialer{Timeout: time.Duration(timeout) * time.Second}).Dial("tcp", host+":80")
		if err != nil {
			return results
		}
	}
	defer conn.Close()

	tests := []struct {
		name string
		req  string
	}{
		{
			name: "CL.TE",
			req: fmt.Sprintf("POST / HTTP/1.1\r\nHost: %s\r\nContent-Length: 13\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /404 HTTP/1.1\r\nHost: %s\r\n\r\n", host, host),
		},
		{
			name: "TE.CL",
			req: fmt.Sprintf("POST / HTTP/1.1\r\nHost: %s\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", host),
		},
		{
			name: "TE.TE",
			req: fmt.Sprintf("POST / HTTP/1.1\r\nHost: %s\r\nTransfer-Encoding: chunked\r\nTransfer-encoding: x\r\n\r\n0\r\n\r\n", host),
		},
	}

	for _, test := range tests {
		conn.SetDeadline(time.Now().Add(time.Duration(timeout) * time.Second))

		_, err := conn.Write([]byte(test.req))
		if err != nil {
			continue
		}

		buf := make([]byte, 2048)
		n, err := conn.Read(buf)
		if err != nil {
			continue
		}
		resp := string(buf[:n])

		detected := false
		evidence := ""

		if strings.Contains(resp, "404") || strings.Contains(resp, "Not Found") {
			if test.name == "CL.TE" && test.req != "" {
				detected = true
				evidence = fmt.Sprintf("CL.TE smuggling: second request got 404 (first was consumed by chunked parser)")
			}
		}

		if strings.Contains(resp, "400") || strings.Contains(resp, "Bad Request") {
			if test.name != "TE.TE" {
				continue
			}
		}

		if test.name == "TE.CL" {
			if len(resp) > 0 && !strings.Contains(resp, "400") {
				detected = true
				evidence = "TE.CL: server processed chunked encoding (CL ignored)"
			}
		}

		if test.name == "TE.TE" {
			if !strings.Contains(resp, "400") && !strings.Contains(resp, "Unrecognized") {
				detected = true
				evidence = "TE.TE: server accepted obfuscated Transfer-Encoding header"
			}
		}

		if detected {
			results = append(results, SmugglingResult{
				URL:       target,
				Type:      test.name,
				Detected:  true,
				Evidence:  evidence,
				Vulnerable: true,
			})
		}
	}

	return results
}
