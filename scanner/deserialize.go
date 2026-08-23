package scanner

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"
)

type DeserializeResult struct {
	URL      string `json:"url"`
	Type     string `json:"type"`
	Param    string `json:"param"`
	Payload  string `json:"payload"`
	Detected bool   `json:"detected"`
	Evidence string `json:"evidence,omitempty"`
}

var deserializeParams = []string{
	"data", "serialized", "session", "token", "auth", "state",
	"cookie", "config", "settings", "prefs", "preferences",
	"user", "profile", "object", "blob",
}

var javaSerializedPrefix = []byte{0xac, 0xed, 0x00, 0x05}

var deserializePatterns = []struct {
	name    string
	pattern *regexp.Regexp
}{
	{"PHP", regexp.MustCompile(`O:\d+:"\w+":\d+:\{`)},
	{"PHP", regexp.MustCompile(`a:\d+:\{.*\}`)},
	{"Ruby", regexp.MustCompile(`\x04\x08o` + ":" + `\s*:\s*\w+`)},
	{"Java", regexp.MustCompile(`\xac\xed\x00\x05`)},
	{"Python Pickle", regexp.MustCompile(`\(dp\d+\n\w+\.`)},
	{"Python Pickle", regexp.MustCompile(`g\x80\x04`)},
	{"JSON", regexp.MustCompile(`{"\$\$type":`)},
	{"NodeJS", regexp.MustCompile(`__proto__|constructor\.prototype`)},
}

func DetectInsecureDeserialization(target string, timeout int) []DeserializeResult {
	var results []DeserializeResult
	client := &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	initReq, _ := http.NewRequest("GET", target, nil)
	initReq.Header.Set("User-Agent", "Mozilla/5.0")
	initResp, err := client.Do(initReq)
	if err != nil {
		return results
	}
	initBody := make([]byte, 8192)
	n, _ := initResp.Body.Read(initBody)
	initResp.Body.Close()
	initStr := string(initBody[:n])

	initCookies := initResp.Cookies()

	for _, param := range deserializeParams {
		testURL := fmt.Sprintf("%s?%s=%s", target, param, base64.StdEncoding.EncodeToString(javaSerializedPrefix))
		req, _ := http.NewRequest("GET", testURL, nil)
		req.Header.Set("User-Agent", "Mozilla/5.0")
		for _, c := range initCookies {
			req.AddCookie(c)
		}

		resp, err := client.Do(req)
		if err != nil {
			continue
		}

		body := make([]byte, 8192)
		n, _ := resp.Body.Read(body)
		resp.Body.Close()
		bodyStr := string(body[:n])

		combined := initStr + "\n" + bodyStr

		for _, dp := range deserializePatterns {
			if dp.pattern.MatchString(combined) {
				results = append(results, DeserializeResult{
					URL:      target,
					Type:     dp.name,
					Param:    param,
					Payload:  fmt.Sprintf("%s=%s", param, base64.StdEncoding.EncodeToString(javaSerializedPrefix)),
					Detected: true,
					Evidence: fmt.Sprintf("%s serialization pattern detected in %s parameter", dp.name, param),
				})
				break
			}
		}

		errorPatterns := []string{
			"java.io.", "java.lang.", "ClassNotFoundException",
			"StreamCorruptedException", "unable to deserialize",
			"deserialization", "SerializationException",
			"InvalidClassException", "WriteAbortedException",
			"PHP Fatal error", "unserialize",
		}
		for _, errPat := range errorPatterns {
			if strings.Contains(strings.ToLower(bodyStr), strings.ToLower(errPat)) {
				results = append(results, DeserializeResult{
					URL:      target,
					Type:     "error_based",
					Param:    param,
					Payload:  fmt.Sprintf("%s=%s", param, base64.StdEncoding.EncodeToString(javaSerializedPrefix)),
					Detected: true,
					Evidence: fmt.Sprintf("Deserialization error message: %s", errPat),
				})
				break
			}
		}

		if resp.ContentLength > 0 && initResp.ContentLength > 0 {
			if resp.ContentLength > initResp.ContentLength*3 {
				results = append(results, DeserializeResult{
					URL:      target,
					Type:     "potential",
					Param:    param,
					Payload:  fmt.Sprintf("%s=%s", param, base64.StdEncoding.EncodeToString(javaSerializedPrefix)),
					Detected: true,
					Evidence: fmt.Sprintf("Anomalous response size (len: %d vs baseline %d)", resp.ContentLength, initResp.ContentLength),
				})
			}
		}
	}

	return results
}
