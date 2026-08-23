package scanner

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

type JWTResult struct {
	URL      string `json:"url"`
	Token    string `json:"token,omitempty"`
	Header   map[string]interface{} `json:"header,omitempty"`
	Payload  map[string]interface{} `json:"payload,omitempty"`
	Alg      string `json:"alg"`
	NoVerify bool   `json:"no_verify"`
	Expired  bool   `json:"expired"`
	WeakAlg  bool   `json:"weak_alg"`
	Valid    bool   `json:"valid"`
}

var jwtRegex = regexp.MustCompile(`(?:(?:eyJ[a-zA-Z0-9_-]{10,}\.(?:[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}))|(?:eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}))`)

func decodeJWT(seg string) (map[string]interface{}, error) {
	switch len(seg) % 4 {
	case 2:
		seg += "=="
	case 3:
		seg += "="
	}

	decoded, err := base64.URLEncoding.DecodeString(seg)
	if err != nil {
		decoded, err = base64.StdEncoding.DecodeString(seg)
		if err != nil {
			return nil, err
		}
	}

	var result map[string]interface{}
	if err := json.Unmarshal(decoded, &result); err != nil {
		return nil, err
	}
	return result, nil
}

func ScanJWT(host string, timeout int) []JWTResult {
	var results []JWTResult
	urls := []string{
		fmt.Sprintf("https://%s/", host),
		fmt.Sprintf("https://%s/api/", host),
		fmt.Sprintf("https://%s/auth/", host),
		fmt.Sprintf("https://%s/login", host),
		fmt.Sprintf("https://%s/token", host),
	}

	client := &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 2 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	for _, url := range urls {
		req, _ := http.NewRequest("GET", url, nil)
		req.Header.Set("User-Agent", "Mozilla/5.0")

		resp, err := client.Do(req)
		if err != nil {
			continue
		}

		var tokens []string

		for _, c := range resp.Cookies() {
			if strings.EqualFold(c.Name, "jwt") ||
				strings.EqualFold(c.Name, "token") ||
				strings.EqualFold(c.Name, "access_token") ||
				strings.EqualFold(c.Name, "id_token") ||
				strings.EqualFold(c.Name, "session") {
				tokens = append(tokens, c.Value)
			}
		}

		authHeader := resp.Header.Get("Authorization")
		if strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
			tokens = append(tokens, strings.TrimSpace(authHeader[7:]))
		}

		body, _ := io.ReadAll(io.LimitReader(resp.Body, 100000))
		resp.Body.Close()

		bodyStr := string(body)
		matches := jwtRegex.FindAllString(bodyStr, -1)
		for _, m := range matches {
			parts := strings.Split(m, ".")
			if len(parts) >= 2 {
				tokens = append(tokens, m)
			}
		}

		for _, token := range tokens {
			result := JWTResult{URL: url, Token: token[:min(80, len(token))] + "..."}
			parts := strings.Split(token, ".")

			if len(parts) >= 2 {
				if header, err := decodeJWT(parts[0]); err == nil {
					result.Header = header
					if a, ok := header["alg"].(string); ok {
						result.Alg = a
						algUpper := strings.ToUpper(a)
						if algUpper == "NONE" || algUpper == "NON" {
							result.WeakAlg = true
							result.NoVerify = true
						}
					}
				}
				if payload, err := decodeJWT(parts[1]); err == nil {
					result.Payload = payload
					if exp, ok := payload["exp"].(float64); ok {
						if time.Now().Unix() > int64(exp) {
							result.Expired = true
						}
					}
				}
				result.Valid = true
			}

			if result.Alg == "" {
				result.Alg = "unknown"
			}
			results = append(results, result)
		}
	}

	return results
}
