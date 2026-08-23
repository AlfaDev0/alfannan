package scanner

import (
	"crypto/tls"
	"math/rand"
	"net/http"
	"net/http/cookiejar"
	"time"
)

var rng = rand.New(rand.NewSource(time.Now().UnixNano()))

var userAgents = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15",
	"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:120.0) Gecko/20100101 Firefox/120.0",
	"Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/119.0",
}

func timeoutDuration(sec int) time.Duration {
	return time.Duration(sec) * time.Second
}

// NewStealthClient creates an HTTP client optimized for stealth scanning:
// - Random TLS fingerprinting
// - Cookie jar for session handling
// - Configurable timeout and redirect policy
// - Randomized User-Agent per default
func NewStealthClient(timeout int, followRedirects bool) *http.Client {
	jar, _ := cookiejar.New(nil)

	// Cipher suites that look like a modern browser
	cipherSuites := []uint16{
		tls.TLS_AES_128_GCM_SHA256,
		tls.TLS_AES_256_GCM_SHA384,
		tls.TLS_CHACHA20_POLY1305_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305,
		tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305,
		tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	}

	return &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		Jar:     jar,
		Transport: &http.Transport{
			MaxIdleConns:        30,
			MaxIdleConnsPerHost: 10,
			IdleConnTimeout:     90 * time.Second,
			DisableKeepAlives:   true,
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
				MinVersion:         tls.VersionTLS12,
				CipherSuites:       cipherSuites,
			},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if followRedirects {
				if len(via) >= 5 {
					return http.ErrUseLastResponse
				}
				req.Header.Set("User-Agent", userAgents[rng.Intn(len(userAgents))])
				return nil
			}
			return http.ErrUseLastResponse
		},
	}
}

// RandomUserAgent returns a random User-Agent string from the pool.
func RandomUserAgent() string {
	return userAgents[rng.Intn(len(userAgents))]
}

// SetStealthHeaders sets common browser-like headers on a request.
func SetStealthHeaders(req *http.Request) {
	req.Header.Set("User-Agent", RandomUserAgent())
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.5")
	req.Header.Set("Accept-Encoding", "gzip, deflate")
	req.Header.Set("DNT", "1")
	if req.Method == "GET" {
		req.Header.Set("Connection", "keep-alive")
	}
}
