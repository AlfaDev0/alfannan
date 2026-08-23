package core

import (
	"crypto/tls"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

var uaRng = rand.New(rand.NewSource(time.Now().UnixNano()))

var userAgents = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15",
	"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:120.0) Gecko/20100101 Firefox/120.0",
	"Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:109.0) Gecko/20100101 Firefox/119.0",
}

func RandomUserAgent() string {
	return userAgents[uaRng.Intn(len(userAgents))]
}

type HTTPClient struct {
	client  *http.Client
	timeout time.Duration
	tags    []string
}

func NewHTTPClient(timeoutSec int) *HTTPClient {
	dialer := &net.Dialer{
		Timeout:   time.Duration(timeoutSec) * time.Second,
		KeepAlive: 30 * time.Second,
	}

	transport := &http.Transport{
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		DisableCompression:    false,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: false,
		},
	}

	return &HTTPClient{
		client: &http.Client{
			Transport: transport,
			Timeout:   time.Duration(timeoutSec+10) * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 10 {
					return http.ErrUseLastResponse
				}
				if len(via) > 0 {
					for k, v := range via[0].Header {
						req.Header[k] = v
					}
				}
				return nil
			},
		},
		timeout: time.Duration(timeoutSec) * time.Second,
	}
}

func NewPooledClient(timeoutSec int, poolSize int) *HTTPClient {
	c := NewHTTPClient(timeoutSec)
	c.client.Transport.(*http.Transport).MaxIdleConns = poolSize
	c.client.Transport.(*http.Transport).MaxIdleConnsPerHost = poolSize
	return c
}

func (c *HTTPClient) WithTags(tags ...string) *HTTPClient {
	c.tags = tags
	return c
}

func (c *HTTPClient) Do(req *http.Request) (*http.Response, []byte, error) {
	if _, ok := req.Header["User-Agent"]; !ok {
		req.Header.Set("User-Agent", RandomUserAgent())
	}

	if CFG != nil && CFG.Proxy != "" {
		proxyURL, err := url.Parse(CFG.Proxy)
		if err == nil {
			transport, ok := c.client.Transport.(*http.Transport)
			if ok {
				transport.Proxy = http.ProxyURL(proxyURL)
			}
		}
	}

	if CFG != nil && CFG.Throttle != nil {
		CFG.Throttle.Sleep()
	}

	start := time.Now()
	resp, err := c.client.Do(req)
	duration := time.Since(start)

	statusCode := 0
	if resp != nil {
		statusCode = resp.StatusCode
	}

	if CFG != nil && CFG.Throttle != nil {
		CFG.Throttle.RecordRequest(duration, statusCode)
	}

	if err != nil {
		return nil, nil, err
	}

	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 10*1024*1024))
	if err != nil {
		return resp, nil, err
	}

	if AuditRecorder != nil {
		module := req.Header.Get("X-Audit-Module")
		req.Header.Del("X-Audit-Module")
		tags := c.tags
		if len(tags) == 0 {
			if t := req.Header.Get("X-Audit-Tags"); t != "" {
				tags = strings.Split(t, ",")
				req.Header.Del("X-Audit-Tags")
			}
		}
		AuditRecorder(req.Method, req.URL.String(), module, req, resp, string(body), duration, tags...)
	}

	return resp, body, nil
}

func (c *HTTPClient) Get(url string) (*http.Response, []byte, error) {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, nil, err
	}
	return c.Do(req)
}

func (c *HTTPClient) Post(url, contentType string, body io.Reader) (*http.Response, []byte, error) {
	req, err := http.NewRequest("POST", url, body)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", contentType)
	return c.Do(req)
}

func (c *HTTPClient) Request(method, url string, body io.Reader, headers map[string]string) (*http.Response, []byte, error) {
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		return nil, nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	return c.Do(req)
}

var DefaultClient = NewHTTPClient(10)

var AuditRecorder func(method, url, module string, req *http.Request, resp *http.Response, body string, duration time.Duration, tags ...string)
