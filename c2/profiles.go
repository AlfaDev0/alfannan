package c2

import (
	"crypto/tls"

	"math/rand"
	"time"

	"alfannan/core"
)

type C2Profile struct {
	Name         string            `json:"name"`
	HTTPHeaders  map[string]string `json:"http_headers"`
	UserAgent    string            `json:"user_agent"`
	JA3Signature string            `json:"ja3_signature"`
	SleepJitter  JitterConfig      `json:"sleep_jitter"`
	URIPaths     []string          `json:"uri_paths"`
	TLSOpts      TLSOptions        `json:"tls_options"`
}

type JitterConfig struct {
	MinSleep int `json:"min_sleep"`
	MaxSleep int `json:"max_sleep"`
	JitterPct int `json:"jitter_pct"`
}

type TLSOptions struct {
	Ciphers       []uint16 `json:"ciphers"`
	MinVersion    uint16   `json:"min_version"`
	MaxVersion    uint16   `json:"max_version"`
	CurveID       uint16   `json:"curve_id"`
	SessTicket    bool     `json:"session_ticket"`
	Renegotiation bool     `json:"renegotiation"`
}

func DefaultProfile() *C2Profile {
	return &C2Profile{
		Name: "default",
		HTTPHeaders: map[string]string{
			"Accept":          "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
			"Accept-Language": "en-US,en;q=0.5",
			"Cache-Control":   "no-cache",
		},
		UserAgent:    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
		JA3Signature: "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,0-23-65281-10-11-35-16-5-13-18-51-45-43-27-21,29-23-24,0",
		SleepJitter: JitterConfig{
			MinSleep: 5000,
			MaxSleep: 15000,
			JitterPct: 30,
		},
		URIPaths: []string{
			"/index.php", "/api/v1/status", "/wp-admin/admin-ajax.php",
			"/js/analytics.js", "/css/style.css", "/.well-known/",
			"/robots.txt", "/sitemap.xml", "/favicon.ico",
		},
		TLSOpts: TLSOptions{
			Ciphers:    []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384},
			MinVersion: tls.VersionTLS12,
			CurveID:    23,
		},
	}
}

func ChromeProfile() *C2Profile {
	return &C2Profile{
		Name: "chrome",
		HTTPHeaders: map[string]string{
			"Accept":          "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8",
			"Accept-Language": "en-US,en;q=0.9",
			"Sec-Fetch-Dest":  "document",
			"Sec-Fetch-Mode":  "navigate",
			"Sec-Fetch-Site":  "none",
		},
		UserAgent:    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
		JA3Signature: "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,0-23-65281-10-11-35-16-5-13-18-51-45-43-27-21,29-23-24,0",
		SleepJitter: JitterConfig{
			MinSleep: 30000,
			MaxSleep: 60000,
			JitterPct: 50,
		},
		URIPaths: []string{
			"/search", "/api/search", "/graphql", "/api/v2/users",
			"/assets/js/main.js", "/assets/css/app.css",
		},
		TLSOpts: TLSOptions{
			Ciphers:    []uint16{tls.TLS_AES_128_GCM_SHA256, tls.TLS_AES_256_GCM_SHA384},
			MinVersion: tls.VersionTLS12,
			CurveID:    23,
		},
	}
}

func EdgeProfile() *C2Profile {
	return &C2Profile{
		Name: "edge",
		HTTPHeaders: map[string]string{
			"Accept":          "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
			"Accept-Language": "en-US,en;q=0.7",
			"Sec-Fetch-Dest":  "document",
			"Sec-Fetch-Mode":  "navigate",
		},
		UserAgent:    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0",
		JA3Signature: "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,0-23-65281-10-11-35-16-5-13-18-51-45-43-27-21,29-23-24,0",
		SleepJitter: JitterConfig{
			MinSleep: 45000,
			MaxSleep: 90000,
			JitterPct: 20,
		},
		URIPaths: []string{
			"/search?q=", "/api/v1.0/", "/static/js/bundle.js",
		},
	}
}

func FirefoxProfile() *C2Profile {
	return &C2Profile{
		Name: "firefox",
		HTTPHeaders: map[string]string{
			"Accept":          "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8",
			"Accept-Language": "en-US,en;q=0.5",
			"Upgrade-Insecure-Requests": "1",
		},
		UserAgent:    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:120.0) Gecko/20100101 Firefox/120.0",
		JA3Signature: "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,0-23-65281-10-11-35-16-5-13-18-51-45-43-27-21,29-23-24,0",
		SleepJitter: JitterConfig{
			MinSleep: 60000,
			MaxSleep: 120000,
			JitterPct: 40,
		},
		URIPaths: []string{
			"/index.html", "/content/", "/api/rest/",
		},
	}
}

func RandomProfile() *C2Profile {
	profiles := []func() *C2Profile{
		DefaultProfile,
		ChromeProfile,
		EdgeProfile,
		FirefoxProfile,
	}

	idx := rand.Intn(len(profiles))
	return profiles[idx]()
}

func ApplyProfile(cfg *core.C2Config, profile *C2Profile) {
	if profile.UserAgent != "" {
		cfg.UserAgent = profile.UserAgent
	}
	if profile.JA3Signature != "" {
		cfg.JA3Signature = profile.JA3Signature
	}
	cfg.JitterMin = profile.SleepJitter.MinSleep
	cfg.JitterMax = profile.SleepJitter.MaxSleep
}

func CalculateJitterSleep(baseSleep int, jitterPct int) time.Duration {
	jitter := baseSleep * jitterPct / 100
	if jitter <= 0 {
		jitter = 1000
	}

	offset := rand.Intn(jitter*2) - jitter
	totalSleep := baseSleep + offset
	if totalSleep < 1000 {
		totalSleep = 1000
	}

	return time.Duration(totalSleep) * time.Millisecond
}

type C2Profiles struct {
	profiles map[string]*C2Profile
}

func NewC2Profiles() *C2Profiles {
	p := &C2Profiles{
		profiles: make(map[string]*C2Profile),
	}
	p.Register("default", DefaultProfile())
	p.Register("chrome", ChromeProfile())
	p.Register("edge", EdgeProfile())
	p.Register("firefox", FirefoxProfile())
	return p
}

func (p *C2Profiles) Register(name string, profile *C2Profile) {
	p.profiles[name] = profile
}

func (p *C2Profiles) Get(name string) *C2Profile {
	return p.profiles[name]
}

func (p *C2Profiles) List() []string {
	var names []string
	for name := range p.profiles {
		names = append(names, name)
	}
	return names
}


