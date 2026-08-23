package scanner

import (
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"alfannan/core"
	"github.com/schollz/progressbar/v3"
)

type DirResult struct {
	URL    string `json:"url"`
	Status int    `json:"status"`
	Size   int    `json:"size,omitempty"`
	Title  string `json:"title,omitempty"`
}

var dirWordlist = []string{
	"/admin", "/login", "/wp-admin", "/administrator", "/backup",
	"/api", "/v1", "/v2", "/api/v1", "/api/v2", "/graphql",
	"/swagger", "/swagger-ui", "/swagger-ui.html", "/swagger.json",
	"/swagger.yaml", "/api-docs", "/openapi.json", "/docs",
	"/config", "/configuration", "/config.php", "/config.json",
	"/db", "/database", "/sql", "/mysql", "/phpmyadmin", "/pma",
	"/adminer", "/wp-login", "/wp-config", "/wp-config.php",
	"/.env", "/env", "/.git", "/.git/config", "/.svn",
	"/.htaccess", "/.htpasswd", "/htaccess", "/htpasswd",
	"/server-status", "/server-info", "/status", "/health",
	"/healthz", "/readyz", "/metrics", "/prometheus",
	"/debug", "/tracing", "/pprof", "/actuator", "/actuator/health",
	"/actuator/info", "/actuator/env", "/hystrix",
	"/console", "/manager", "/manager/html", "/host-manager",
	"/web-console", "/jmx-console", "/admin-console",
	"/cpanel", "/whm", "/webmail", "/roundcube", "/mail",
	"/owa", "/exchange", "/autodiscover", "/ecp",
	"/vpn", "/remote", "/connect", "/rdweb", "/citrix",
	"/uploads", "/upload", "/download", "/files", "/file",
	"/assets", "/static", "/public", "/dist", "/build",
	"/js", "/css", "/images", "/img", "/fonts", "/media",
	"/src", "/app", "/node_modules", "/vendor",
	"/robots.txt", "/sitemap.xml", "/sitemap", "/crossdomain.xml",
	"/index.php", "/index.html", "/index.jsp", "/default.aspx",
	"/test", "/dev", "/beta", "/alpha", "/staging", "/stage",
	"/demo", "/sandbox", "/temp", "/tmp", "/new", "/old",
	"/.aws", "/.azure", "/.gcp", "/credentials",
	"/.ssh", "/id_rsa", "/authorized_keys",
	"/webdav", "/dav", "/exchange", "/caldav",
	"/soap", "/wsdl", "/xmlrpc", "/xmlrpc.php",
	"/rpc", "/rest", "/api/rest", "/api/graphql",
	"/oauth", "/oauth2", "/token", "/auth", "/authorize",
	"/callback", "/redirect", "/return", "/cancel",
	"/payment", "/pay", "/checkout", "/cart", "/orders",
	"/transaction", "/transfer", "/wire", "/swift", "/iban",
	"/statement", "/balance", "/account", "/profile",
	"/user", "/users", "/customer", "/customers",
	"/search", "/query", "/q", "/s",
	"/report", "/reports", "/export", "/import",
	"/setup", "/install", "/install.php", "/upgrade",
	"/reset", "/forgot", "/recover", "/register", "/signup",
	"/logout", "/signout", "/exit",
}

func DirFuzz(host string, wordlist []string, threads, timeout int) []DirResult {
	if wordlist == nil {
		if core.CFG.WordlistPath != "" {
			custom, err := LoadWordlist(core.CFG.WordlistPath)
			if err == nil && len(custom) > 0 {
				wordlist = custom
			} else {
				wordlist = dirWordlist
			}
		} else {
			wordlist = dirWordlist
		}
	}

	results := []DirResult{}
	resultsMu := sync.Mutex{}

	sem := make(chan struct{}, threads)
	var wg sync.WaitGroup

	client, err := NewHTTPClient(timeout, core.CFG.Proxy)
	if err != nil {
		client = &http.Client{
			Timeout: time.Duration(timeout) * time.Second,
		}
	}
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 3 {
			return http.ErrUseLastResponse
		}
		return nil
	}

	baseURL := fmt.Sprintf("https://%s", host)

	// progress bar for wordlist processing (only when not silent)
	var bar *progressbar.ProgressBar
	if !core.CFG.Silent {
		bar = progressbar.NewOptions(len(wordlist),
			progressbar.OptionSetDescription("fuzzing"),
			progressbar.OptionSetWidth(40),
			progressbar.OptionShowCount(),
			progressbar.OptionSetPredictTime(false),
		)
	}

	for _, path := range wordlist {
		wg.Add(1)
		sem <- struct{}{}
		go func(p string) {
			defer wg.Done()
			defer func() { <-sem }()
			if bar != nil {
				defer func() { _ = bar.Add(1) }()
			}

			url := baseURL + p
			req, err := http.NewRequest("GET", url, nil)
			if err != nil {
				return
			}
			req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")

			resp, err := client.Do(req)
			if err != nil {
				return
			}
			defer resp.Body.Close()

			status := resp.StatusCode

			interesting := false
			switch status {
			case 200, 201, 202, 204, 301, 302, 307, 308, 401, 403, 405, 500:
				interesting = true
			}

			if !interesting {
				return
			}

			body := make([]byte, 2000)
			n, _ := resp.Body.Read(body)
			bodyStr := strings.ToLower(string(body[:n]))

			title := ""
			if idx := strings.Index(bodyStr, "<title>"); idx != -1 {
				end := strings.Index(bodyStr[idx+7:], "</title>")
				if end != -1 {
					title = bodyStr[idx+7 : idx+7+end]
					if len(title) > 60 {
						title = title[:60]
					}
				}
			}

			resultsMu.Lock()
			results = append(results, DirResult{
				URL:    url,
				Status: status,
				Size:   n,
				Title:  title,
			})
			resultsMu.Unlock()
		}(path)
	}
	wg.Wait()

	// ensure the progress bar finishes cleanly
	if bar != nil {
		_ = bar.Finish()
	}

	return results
}
