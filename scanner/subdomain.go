package scanner

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"

	"alfannan/core"
)

var SubdomainList = []string{
	"www", "mail", "ftp", "admin", "api", "dev", "test", "staging",
	"blog", "shop", "portal", "login", "app", "webmail", "vpn", "remote",
	"cpanel", "whm", "autodiscover", "m", "mobile", "support", "help",
	"forum", "status", "cdn", "static", "docs", "wiki", "git", "jenkins",
	"jira", "confluence", "sso", "auth", "owa", "exchange",
	"mail2", "webdisk", "pay", "payment", "gateway", "banking", "online",
	"ebank", "backup", "ns1", "ns2", "ns3", "ns4", "dns", "cloud",
	"server", "host", "hosting", "corp", "hr", "employee", "staff",
	"intranet", "dashboard", "analytics", "bank", "secure", "verify",
	"auth2", "otp", "2fa", "transaction", "transfer", "wire", "swift",
	"iban", "card", "credit", "debit", "prepaid", "virtual", "loan",
	"mortgage", "creditcard", "statement", "customer", "client", "user",
	"account", "profile", "manager", "management", "adminpanel", "admincp",
	"backoffice", "core", "corebanking", "mis", "crm", "erp", "hris",
	"hrm", "lms", "kms", "gateway", "paymentgateway", "checkout",
	"investor", "compliance", "aml", "kyc", "kyb", "fraud", "risk",
	"audit", "internal", "partner", "vendor", "supplier", "recruit",
	"career", "jobs", "talent", "people", "team", "director", "executive",
	"ceo", "cto", "cfo", "legal", "privacy", "policy", "terms",
	"openbanking", "fintech", "sandbox", "developer", "swagger", "redoc",
	"graphql", "statuspage", "trust", "security", "safe", "monitor",
	"chat", "livechat", "helpdesk", "ticket", "sharepoint", "onedrive",
	"workday", "fw", "firewall", "store", "cart", "checkout", "orders",
	"tracking", "data", "db", "database", "sql", "mysql", "redis",
	"elastic", "kibana", "grafana", "prometheus", "docker", "k8s",
	"kubernetes", "repo", "repository", "download", "uploads", "media",
	"assets", "img", "images", "css", "js", "fonts", "video", "stream",
	"live", "tv", "feed", "rss", "social", "community", "discuss",
	"message", "inbox", "notify", "notification", "sms", "call", "meet",
	"calendar", "todo", "task", "project", "time", "travel", "expense",
	"salary", "payroll", "training", "learn", "academy", "course", "class",
	"quiz", "exam", "grade", "library", "book", "resource", "research",
	"paper", "news", "press", "event", "survey", "feedback", "faq",
	"knowledge", "kb", "tutorial", "guide", "manual", "spec", "whitepaper",
	"catalog", "price", "quote", "contract", "order",
	"purchase", "procurement", "rfp", "auction", "bid",
	"distributor", "reseller", "wholesale", "retail", "dealer",
	"franchise", "license", "royalty", "referral", "affiliate", "loyalty",
	"rewards", "points", "coupon", "promo", "discount", "sale", "gift",
	"voucher",
}

type SubdomainResult struct {
	Domain string `json:"domain"`
	IP     string `json:"ip,omitempty"`
	Ports  []int  `json:"ports,omitempty"`
}

func EnumerateSubdomains(domain string, cfg *core.Config) []SubdomainResult {
	results := []SubdomainResult{}
	resultsMu := sync.Mutex{}

	if cfg.MaxSubdomains > len(SubdomainList) {
		cfg.MaxSubdomains = len(SubdomainList)
	}

	subsToCheck := SubdomainList[:cfg.MaxSubdomains]

	sem := make(chan struct{}, cfg.Threads)
	var wg sync.WaitGroup

	for _, sub := range subsToCheck {
		wg.Add(1)
		sem <- struct{}{}
		go func(sub string) {
			defer wg.Done()
			defer func() { <-sem }()

			fqdn := sub + "." + domain
			ips, err := net.LookupHost(fqdn)
			if err != nil {
				return
			}

			ip := ""
			if len(ips) > 0 {
				ip = ips[0]
			}

			resultsMu.Lock()
			results = append(results, SubdomainResult{
				Domain: fqdn,
				IP:     ip,
			})
			resultsMu.Unlock()
		}(sub)
	}
	wg.Wait()

	if cfg.DeepScan {
		results = scanSubdomainPorts(results, cfg)
	}

	return results
}

func scanSubdomainPorts(results []SubdomainResult, cfg *core.Config) []SubdomainResult {
	for i, r := range results {
		if r.IP == "" {
			continue
		}
		ports, err := ScanPorts(r.IP, cfg)
		if err != nil {
			continue
		}
		for _, p := range ports {
			results[i].Ports = append(results[i].Ports, p.Port)
		}
	}
	return results
}

func ScanCRT(domain string, timeout int) []string {
	found := []string{}
	client := &http.Client{
		Timeout: timeoutDuration(timeout),
	}
	url := fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json", domain)
	resp, err := client.Get(url)
	if err != nil {
		return found
	}
	defer resp.Body.Close()

	type crtEntry struct {
		NameValue string `json:"name_value"`
	}
	var entries []crtEntry
	json.NewDecoder(resp.Body).Decode(&entries)

	seen := map[string]bool{}
	for _, e := range entries {
		names := strings.Split(e.NameValue, "\n")
		for _, name := range names {
			name = strings.TrimSpace(strings.ToLower(name))
			if strings.HasSuffix(name, "."+domain) || name == domain {
				if !seen[name] {
					seen[name] = true
					found = append(found, name)
				}
			}
		}
	}
	return found
}
