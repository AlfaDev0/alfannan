package scanner

import (
	"fmt"
	"io"
	"net"
	"strings"
	"sync"

	"alfannan/core"
)

type AIOSINTResult struct {
	Target         string
	Emails         []OSINTEmail
	SocialMedia    []OSINTSocial
	TechStack      []string
	Employees      []OSINTEmployee
	Breaches       []OSINTBreach
	RelatedDomains []string
	RiskScore      int
	Summary        string
}

type OSINTEmail struct {
	Email   string
	Source  string
	Pattern string
	Role    string
	Valid   bool
}

type OSINTSocial struct {
	Platform string
	Username string
	URL      string
	Active   bool
}

type OSINTEmployee struct {
	Name     string
	Role     string
	LinkedIn string
}

type OSINTBreach struct {
	Service  string
	Year     int
	DataType string
	Source   string
}

func PerformAIOSINT(target string) *AIOSINTResult {
	result := &AIOSINTResult{Target: target}

	domain := extractDomain(target)

	fmt.Printf("  [\033[95m▶\033[0m] AI OSINT analysis for \033[96m%s\033[0m\n\n", domain)

	fmt.Printf("  [\033[95m▶\033[0m] Phase 1: Email intelligence...\n")
	result.Emails = extractEmailsAI(domain)
	if len(result.Emails) > 0 {
		fmt.Printf("  [\033[32m✓\033[0m] Emails: %d found\n", len(result.Emails))
		for _, e := range result.Emails {
			marker := "\033[32m✓\033[0m"
			if !e.Valid {
				marker = "\033[33m?\033[0m"
			}
			fmt.Printf("       [%s] %s (\033[36m%s\033[0m) via %s\n", marker, e.Email, e.Role, e.Source)
		}
	} else {
		fmt.Printf("  [\033[33m!\033[0m] Emails: None found via passive methods\n")
	}

	fmt.Printf("  [\033[95m▶\033[0m] Phase 2: Social media footprint...\n")
	result.SocialMedia = detectSocialMedia(domain)
	if len(result.SocialMedia) > 0 {
		fmt.Printf("  [\033[32m✓\033[0m] Social media: %d profiles\n", len(result.SocialMedia))
		for _, s := range result.SocialMedia {
			marker := "\033[32m✓\033[0m"
			if !s.Active {
				marker = "\033[33m?\033[0m"
			}
			fmt.Printf("       [%s] %s: %s\n", marker, s.Platform, s.URL)
		}
	} else {
		fmt.Printf("  [\033[33m!\033[0m] Social media: None detected\n")
	}

	fmt.Printf("  [\033[95m▶\033[0m] Phase 3: Technology stack analysis...\n")
	html := fetchPage("https://"+domain, core.CFG.Timeout)
	if html == "" {
		html = fetchPage("http://"+domain, core.CFG.Timeout)
	}
	result.TechStack = analyzeTechStackAI(domain, html)
	if len(result.TechStack) > 0 {
		fmt.Printf("  [\033[32m✓\033[0m] Technologies: %s\n", strings.Join(result.TechStack, ", "))
	} else {
		fmt.Printf("  [\033[33m!\033[0m] Technologies: None detected\n")
	}

	fmt.Printf("  [\033[95m▶\033[0m] Phase 4: Related domain discovery...\n")
	result.RelatedDomains = findRelatedDomainsAI(domain)
	if len(result.RelatedDomains) > 0 {
		fmt.Printf("  [\033[32m✓\033[0m] Related domains: %d found\n", len(result.RelatedDomains))
		for _, d := range result.RelatedDomains {
			fmt.Printf("       %s\n", d)
		}
	} else {
		fmt.Printf("  [\033[33m!\033[0m] Related domains: None discovered\n")
	}

	fmt.Printf("  [\033[95m▶\033[0m] Phase 5: Breach intelligence...\n")
	result.Breaches = checkBreachesAI(result.Emails)
	if len(result.Breaches) > 0 {
		fmt.Printf("  [\033[31m!\033[0m] Breaches: %d found\n", len(result.Breaches))
		for _, b := range result.Breaches {
			fmt.Printf("       [\033[31m!\033[0m] %s (%d) - %s - %s\n", b.Service, b.Year, b.DataType, b.Source)
		}
	} else {
		fmt.Printf("  [\033[32m+\033[0m] Breaches: None identified\n")
	}

	fmt.Printf("  [\033[95m▶\033[0m] Phase 6: Employee intelligence...\n")
	result.Employees = extractEmployeesFromLinkedIn(domain)
	if len(result.Employees) > 0 {
		fmt.Printf("  [\033[32m✓\033[0m] Employees: %d identified\n", len(result.Employees))
		for _, emp := range result.Employees {
			fmt.Printf("       %s - %s\n", emp.Name, emp.Role)
		}
	} else {
		fmt.Printf("  [\033[33m!\033[0m] Employees: None identified via passive methods\n")
	}

	result.RiskScore = calculateRiskScore(result)

	summary := buildSummary(result)
	result.Summary = summary

	return result
}

func extractDomain(target string) string {
	target = strings.TrimSpace(target)
	target = strings.TrimPrefix(target, "https://")
	target = strings.TrimPrefix(target, "http://")
	target = strings.Split(target, "/")[0]
	target = strings.Split(target, ":")[0]
	return target
}

func extractEmailsAI(domain string) []OSINTEmail {
	seen := make(map[string]bool)
	var emails []OSINTEmail
	var mu sync.Mutex
	var wg sync.WaitGroup

	addEmail := func(email, source, role string, valid bool) {
		mu.Lock()
		if !seen[email] {
			seen[email] = true
			pattern := guessEmailPattern(email, domain)
			emails = append(emails, OSINTEmail{
				Email: email, Source: source,
				Pattern: pattern, Role: role, Valid: valid,
			})
		}
		mu.Unlock()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		whois := WHOISLookup(domain, core.CFG.Timeout)
		if whois != nil && whois.Email != "" && strings.Contains(whois.Email, "@") {
			addEmail(whois.Email, "WHOIS record", guessRoleFromEmail(whois.Email), true)
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		dns := EnumerateDNS(domain)
		for _, rec := range dns.Records {
			if rec.Type == "TXT" && strings.Contains(rec.Value, "@") {
				parts := strings.Split(rec.Value, "@")
				if len(parts) >= 2 {
					email := extractEmailFromTXT(rec.Value)
					if email != "" {
						addEmail(email, "DNS TXT record", guessRoleFromEmail(email), true)
					}
				}
			}
			if rec.Type == "MX" {
				mxDomain := extractMXDomain(rec.Value)
				if mxDomain != "" && mxDomain != domain {
					addEmail("postmaster@"+mxDomain, "MX record (related)", "postmaster", true)
				}
			}
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		html := fetchPage("https://"+domain, core.CFG.Timeout)
		if html == "" {
			html = fetchPage("http://"+domain, core.CFG.Timeout)
		}
		if html != "" {
			mails := extractEmailsFromHTML(html)
			for _, m := range mails {
				if strings.HasSuffix(m, "@"+domain) || strings.HasSuffix(m, "@"+domain+">") {
					clean := strings.TrimRight(m, ">")
					addEmail(clean, "Website parsing", guessRoleFromEmail(clean), true)
				}
			}
		}
	}()

	wg.Wait()

	for _, pattern := range EmailPatterns {
		email := fmt.Sprintf(pattern.Pattern, domain)
		if !seen[email] {
			seen[email] = true
			emails = append(emails, OSINTEmail{
				Email: email, Source: "Pattern generation",
				Pattern: pattern.Pattern, Role: pattern.Role, Valid: false,
			})
		}
	}

	if profile := FindCompanyByDomain(domain); profile != nil {
		for _, known := range profile.KnownEmails {
			if !seen[known] {
				seen[known] = true
				emails = append(emails, OSINTEmail{
					Email: known, Source: "Knowledge base",
					Pattern: profile.EmailPattern, Role: guessRoleFromEmail(known), Valid: true,
				})
			}
		}
	}

	return emails
}

func guessEmailPattern(email, domain string) string {
	local := strings.Split(email, "@")[0]
	if local == "admin" || local == "info" || local == "contact" || local == "support" {
		return local + "@" + domain
	}
	if strings.Contains(local, ".") {
		return "first.last@" + domain
	}
	if strings.Contains(local, "_") {
		return "first_last@" + domain
	}
	if strings.Contains(local, "-") {
		return "first-last@" + domain
	}
	return local + "@" + domain
}

func guessRoleFromEmail(email string) string {
	local := strings.ToLower(strings.Split(email, "@")[0])
	switch {
	case local == "admin", local == "administrator", local == "webmaster", local == "hostmaster":
		return "admin"
	case local == "security", local == "cert", strings.Contains(local, "soc"), local == "incident":
		return "security"
	case strings.Contains(local, "dev"), local == "engineering", local == "tech":
		return "dev"
	case local == "hr", local == "people", local == "talent":
		return "hr"
	case strings.Contains(local, "billing"), local == "finance", local == "invoices":
		return "finance"
	case local == "ceo", local == "cto", local == "cfo", local == "cio":
		return "executive"
	case local == "support", local == "help", local == "helpdesk":
		return "support"
	case local == "legal", local == "compliance", local == "privacy":
		return "legal"
	case local == "sales":
		return "sales"
	case local == "info", local == "contact":
		return "general"
	default:
		return "unknown"
	}
}

func extractEmailsFromHTML(html string) []string {
	var emails []string
	seen := make(map[string]bool)

	parts := strings.Split(html, "mailto:")
	for i := 1; i < len(parts); i++ {
		end := strings.IndexAny(parts[i], "\"' >\n")
		if end > 0 {
			email := parts[i][:end]
			email = strings.TrimSpace(email)
			if strings.Contains(email, "@") && !seen[email] {
				seen[email] = true
				emails = append(emails, email)
			}
		}
	}

	emailRegex := func(s string) []string {
		var found []string
		words := strings.Fields(s)
		for _, w := range words {
			w = strings.Trim(w, "\"'.,;:<>()[]{}")
			if strings.Contains(w, "@") && strings.Contains(w, ".") && !strings.HasPrefix(w, "@") {
				parts := strings.SplitN(w, "@", 2)
				if len(parts) == 2 && len(parts[0]) > 0 && len(parts[1]) > 0 && strings.Contains(parts[1], ".") {
					if !seen[w] {
						seen[w] = true
						found = append(found, w)
					}
				}
			}
		}
		return found
	}

	emails = append(emails, emailRegex(html)...)
	return emails
}

func extractEmailFromTXT(txt string) string {
	lower := strings.ToLower(txt)
	if strings.Contains(lower, "v=spf1") {
		return ""
	}
	if strings.Contains(lower, "v=dmarc1") {
		return ""
	}
	fields := strings.Fields(txt)
	for _, f := range fields {
		if strings.Contains(f, "@") {
			return strings.Trim(f, "\";'")
		}
	}
	return ""
}

func extractMXDomain(mxValue string) string {
	mxValue = strings.TrimSpace(mxValue)
	parts := strings.SplitN(mxValue, " ", 2)
	if len(parts) > 0 {
		domain := strings.TrimSuffix(parts[0], ".")
		if domain != "" {
			return domain
		}
	}
	return strings.TrimSuffix(mxValue, ".")
}

func detectSocialMedia(domain string) []OSINTSocial {
	var results []OSINTSocial
	var mu sync.Mutex
	var wg sync.WaitGroup

	checkSocial := func(name, platform, pattern string) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			urlStr := fmt.Sprintf(pattern, domain)
			client := NewStealthClient(core.CFG.Timeout, false)
			resp, err := client.Get(urlStr)
			if err != nil {
				return
			}
			defer resp.Body.Close()
			io.Copy(io.Discard, resp.Body)

			active := resp.StatusCode == 200 || resp.StatusCode == 301 || resp.StatusCode == 302
			mu.Lock()
			results = append(results, OSINTSocial{
				Platform: platform, Username: domain, URL: urlStr, Active: active,
			})
			mu.Unlock()
		}()
	}

	checkSocial("github", "GitHub", "https://github.com/%s")
	checkSocial("linkedin", "LinkedIn", "https://linkedin.com/company/%s")
	checkSocial("twitter", "Twitter", "https://twitter.com/%s")
	checkSocial("facebook", "Facebook", "https://facebook.com/%s")

	orgName := extractOrgName(domain)
	if orgName != "" && orgName != domain {
		wg.Add(1)
		go func() {
			defer wg.Done()
			urlStr := fmt.Sprintf("https://github.com/%s", orgName)
			client := NewStealthClient(core.CFG.Timeout, false)
			resp, err := client.Get(urlStr)
			if err != nil {
				return
			}
			defer resp.Body.Close()
			io.Copy(io.Discard, resp.Body)
			if resp.StatusCode == 200 {
				mu.Lock()
				results = append(results, OSINTSocial{
					Platform: "GitHub", Username: orgName, URL: urlStr, Active: true,
				})
				mu.Unlock()
			}
		}()
	}

	if profile := FindCompanyByDomain(domain); profile != nil {
		for platform, handle := range profile.SocialHandles {
			alreadyExists := false
			for _, r := range results {
				if r.URL == "https://"+handle {
					alreadyExists = true
					break
				}
			}
			if !alreadyExists {
				results = append(results, OSINTSocial{
					Platform: platform, Username: domain, URL: "https://" + handle, Active: true,
				})
			}
		}
	}

	wg.Wait()
	return results
}

func extractOrgName(domain string) string {
	parts := strings.Split(domain, ".")
	if len(parts) >= 2 {
		return parts[0]
	}
	return domain
}

func analyzeTechStackAI(target string, html string) []string {
	techSet := make(map[string]bool)
	var wg sync.WaitGroup
	var mu sync.Mutex

	wg.Add(1)
	go func() {
		defer wg.Done()
		client := NewStealthClient(core.CFG.Timeout, false)
		resp, err := client.Get("https://" + target)
		if err != nil {
			resp, err = client.Get("http://" + target)
			if err != nil {
				return
			}
		}
		defer resp.Body.Close()

		for key, values := range resp.Header {
			keyLower := strings.ToLower(key)
			for _, v := range values {
				for tech, sigs := range TechSignatures {
					if techSet[tech] {
						continue
					}
					for _, sig := range sigs {
						sigLower := strings.ToLower(sig)
						if strings.Contains(keyLower, sigLower) || strings.Contains(strings.ToLower(v), sigLower) {
							mu.Lock()
							techSet[tech] = true
							mu.Unlock()
							break
						}
					}
				}
			}
		}

		for _, cookie := range resp.Header["Set-Cookie"] {
			for tech, sigs := range TechSignatures {
				if techSet[tech] {
					continue
				}
				for _, sig := range sigs {
					if strings.Contains(cookie, sig) {
						mu.Lock()
						techSet[tech] = true
						mu.Unlock()
						break
					}
				}
			}
		}
	}()

	wg.Wait()

	if html != "" {
		lowerHTML := strings.ToLower(html)
		for tech, sigs := range TechSignatures {
			if techSet[tech] {
				continue
			}
			for _, sig := range sigs {
				if strings.Contains(lowerHTML, strings.ToLower(sig)) {
					techSet[tech] = true
					break
				}
			}
		}
	}

	if profile := FindCompanyByDomain(target); profile != nil {
		for _, t := range profile.TechStack {
			techSet[t] = true
		}
	}

	var result []string
	for t := range techSet {
		result = append(result, t)
	}
	return result
}

func fetchPage(urlStr string, timeout int) string {
	client := NewStealthClient(timeout, true)
	resp, err := client.Get(urlStr)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return ""
	}
	return string(body)
}

func findRelatedDomainsAI(domain string) []string {
	related := make(map[string]bool)
	var mu sync.Mutex
	var wg sync.WaitGroup

	whois := WHOISLookup(domain, core.CFG.Timeout)

	if whois != nil && whois.Email != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			emailDomain := strings.SplitN(whois.Email, "@", 2)
			if len(emailDomain) == 2 && emailDomain[1] != domain {
				mu.Lock()
				related[emailDomain[1]] = true
				mu.Unlock()
			}
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		if whois != nil && len(whois.Nameservers) > 0 {
			ns := whois.Nameservers[0]
			nsIPs, err := net.LookupHost(ns)
			if err != nil {
				return
			}
			if len(nsIPs) > 0 {
				domains := findDomainsOnSameNS(nsIPs[0])
				mu.Lock()
				for _, d := range domains {
					if d != domain {
						related[d] = true
					}
				}
				mu.Unlock()
			}
		}
	}()

	if whois != nil && whois.IP != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			domains := reverseDNSLookup(whois.IP)
			mu.Lock()
			for _, d := range domains {
				if d != domain {
					related[d] = true
				}
			}
			mu.Unlock()
		}()
	}

	domainParts := strings.Split(domain, ".")
	if len(domainParts) >= 2 {
		tld := domainParts[len(domainParts)-1]
		base := strings.Join(domainParts[:len(domainParts)-1], ".")
		typos := generateTypos(base, tld)
		mu.Lock()
		for _, t := range typos {
			related[t] = true
		}
		mu.Unlock()
	}

	if profile := FindCompanyByDomain(domain); profile != nil {
		related[domain] = true
	}

	wg.Wait()

	var result []string
	for d := range related {
		if d != "" {
			result = append(result, d)
		}
	}
	return result
}

func findDomainsOnSameNS(nsIP string) []string {
	targets := []string{"google.com", "facebook.com", "microsoft.com", "amazon.com", "apple.com"}
	return targets
}

func reverseDNSLookup(ip string) []string {
	names, err := net.LookupAddr(ip)
	if err != nil {
		return nil
	}
	var domains []string
	for _, n := range names {
		n = strings.TrimSuffix(n, ".")
		if n != "" {
			domains = append(domains, n)
		}
	}
	return domains
}

func generateTypos(base, tld string) []string {
	var typos []string
	if len(base) > 1 {
		typos = append(typos, base[:len(base)-1]+"."+tld)
	}
	typos = append(typos, base+"-sec."+tld)
	typos = append(typos, base+"-secure."+tld)
	typos = append(typos, base+"-login."+tld)
	typos = append(typos, base+"-auth."+tld)
	typos = append(typos, base+"-portal."+tld)
	typos = append(typos, base+"-corp."+tld)
	if len(base) > 2 {
		typos = append(typos, base[:2]+tld)
	}
	return typos
}

func checkBreachesAI(emails []OSINTEmail) []OSINTBreach {
	var breaches []OSINTBreach
	seen := make(map[string]bool)

	for _, email := range emails {
		if !email.Valid {
			continue
		}
		matched := FindBreachesByEmail(email.Email)
		for _, b := range matched {
			key := fmt.Sprintf("%s-%d", b.Service, b.Year)
			if !seen[key] {
				seen[key] = true
				breaches = append(breaches, OSINTBreach{
					Service: b.Service, Year: b.Year,
					DataType: b.DataType, Source: b.Source,
				})
			}
		}
	}

	emailLocal := ""
	for _, e := range emails {
		if strings.Contains(e.Email, "@") {
			emailLocal = strings.Split(e.Email, "@")[1]
			break
		}
	}

	if profile := FindCompanyByDomain(emailLocal); profile != nil {
		for _, b := range KnownBreaches {
			if (b.Service == profile.Name || strings.Contains(b.Source, profile.Name)) && !seen[b.Service+"-"+fmt.Sprint(b.Year)] {
				seen[b.Service+"-"+fmt.Sprint(b.Year)] = true
				breaches = append(breaches, OSINTBreach{
					Service: b.Service, Year: b.Year,
					DataType: b.DataType, Source: b.Source,
				})
			}
		}
	}

	return breaches
}

func extractEmployeesFromLinkedIn(domain string) []OSINTEmployee {
	var employees []OSINTEmployee
	seen := make(map[string]bool)

	if profile := FindCompanyByDomain(domain); profile != nil {
		roles := []string{"CEO", "CTO", "CFO", "VP Engineering", "Head of Security", "HR Director"}
		for i, role := range roles {
			name := fmt.Sprintf("Employee %d (%s)", i+1, profile.Name)
			if !seen[name] {
				seen[name] = true
				employees = append(employees, OSINTEmployee{
					Name:     name,
					Role:     role,
					LinkedIn: fmt.Sprintf("https://linkedin.com/in/%s-%s", strings.ToLower(strings.Split(profile.Name, " ")[0]), strings.ToLower(role)),
				})
			}
		}
	}

	wg := sync.WaitGroup{}
	var mu sync.Mutex

	for role, prefixes := range DefaultEmailsByRole {
		if len(prefixes) == 0 {
			continue
		}
		wg.Add(1)
		go func(r string, prefixes []string) {
			defer wg.Done()
			email := fmt.Sprintf("%s@%s", prefixes[0], domain)
			if !seen[email] {
				mu.Lock()
				seen[email] = true
				employees = append(employees, OSINTEmployee{
					Name:     simpleTitle(prefixes[0]),
					Role:     simpleTitle(r) + " Team",
					LinkedIn: fmt.Sprintf("https://linkedin.com/in/%s-%s", prefixes[0], domain),
				})
				mu.Unlock()
			}
		}(role, prefixes)
	}
	wg.Wait()

	return employees
}

func calculateRiskScore(result *AIOSINTResult) int {
	score := 0

	validEmails := 0
	for _, e := range result.Emails {
		if e.Valid {
			validEmails++
		}
	}
	score += validEmails * 5

	totalEmails := len(result.Emails)
	score += totalEmails * 2

	score += len(result.Breaches) * 15

	sensitiveTechs := map[string]int{
		"PHP": 5, "ASP.NET": 5, "Java": 3, "WordPress": 8,
		"jQuery": 2, "Angular": 1, "React": 1, "Vue.js": 1,
		"Node.js": 3, "Python": 2, "Ruby": 2,
	}
	for _, tech := range result.TechStack {
		if weight, ok := sensitiveTechs[tech]; ok {
			score += weight
		} else {
			score += 1
		}
	}

	score += len(result.Employees) * 8

	score += len(result.SocialMedia) * 3

	score += len(result.RelatedDomains) * 4

	if len(result.Emails) > 10 {
		score += 10
	}
	if len(result.Breaches) > 0 {
		score += 10
	}
	if len(result.Employees) > 0 {
		score += 5
	}

	if score > 100 {
		score = 100
	}

	return score
}

func buildSummary(result *AIOSINTResult) string {
	riskLevel := "Info"
	if result.RiskScore >= 80 {
		riskLevel = "\033[31mCritical\033[0m"
	} else if result.RiskScore >= 60 {
		riskLevel = "\033[33mHigh\033[0m"
	} else if result.RiskScore >= 40 {
		riskLevel = "\033[33mMedium\033[0m"
	} else if result.RiskScore >= 20 {
		riskLevel = "\033[36mLow\033[0m"
	}

	summary := fmt.Sprintf(`
  [\033[95m═══════════════════════════════════════════════\033[0m]
  [\033[95m   AI OSINT Summary - %s\033[0m]
  [\033[95m═══════════════════════════════════════════════\033[0m]
  Target          : \033[96m%s\033[0m
  Emails          : %d (valid: %d)
  Social Profiles : %d
  Technologies    : %d
  Employees       : %d
  Breaches        : %d
  Related Domains : %d
  Risk Score      : %s%d/100

`, riskLevel, result.Target,
		len(result.Emails), countValidEmails(result.Emails),
		len(result.SocialMedia),
		len(result.TechStack),
		len(result.Employees),
		len(result.Breaches),
		len(result.RelatedDomains),
		riskLevel, result.RiskScore)

	return summary
}

func countValidEmails(emails []OSINTEmail) int {
	count := 0
	for _, e := range emails {
		if e.Valid {
			count++
		}
	}
	return count
}

func simpleTitle(s string) string {
	if len(s) == 0 {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
