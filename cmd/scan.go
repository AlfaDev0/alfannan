package cmd

import (
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"alfannan/core"
	"alfannan/database"
	"alfannan/exploit"
	"alfannan/report"
	"alfannan/scanner"
)

var disableParallelScans = true

func scanTarget(target string, db *database.DB, startTime time.Time) error {
	profile := core.LoadOrInitProfile()
	skillCfg := core.ScanProfileForLevel(profile.GetSkillLevel())
	if t, ok := skillCfg["threads"].(int); ok && t > 0 {
		core.CFG.Threads = t
	}
	if timeout, ok := skillCfg["timeout"].(int); ok && timeout > 0 {
		core.CFG.Timeout = timeout
	}
	if stealth, ok := skillCfg["stealth"].(bool); ok {
		core.CFG.StealthMode = stealth
	}
	if deep, ok := skillCfg["deep"].(bool); ok {
		core.CFG.DeepScan = deep
	}

	fmt.Printf("\n  [\033[95m\u25b6\033[0m] Target: \033[96m%s\033[0m\n\n", target)

	session := scanner.ScanFull(target, deepArg)
	scanResult := session.Result()

	ip := session.IP
	if ip == "" {
		var err error
		ip, err = scanner.ResolveHost(target)
		if err != nil {
			return fmt.Errorf("resolve: %v", err)
		}
		session.IP = ip
	}
	fmt.Printf("  [\033[36m+\033[0m] IP: %s\n", ip)

	emailResult := scanner.CheckEmailSecurity(target)

	dnsResults := session.DNS
	subdomains := session.Subdomains
	takeoverResults := session.Takeovers
	zoneTransferResult := session.ZoneTransfer
	whoisResult := session.Whois
	cdnResult := session.CDN
	wafs := session.WAFs
	techs := session.Techs
	cmsResults := session.CMS
	headerResult := session.SecurityHdrs
	apiResults := session.APIs
	sslResult := session.SSL
	cspResult := session.CSP
	cachePoisonResults := session.CachePoison
	cloudResults := session.Cloud
	cookieResults := session.Cookies
	oauthResults := session.OAuth
	httpMethodResults := session.HTTPMethods
	csrfResults := session.CSRF
	serviceResults := session.Services
	ports := session.Ports

	if len(dnsResults.Records) > 0 {
		fmt.Printf("  [\033[36m\u2713\033[0m] DNS: %d records\n", len(dnsResults.Records))
	}

	if emailResult != nil {
		fmt.Printf("  [\033[36m+\033[0m] Email: SPF=%t DKIM=%t DMARC=%t Score=%d/100\n",
			emailResult.SPF != nil && emailResult.SPF.Valid,
			emailResult.DKIM != nil && emailResult.DKIM.Valid,
			emailResult.DMARC != nil && emailResult.DMARC.Valid,
			emailResult.Score)
		if len(emailResult.Issues) > 0 {
			for _, issue := range emailResult.Issues {
				fmt.Printf("  [\033[33m!\033[0m] Email: %s\n", issue)
			}
		}
	}

	fmt.Printf("  [\033[36m\u2713\033[0m] Subdomains: %d found\n", len(subdomains))

	subNames := make([]interface{}, len(subdomains))
	for i, s := range subdomains {
		subNames[i] = s.Domain
	}

	if len(subdomains) > 0 {
		fmt.Printf("  [\033[95m\u25b6\033[0m] Checking subdomain takeovers...\n")
		takeoverResults = scanner.CheckSubdomainTakeovers(subdomains, core.CFG.Timeout)
		vulnCount := 0
		for _, t := range takeoverResults {
			if t.Vulnerable {
				vulnCount++
			}
		}
		fmt.Printf("  [\033[36m\u2713\033[0m] Takeovers: %d vulnerable / %d total\n", vulnCount, len(takeoverResults))
	}

	if zoneTransferResult != nil && zoneTransferResult.Vulnerable {
		fmt.Printf("  [\033[31m!\033[0m] DNS zone transfer VULNERABLE: %d records\n", len(zoneTransferResult.Records))
		for _, r := range zoneTransferResult.Records {
			fmt.Printf("       %s\n", r)
		}
	}

	if whoisResult != nil {
		info := ""
		if whoisResult.Org != "" {
			info = whoisResult.Org
		}
		if whoisResult.Registrar != "" {
			if info != "" {
				info += " | "
			}
			info += whoisResult.Registrar
		}
		if whoisResult.ASN > 0 {
			info += fmt.Sprintf(" | AS%d", whoisResult.ASN)
		}
		if info != "" {
			fmt.Printf("  [\033[36m+\033[0m] WHOIS: %s\n", info)
		}
	}

	if cdnResult != nil && cdnResult.CDN != "" {
		if cdnResult.OriginFound {
			fmt.Printf("  [\033[33m!\033[0m] CDN: %s | Origin: %s (%s)\n",
				cdnResult.CDN, cdnResult.OriginIP, cdnResult.Method)
		} else {
			fmt.Printf("  [\033[36m+\033[0m] CDN: %s (origin hidden)\n", cdnResult.CDN)
		}
	}

	if len(wafs) > 0 {
		fmt.Printf("  [\033[33m!\033[0m] WAF Detected: ")
		for _, w := range wafs {
			fmt.Printf("%s (%d%%) ", w.Name, w.Certainty)
		}
		fmt.Println()
	}

	if len(techs) > 0 {
		fmt.Printf("  [\033[36m+\033[0m] Technologies: ")
		for _, t := range techs {
			fmt.Printf("%s ", t.Name)
		}
		fmt.Println()
	}

	cveMap := make(map[string][]interface{})
	var cveMu sync.Mutex
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup

	for _, t := range techs {
		wg.Add(1)
		sem <- struct{}{}
		go func(tr scanner.TechResult) {
			defer wg.Done()
			defer func() { <-sem }()

			cves, err := scanner.GetVulnerabilities(tr.Name, tr.Version)
			if err != nil || len(cves) == 0 {
				return
			}

			cveMu.Lock()
			for _, cv := range cves {
				entry := map[string]interface{}{
					"id":      cv.ID,
					"summary": cv.Summary,
					"cvss":    cv.CVSS,
					"url":     cv.URL,
				}
				cveMap[tr.Name] = append(cveMap[tr.Name], entry)
			}
			cveMu.Unlock()
		}(t)
	}
	wg.Wait()
	close(sem)

	if len(cmsResults) > 0 {
		for _, c := range cmsResults {
			ver := c.Version
			if ver == "" {
				ver = "detected"
			}
			fmt.Printf("  [\033[36m+\033[0m] CMS: %s (%s)\n", c.Name, ver)
		}
	}

	if headerResult != nil {
		fmt.Printf("  [\033[36m+\033[0m] Security Headers Grade: %s (%d/100)\n", headerResult.Grade, headerResult.Score)
		missingHigh := 0
		for _, h := range headerResult.Results {
			if !h.Present && h.Severity == "high" {
				missingHigh++
			}
		}
		if missingHigh > 0 {
			fmt.Printf("  [\033[33m!\033[0m] Missing %d critical security headers\n", missingHigh)
		}
	}

	if len(apiResults) > 0 {
		fmt.Printf("  [\033[36m+\033[0m] API Endpoints found: %d\n", len(apiResults))
		for _, a := range apiResults {
			fmt.Printf("       %s (%s)\n", a.Type, a.URL)
		}
	}

	if sslResult != nil {
		extra := ""
		if sslResult.Expired {
			extra = " (EXPIRED)"
		}
		if sslResult.Wildcard {
			extra += " (wildcard)"
		}
		fmt.Printf("  [\033[36m+\033[0m] SSL: %s | %s%s\n", sslResult.Issuer, sslResult.Version, extra)
		if sslResult.SelfSigned {
			fmt.Printf("  [\033[33m!\033[0m] SSL: Self-signed certificate\n")
		}
	}

	if cspResult != nil {
		fmt.Printf("  [\033[36m+\033[0m] CSP Grade: %s (%d/100)\n", cspResult.Grade, cspResult.Score)
		if cspResult.UnsafeInline {
			fmt.Printf("  [\033[33m!\033[0m] CSP: unsafe-inline detected\n")
		}
		if cspResult.WildcardSources {
			fmt.Printf("  [\033[33m!\033[0m] CSP: Wildcard sources detected\n")
		}
		if len(cspResult.MissingDirectives) > 0 {
			fmt.Printf("  [\033[33m!\033[0m] CSP: Missing directives: %s\n", strings.Join(cspResult.MissingDirectives, ", "))
		}
	} else {
		fmt.Printf("  [\033[36m+\033[0m] CSP: No header\n")
	}

	fmt.Printf("  [\033[95m\u25b6\033[0m] Checking cache poisoning...\n")
	if len(cachePoisonResults) > 0 {
		fmt.Printf("  [\033[33m!\033[0m] Cache poisoning: %d potential vectors\n", len(cachePoisonResults))
		for _, c := range cachePoisonResults {
			fmt.Printf("       %s header: %s\n", c.Header, c.Evidence)
		}
	}

	fmt.Printf("  [\033[95m\u25b6\033[0m] Detecting cloud environment...\n")
	if len(cloudResults) > 0 {
		for _, c := range cloudResults {
			fmt.Printf("  [\033[36m+\033[0m] Cloud: %s", c.Provider)
			if c.Metadata {
				fmt.Printf(" [METADATA ACCESSIBLE]")
			}
			fmt.Println()
		}
	}

	fmt.Printf("  [\033[95m\u25b6\033[0m] Analyzing cookies...\n")
	if len(cookieResults) > 0 {
		vulnCookies := 0
		for _, c := range cookieResults {
			if len(c.Issues) > 0 {
				vulnCookies++
			}
		}
		fmt.Printf("  [\033[36m\u2713\033[0m] Cookies: %d total (%d with issues)\n", len(cookieResults), vulnCookies)
	}

	fmt.Printf("  [\033[95m\u25b6\033[0m] Checking OAuth...\n")
	if len(oauthResults) > 0 {
		fmt.Printf("  [\033[36m+\033[0m] OAuth endpoints: %d\n", len(oauthResults))
		for _, o := range oauthResults {
			if o.Vulnerable {
				fmt.Printf("  [\033[33m!\033[0m] OAuth misconfig at %s\n", o.Endpoint)
			}
		}
	}

	fmt.Printf("  [\033[95m\u25b6\033[0m] Testing HTTP methods...\n")
	dangerousCount := 0
	for _, m := range httpMethodResults {
		if m.Dangerous && m.Allowed {
			dangerousCount++
		}
	}
	if dangerousCount > 0 {
		fmt.Printf("  [\033[31m!\033[0m] Dangerous HTTP methods: %d\n", dangerousCount)
		for _, m := range httpMethodResults {
			if m.Dangerous && m.Allowed {
				fmt.Printf("       %s (%d)\n", m.Method, m.Status)
			}
		}
	}

	fmt.Printf("  [\033[95m\u25b6\033[0m] Checking CSRF...\n")
	csrfVulnCount := 0
	for _, c := range csrfResults {
		if c.Vulnerable {
			csrfVulnCount++
		}
	}
	fmt.Printf("  [\033[36m\u2713\033[0m] CSRF: %d vulnerable endpoints\n", csrfVulnCount)

	fmt.Printf("  [\033[95m\u25b6\033[0m] Scanning services...\n")
	if len(serviceResults) > 0 {
		fmt.Printf("  [\033[36m+\033[0m] Additional services: %d\n", len(serviceResults))
		for _, s := range serviceResults {
			authInfo := ""
			if s.Auth != "" {
				authInfo = fmt.Sprintf(" [%s]", s.Auth)
			}
			fmt.Printf("       %s/%d%s\n", s.Service, s.Port, authInfo)
		}
	}

	var iotResult *scanner.IoTResult
	if iotArg || deepArg {
		fmt.Printf("  [\033[95m\u25b6\033[0m] Scanning IoT protocols (MQTT/CoAP/AMQP/Bluetooth)...\n")
		iotResult = scanner.ScanIoT(ip)
		fmt.Print(scanner.PrintIoTResult(iotResult))
	}

	var dirResults []scanner.DirResult
	if deepArg || targetArg != "" {
		fmt.Printf("  [\033[95m\u25b6\033[0m] Fuzzing directories...\n")
		dirResults = scanner.DirFuzz(target, nil, core.CFG.Threads, core.CFG.Timeout)
		fmt.Printf("  [\033[36m\u2713\033[0m] Directories found: %d\n", len(dirResults))
	}

	var s3Results []scanner.S3Result
	if deepArg {
		fmt.Printf("  [\033[95m\u25b6\033[0m] Scanning S3 buckets...\n")
		s3Results = scanner.FindS3Buckets(target, core.CFG.Timeout)
		openCount := 0
		for _, s := range s3Results {
			if s.Open {
				openCount++
			}
		}
		fmt.Printf("  [\033[36m\u2713\033[0m] S3 buckets: %d found (%d open)\n", len(s3Results), openCount)
	}

	var jwtResults []scanner.JWTResult
	if deepArg {
		fmt.Printf("  [\033[95m\u25b6\033[0m] Scanning JWT tokens...\n")
		jwtResults = scanner.ScanJWT(target, core.CFG.Timeout)
		if len(jwtResults) > 0 {
			fmt.Printf("  [\033[33m!\033[0m] JWT tokens found: %d\n", len(jwtResults))
			for _, j := range jwtResults {
				issues := ""
				if j.WeakAlg {
					issues += " [WEAK ALG]"
				}
				if j.Expired {
					issues += " [EXPIRED]"
				}
				fmt.Printf("       %s%s\n", j.Alg, issues)
			}
		}
	}

	var corsResults []scanner.CORSResult
	var rateLimitResults []scanner.RateLimitResult
	var wsResults []scanner.WSResult
	var graphqlResults []scanner.GraphQLResult
	if deepArg {
		fmt.Printf("  [\033[95m\u25b6\033[0m] Testing CORS...\n")
		corsResults = scanner.ScanCORS(target, core.CFG.Timeout)
		vulnCount := 0
		for _, c := range corsResults {
			if c.Vulnerable {
				vulnCount++
			}
		}
		fmt.Printf("  [\033[36m\u2713\033[0m] CORS: %d vulnerable / %d tested\n", vulnCount, len(corsResults))

		fmt.Printf("  [\033[95m\u25b6\033[0m] Discovering WebSockets...\n")
		wsResults = scanner.DiscoverWebSockets(target, core.CFG.Timeout)
		if len(wsResults) > 0 {
			fmt.Printf("  [\033[36m+\033[0m] WebSockets: %d found\n", len(wsResults))
		}

		fmt.Printf("  [\033[95m\u25b6\033[0m] Checking GraphQL...\n")
		graphqlResults = scanner.CheckGraphQL(target, core.CFG.Timeout)
		for _, g := range graphqlResults {
			if g.Introspection {
				fmt.Printf("  [\033[33m!\033[0m] GraphQL introspection ENABLED at %s (%d types)\n", g.URL, g.Types)
			}
		}

		fmt.Printf("  [\033[95m\u25b6\033[0m] Testing rate limits...\n")
		rateLimitResults = scanner.TestRateLimit(target, core.CFG.Timeout)
		noLimitCount := 0
		for _, r := range rateLimitResults {
			if !r.RateLimited {
				noLimitCount++
			}
		}
		fmt.Printf("  [\033[36m\u2713\033[0m] Rate limits: %d endpoints without limiting\n", noLimitCount)
	}

	var openRedirectResults []scanner.OpenRedirectResult
	var xxeResults []scanner.XXEResult
	if deepArg {
		fmt.Printf("  [\033[95m\u25b6\033[0m] Testing open redirects...\n")
		openRedirectResults = scanner.ScanOpenRedirect(target, core.CFG.Timeout)
		fmt.Printf("  [\033[36m\u2713\033[0m] Open redirects: %d found\n", len(openRedirectResults))

		fmt.Printf("  [\033[95m\u25b6\033[0m] Testing XXE injection...\n")
		xxeResults = scanner.ScanXXE(target, core.CFG.Timeout)
		fmt.Printf("  [\033[36m\u2713\033[0m] XXE: %d potential vulnerabilities\n", len(xxeResults))
	}

	var jsResults []scanner.JSResult
	if deepArg {
		fmt.Printf("  [\033[95m\u25b6\033[0m] Analyzing JavaScript...\n")
		jsAnalyzer := scanner.NewJSAnalyzer(core.CFG.Timeout)
		jsResults = jsAnalyzer.Analyze(target)
		totalEndpoints := 0
		totalSecrets := 0
		for _, j := range jsResults {
			totalEndpoints += len(j.Endpoints)
			totalSecrets += len(j.Secrets)
		}
		fmt.Printf("  [\033[36m\u2713\033[0m] JS files: %d | Endpoints: %d | Secrets: %d\n",
			len(jsResults), totalEndpoints, totalSecrets)
	}

	var shodanResult *scanner.ShodanHost
	if core.CFG.ShodanKey != "" {
		fmt.Printf("  [\033[95m\u25b6\033[0m] Shodan lookup...\n")
		shodanResult = scanner.ShodanHostLookup(ip, core.CFG.ShodanKey, core.CFG.Timeout)
		if shodanResult != nil {
			fmt.Printf("  [\033[36m+\033[0m] Shodan: %s | %s | %s\n",
				shodanResult.Org, shodanResult.Country, shodanResult.OS)
		}
	}

	var vtResult *scanner.VTResult
	if core.CFG.VirusTotalKey != "" {
		fmt.Printf("  [\033[95m\u25b6\033[0m] VirusTotal lookup...\n")
		vtResult = scanner.VirusTotalLookup(target, core.CFG.VirusTotalKey, core.CFG.Timeout)
		if vtResult != nil {
			fmt.Printf("  [\033[36m+\033[0m] VT: %d subdomains | reputation: %d\n",
				len(vtResult.Subdomains), vtResult.Reputation)
		}
	}

	var stResult *scanner.STResult
	if core.CFG.SecurityTrailsKey != "" {
		fmt.Printf("  [\033[95m\u25b6\033[0m] SecurityTrails lookup...\n")
		stResult = scanner.SecurityTrailsSubdomains(target, core.CFG.SecurityTrailsKey, core.CFG.Timeout)
		if stResult != nil {
			fmt.Printf("  [\033[36m+\033[0m] ST: %d subdomains\n", len(stResult.Subdomains))
		}
	}

	if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
		target = "https://" + target
	}
	fmt.Printf("  [\033[95m\u25b6\033[0m] Crawling domain for URLs and forms (depth: 2)...\n")
	crawlResult := scanner.CrawlDomain(target, 2, core.CFG.Timeout)
	if crawlResult != nil {
		fmt.Printf("  [\033[36m\u2713\033[0m] Discovered: %d URLs, %d forms\n", len(crawlResult.URLs), len(crawlResult.Forms))
	}

	scanExtra := map[string]interface{}{}
	if crawlResult != nil {
		scanExtra["discovered_urls"] = crawlResult.URLs
		scanExtra["discovered_forms"] = crawlResult.Forms
	}

	vulnResults := []interface{}{}
	if exploitArg != "" || deepArg {
		exploitTypes := []string{}
		if exploitArg != "" {
			exploitTypes = strings.Split(exploitArg, ",")
		}
		if deepArg && exploitArg == "" {
			exploitTypes = []string{"sqli", "lfi", "xss"}
		}

		fmt.Printf("  [\033[95m\u25b6\033[0m] Running exploit modules: %v\n", exploitTypes)
		results, err := exploit.RunExploit(target, exploitTypes, core.CFG.Auth)
		if err != nil {
			fmt.Printf("  [\033[31m-\033[0m] Exploit error: %v\n", err)
		} else if results != nil && results.Total() > 0 {
			fmt.Printf("  [\033[31m!\033[0m] Vulnerabilities found: %d (Critical: %d, High: %d)\n",
				results.Total(), results.CriticalCount(), results.HighCount())
			for _, v := range results.SQLi {
				vulnResults = append(vulnResults, map[string]interface{}{
					"type": "sqli", "param": v.Param, "severity": v.Severity,
				})
			}
			for _, v := range results.LFI {
				vulnResults = append(vulnResults, map[string]interface{}{
					"type": "lfi", "param": v.Param, "severity": v.Severity,
				})
			}
			for _, v := range results.XSS {
				vulnResults = append(vulnResults, map[string]interface{}{
					"type": "xss", "param": v.Param, "severity": v.Severity,
				})
			}

			if results != nil {
				if scanExtra == nil {
					scanExtra = make(map[string]interface{})
				}
				scanExtra["exploit_results"] = results
			}
		} else {
			fmt.Printf("  [\033[36m+\033[0m] No vulnerabilities detected\n")
		}

		if deepArg && core.GetOOB() != nil {
			fmt.Printf("  [\033[95m\u25b6\033[0m] Testing blind XSS via OOB...\n")
			blindXSS := exploit.DetectBlindXSS(target, core.CFG.Auth)
			if len(blindXSS) > 0 {
				fmt.Printf("  [\033[31m!\033[0m] Blind XSS: %d confirmed via OOB callback\n", len(blindXSS))
				for _, bx := range blindXSS {
					vulnResults = append(vulnResults, map[string]interface{}{
						"type": "blind_xss", "param": bx.Param, "severity": bx.Severity,
					})
				}
			} else {
				fmt.Printf("  [\033[36m+\033[0m] Blind XSS: None detected\n")
			}

			fmt.Printf("  [\033[95m\u25b6\033[0m] Testing blind SSTI via OOB...\n")
			blindSSTI := exploit.DetectBlindSSTI(target, core.CFG.Auth)
			if len(blindSSTI) > 0 {
				fmt.Printf("  [\033[31m!\033[0m] Blind SSTI: %d confirmed via OOB callback\n", len(blindSSTI))
				for _, bs := range blindSSTI {
					vulnResults = append(vulnResults, map[string]interface{}{
						"type": "blind_ssti", "param": bs.Param, "severity": bs.Severity,
					})
				}
			} else {
				fmt.Printf("  [\033[36m+\033[0m] Blind SSTI: None detected\n")
			}
		}
	}

	var ssrfResults []scanner.SSRFResult
	var sstiResults []scanner.SSTIResult
	var cmdInjectResults []scanner.CmdInjectResult
	var smugglingResults []scanner.SmugglingResult
	var nosqlResults []scanner.NoSQLResult
	var ldapResults []scanner.LDAPResult
	var crlfResults []scanner.CRLFResult
	var idorResults []scanner.IDORResult
	var raceResults []scanner.RaceResult
	var fileUploadResults []scanner.FileUploadResult
	var ppResults []scanner.ProtoPollutionResult
	var hppResults []scanner.HPPResult
	var deserializeResults []scanner.DeserializeResult
	var ognlResults []scanner.OGNLResult
	var cacheDeceptionResults []scanner.CacheDeceptionResult
	var webdavResults []scanner.WebDAVResult
	var xpathResults []scanner.XPathResult
	var ssiResults []scanner.SSIResult
	var httproxyResults []scanner.HTTPoxyResult
	var clickjackResults []scanner.ClickjackResult
	var dnsRebindResults []scanner.DNSRebindResult
	var jsonpResults []scanner.JSONPResult
	var crossDomainResults []scanner.CrossDomainResult
	var samlResults []scanner.SAMLResult
	var adResults *scanner.ADResults
	var dbResults *scanner.DBResults
	var apiVulns []exploit.APIVuln
	var jwtResultsAdv []exploit.JWTAttackResult
	var oauthVulns []exploit.OAuthVuln
	var graphqlVulns []exploit.GraphQLVuln
	var cloudVulns []scanner.CloudVuln
	var containerVulns []scanner.ContainerVuln
	var bizlogicVulns []exploit.BizLogicVuln
	var bankingVulns []exploit.BankingVuln
	var enterpriseVulns []exploit.EnterpriseAuthVuln
	var adVulns []exploit.ADVuln
	var memoryVulns []exploit.MemoryVuln
	var pthResults []exploit.PassTheHashResult
	var log4jVulns []scanner.Log4jVuln
	var atoVulns []exploit.ATOVuln
	var oauthDeepVulns []exploit.OAuthDeepVuln
	var http2Vulns []exploit.HTTP2Vuln
	var wafBypassResults []exploit.WAFBypassResult
	var loginResults []scanner.AuthScanResult
	var grpcResults *scanner.GRPCResults
	var cachePoisonVulns []exploit.CachePoisonVuln
	var secondOrderResults []scanner.SecondOrderResult
	var jsReport *scanner.JSAnalysisReport
	var dbReport *exploit.DBExploitReport
	var openapiReport *scanner.OpenAPIScanReport
	var cvssResults *core.CVSSResult
	var postExploitResults *exploit.SimplePostExploitResult
	var nucleiResults *scanner.NucleiReport
	var mobileReport *scanner.MobileScanReport
	var cspmReport *scanner.CSPMReport

	if deepArg {
		fmt.Printf("  [\033[95m\u25b6\033[0m] Testing SSRF...\n")
		ssrfResults = scanner.DetectSSRF(target, core.CFG.Timeout)
		if len(ssrfResults) > 0 {
			fmt.Printf("  [\033[31m!\033[0m] SSRF: %d potential vulnerabilities\n", len(ssrfResults))
		} else {
			fmt.Printf("  [\033[36m+\033[0m] SSRF: None detected\n")
		}

		fmt.Printf("  [\033[95m\u25b6\033[0m] Testing SSTI...\n")
		sstiResults = scanner.DetectSSTI(target, core.CFG.Timeout)
		if len(sstiResults) > 0 {
			fmt.Printf("  [\033[31m!\033[0m] SSTI: %d potential vulnerabilities\n", len(sstiResults))
		} else {
			fmt.Printf("  [\033[36m+\033[0m] SSTI: None detected\n")
		}

		fmt.Printf("  [\033[95m\u25b6\033[0m] Testing command injection...\n")
		cmdInjectResults = scanner.DetectCmdInjection(target, core.CFG.Timeout)
		if len(cmdInjectResults) > 0 {
			fmt.Printf("  [\033[31m!\033[0m] Command injection: %d potential vulnerabilities\n", len(cmdInjectResults))
		} else {
			fmt.Printf("  [\033[36m+\033[0m] Command injection: None detected\n")
		}

		fmt.Printf("  [\033[95m\u25b6\033[0m] Testing HTTP request smuggling...\n")
		smugglingResults = scanner.DetectSmuggling(target, core.CFG.Timeout)
		if len(smugglingResults) > 0 {
			for _, s := range smugglingResults {
				fmt.Printf("  [\033[31m!\033[0m] Request smuggling: %s detected\n", s.Type)
			}
		} else {
			fmt.Printf("  [\033[36m+\033[0m] Request smuggling: None detected\n")
		}

		fmt.Printf("  [\033[95m\u25b6\033[0m] Testing NoSQL injection...\n")
		nosqlResults = scanner.DetectNoSQL(target, core.CFG.Timeout)
		if len(nosqlResults) > 0 {
			fmt.Printf("  [\033[31m!\033[0m] NoSQL injection: %d potential vulnerabilities\n", len(nosqlResults))
		} else {
			fmt.Printf("  [\033[36m+\033[0m] NoSQL injection: None detected\n")
		}

		fmt.Printf("  [\033[95m\u25b6\033[0m] Testing LDAP injection...\n")
		ldapResults = scanner.DetectLDAP(target, core.CFG.Timeout)
		if len(ldapResults) > 0 {
			fmt.Printf("  [\033[31m!\033[0m] LDAP injection: %d potential vulnerabilities\n", len(ldapResults))
		} else {
			fmt.Printf("  [\033[36m+\033[0m] LDAP injection: None detected\n")
		}

		fmt.Printf("  [\033[95m\u25b6\033[0m] Testing CRLF injection...\n")
		crlfResults = scanner.DetectCRLF(target, core.CFG.Timeout)
		if len(crlfResults) > 0 {
			fmt.Printf("  [\033[31m!\033[0m] CRLF injection: %d vulnerabilities\n", len(crlfResults))
			for _, c := range crlfResults {
				fmt.Printf("       %s via %s\n", c.Type, c.Param)
			}
		} else {
			fmt.Printf("  [\033[36m+\033[0m] CRLF injection: None detected\n")
		}

		fmt.Printf("  [\033[95m\u25b6\033[0m] Testing IDOR...\n")
		idorResults = scanner.DetectIDOR(target, core.CFG.Timeout)
		if len(idorResults) > 0 {
			fmt.Printf("  [\033[31m!\033[0m] IDOR: %d potential vulnerabilities\n", len(idorResults))
		} else {
			fmt.Printf("  [\033[36m+\033[0m] IDOR: None detected\n")
		}

		if authAArg != "" && authBArg != "" {
			fmt.Printf("  [\033[95m\u25b6\033[0m] Testing logic flaws (IDOR + price manipulation)...\n")
			authA := core.AuthContext{Headers: map[string]string{"Authorization": "Bearer " + authAArg}}
			authB := core.AuthContext{Headers: map[string]string{"Authorization": "Bearer " + authBArg}}
			logicVulns, logicErr := exploit.DetectLogic(target, authA, authB)
			if logicErr != nil {
				fmt.Printf("       Error: %v\n", logicErr)
			} else if len(logicVulns) > 0 {
				fmt.Printf("  [\033[31m!\033[0m] Logic flaws: %d found\n", len(logicVulns))
				for _, lv := range logicVulns {
					fmt.Printf("       [%s] %s (param: %s, severity: %s)\n", lv.Type, lv.URL, lv.Param, lv.Severity)
				}
			} else {
				fmt.Printf("  [\033[36m+\033[0m] Logic flaws: None detected\n")
			}
		}

		fmt.Printf("  [\033[95m\u25b6\033[0m] Testing race conditions...\n")
		raceResults = scanner.TestRaceCondition(target, core.CFG.Timeout)
		if len(raceResults) > 0 {
			fmt.Printf("  [\033[31m!\033[0m] Race conditions: %d potential\n", len(raceResults))
		} else {
			fmt.Printf("  [\033[36m+\033[0m] Race conditions: None detected\n")
		}

		fmt.Printf("  [\033[95m\u25b6\033[0m] Testing file upload...\n")
		fileUploadResults = scanner.TestFileUpload(target, core.CFG.Timeout)
		if len(fileUploadResults) > 0 {
			fmt.Printf("  [\033[31m!\033[0m] File upload: %d vulnerable endpoints\n", len(fileUploadResults))
		} else {
			fmt.Printf("  [\033[36m+\033[0m] File upload: None detected\n")
		}

		fmt.Printf("  [\033[95m\u25b6\033[0m] Testing prototype pollution...\n")
		ppResults = scanner.DetectProtoPollution(target, core.CFG.Timeout)
		if len(ppResults) > 0 {
			fmt.Printf("  [\033[31m!\033[0m] Prototype pollution: %d potential\n", len(ppResults))
		} else {
			fmt.Printf("  [\033[36m+\033[0m] Prototype pollution: None detected\n")
		}

		fmt.Printf("  [\033[95m\u25b6\033[0m] Testing HTTP parameter pollution...\n")
		hppResults = scanner.DetectHPP(target, core.CFG.Timeout, core.CFG.Auth)
		if len(hppResults) > 0 {
			fmt.Printf("  [\033[31m!\033[0m] HPP: %d potential vulnerabilities\n", len(hppResults))
		} else {
			fmt.Printf("  [\033[36m+\033[0m] HPP: None detected\n")
		}

		fmt.Printf("  [\033[95m\u25b6\033[0m] Testing insecure deserialization...\n")
		deserializeResults = scanner.DetectInsecureDeserialization(target, core.CFG.Timeout)
		if len(deserializeResults) > 0 {
			fmt.Printf("  [\033[31m!\033[0m] Insecure deserialization: %d potential\n", len(deserializeResults))
		} else {
			fmt.Printf("  [\033[36m+\033[0m] Insecure deserialization: None detected\n")
		}

		fmt.Printf("  [\033[95m\u25b6\033[0m] Testing OGNL/EL injection...\n")
		ognlResults = scanner.DetectOGNL(target, core.CFG.Timeout)
		if len(ognlResults) > 0 {
			fmt.Printf("  [\033[31m!\033[0m] OGNL/EL injection: %d potential\n", len(ognlResults))
		} else {
			fmt.Printf("  [\033[36m+\033[0m] OGNL/EL injection: None detected\n")
		}

		fmt.Printf("  [\033[95m\u25b6\033[0m] Testing cache deception...\n")
		cacheDeceptionResults = scanner.DetectCacheDeception(target, core.CFG.Timeout)
		if len(cacheDeceptionResults) > 0 {
			fmt.Printf("  [\033[33m!\033[0m] Cache deception: %d potential\n", len(cacheDeceptionResults))
		} else {
			fmt.Printf("  [\033[36m+\033[0m] Cache deception: None detected\n")
		}

		fmt.Printf("  [\033[95m\u25b6\033[0m] Scanning WebDAV...\n")
		webdavResults = scanner.DetectWebDAV(target, core.CFG.Timeout)
		if len(webdavResults) > 0 {
			fmt.Printf("  [\033[33m!\033[0m] WebDAV: %d enabled endpoints\n", len(webdavResults))
			for _, w := range webdavResults {
				fmt.Printf("       %s %s (%d)\n", w.Method, w.URL, w.Status)
			}
		} else {
			fmt.Printf("  [\033[36m+\033[0m] WebDAV: None detected\n")
		}

		fmt.Printf("  [\033[95m\u25b6\033[0m] Testing XPath injection...\n")
		xpathResults = scanner.DetectXPath(target, core.CFG.Timeout)
		if len(xpathResults) > 0 {
			fmt.Printf("  [\033[31m!\033[0m] XPath injection: %d potential\n", len(xpathResults))
		} else {
			fmt.Printf("  [\033[36m+\033[0m] XPath injection: None detected\n")
		}

		fmt.Printf("  [\033[95m\u25b6\033[0m] Testing SSI injection...\n")
		ssiResults = scanner.DetectSSI(target, core.CFG.Timeout)
		if len(ssiResults) > 0 {
			fmt.Printf("  [\033[31m!\033[0m] SSI injection: %d potential\n", len(ssiResults))
		} else {
			fmt.Printf("  [\033[36m+\033[0m] SSI injection: None detected\n")
		}

		fmt.Printf("  [\033[95m\u25b6\033[0m] Testing HTTPoxy attack vector...\n")
		httproxyResults = scanner.DetectHTTPoxy(target, core.CFG.Timeout)
		if len(httproxyResults) > 0 {
			fmt.Printf("  [\033[31m!\033[0m] HTTPoxy: %d potential vulnerabilities\n", len(httproxyResults))
		} else {
			fmt.Printf("  [\033[36m+\033[0m] HTTPoxy: None detected\n")
		}

		fmt.Printf("  [\033[95m\u25b6\033[0m] Testing clickjacking...\n")
		clickjackResults = scanner.DetectClickjacking(target, core.CFG.Timeout)
		if len(clickjackResults) > 0 {
			fmt.Printf("  [\033[33m!\033[0m] Clickjacking: %d vulnerable pages\n", len(clickjackResults))
		} else {
			fmt.Printf("  [\033[36m+\033[0m] Clickjacking: Protected\n")
		}

		fmt.Printf("  [\033[95m\u25b6\033[0m] Testing DNS rebinding...\n")
		dnsRebindResults = scanner.DetectDNSRebinding(target, core.CFG.Timeout)
		if len(dnsRebindResults) > 0 {
			for _, d := range dnsRebindResults {
				if d.Vulnerable {
					fmt.Printf("  [\033[31m!\033[0m] DNS rebinding: %s\n", d.Evidence)
				}
			}
		} else {
			fmt.Printf("  [\033[36m+\033[0m] DNS rebinding: Not vulnerable\n")
		}

		fmt.Printf("  [\033[95m\u25b6\033[0m] Checking JSONP abuse...\n")
		jsonpResults = scanner.DetectJSONPAbuse(target, core.CFG.Timeout)
		if len(jsonpResults) > 0 {
			fmt.Printf("  [\033[31m!\033[0m] JSONP abuse: %d vulnerable endpoints\n", len(jsonpResults))
		} else {
			fmt.Printf("  [\033[36m+\033[0m] JSONP abuse: None detected\n")
		}

		fmt.Printf("  [\033[95m\u25b6\033[0m] Checking cross-domain policies...\n")
		crossDomainResults = scanner.DetectCrossDomainPolicies(target, core.CFG.Timeout)
		if len(crossDomainResults) > 0 {
			for _, c := range crossDomainResults {
				if c.Permissive {
					fmt.Printf("  [\033[31m!\033[0m] Cross-domain policy: %s\n", c.Evidence)
				}
			}
		} else {
			fmt.Printf("  [\033[36m+\033[0m] Cross-domain policies: None found\n")
		}

		fmt.Printf("  [\033[95m\u25b6\033[0m] Testing SAML injection...\n")
		samlResults = scanner.DetectSAML(target, core.CFG.Timeout)
		if len(samlResults) > 0 {
			fmt.Printf("  [\033[31m!\033[0m] SAML: %d potential vulnerabilities\n", len(samlResults))
		} else {
			fmt.Printf("  [\033[36m+\033[0m] SAML: None detected\n")
		}

		fmt.Printf("  [\033[95m\u25b6\033[0m] Checking Active Directory security...\n")
		adResults = scanner.DetectAD(target, core.CFG.Timeout)
		if adResults != nil {
			if adResults.Summary.DCFound {
				fmt.Printf("  [\033[33m!\033[0m] AD Domain Controller detected\n")
			}
			if adResults.Summary.AnonymousLDAP {
				fmt.Printf("  [\033[31m!\033[0m] AD: Anonymous LDAP bind enabled - HIGH RISK\n")
			}
			if adResults.Summary.SmbSigningDisabled {
				fmt.Printf("  [\033[31m!\033[0m] AD: SMB signing not required - HIGH RISK\n")
			}
			if !adResults.Summary.DCFound && !adResults.Summary.AnonymousLDAP && !adResults.Summary.SmbSigningDisabled {
				fmt.Printf("  [\033[36m+\033[0m] AD: No critical issues found\n")
			}
		} else {
			fmt.Printf("  [\033[36m+\033[0m] AD: No domain controller services detected\n")
		}

		fmt.Printf("  [\033[95m\u25b6\033[0m] Checking database security...\n")
		dbResults = scanner.DetectDatabases(target, core.CFG.Timeout)
		if dbResults != nil {
			if dbResults.NoAuthCount > 0 {
				fmt.Printf("  [\033[31m!\033[0m] Databases without auth: %d - DATA BREACH RISK\n", dbResults.NoAuthCount)
			}
			if dbResults.ExposedDBs > 0 {
				fmt.Printf("  [\033[33m!\033[0m] Exposed databases: %d total\n", dbResults.ExposedDBs)
			}
			if dbResults.NoAuthCount == 0 && dbResults.ExposedDBs > 0 {
				fmt.Printf("  [\033[36m+\033[0m] Databases require authentication\n")
			}
		} else {
			fmt.Printf("  [\033[36m+\033[0m] Databases: No exposed database services\n")
		}

		if apiArg || deepArg {
			fmt.Printf("  [\033[95m\u25b6\033[0m] Testing API security...\n")
			apiVulns = exploit.DetectAPIVulns(target, core.CFG.Auth)
			if len(apiVulns) > 0 {
				critCount := 0
				for _, a := range apiVulns {
					if a.Severity == "critical" {
						critCount++
					}
				}
				fmt.Printf("  [\033[31m!\033[0m] API vulns: %d (critical: %d)\n", len(apiVulns), critCount)
				for _, a := range apiVulns {
					if a.Severity == "critical" || a.Severity == "high" {
						fmt.Printf("       [%s] %s %s - %s\n", a.Severity, a.Method, a.Endpoint, a.Detail)
					}
				}
			} else {
				fmt.Printf("  [\033[36m+\033[0m] API security: No issues found\n")
			}
		}

		if jwtArg || deepArg {
			fmt.Printf("  [\033[95m\u25b6\033[0m] Testing advanced JWT...\n")
			tokens := exploit.ExtractJWTs(target)
			tokenCount := 0
			for _, tok := range tokens {
				jResults := exploit.AnalyzeJWT(tok)
				if len(jResults) > 0 {
					jwtResultsAdv = append(jwtResultsAdv, jResults...)
					tokenCount++
				}
			}
			if len(jwtResultsAdv) > 0 {
				fmt.Printf("  [\033[31m!\033[0m] JWT issues: %d across %d tokens\n", len(jwtResultsAdv), tokenCount)
				for _, j := range jwtResultsAdv {
					fmt.Printf("       [%s] %s - %s\n", j.Severity, j.Attack, j.Detail)
				}
			} else {
				fmt.Printf("  [\033[36m+\033[0m] JWT: No advanced issues found\n")
			}
		}

		if oauthArg || deepArg {
			fmt.Printf("  [\033[95m\u25b6\033[0m] Testing OAuth 2.0 security...\n")
			oauthVulns = exploit.TestOAuthSecurity(target)
			oidcResults := exploit.TestOpenIDConnect(target)
			oauthVulns = append(oauthVulns, oidcResults...)
			tokenResults := exploit.TestOAuthTokenEndpoint(target, core.CFG.Auth)
			oauthVulns = append(oauthVulns, tokenResults...)
			credResults := exploit.TestOAuthClientCredentials(target, core.CFG.Auth)
			oauthVulns = append(oauthVulns, credResults...)
			if len(oauthVulns) > 0 {
				fmt.Printf("  [\033[31m!\033[0m] OAuth issues: %d\n", len(oauthVulns))
				for _, o := range oauthVulns {
					if o.Severity == "critical" || o.Severity == "high" {
						fmt.Printf("       [%s] %s - %s\n", o.Severity, o.Endpoint, o.Detail)
					}
				}
			} else {
				fmt.Printf("  [\033[36m+\033[0m] OAuth: No issues found\n")
			}
		}

		if graphqlArg || deepArg {
			fmt.Printf("  [\033[95m\u25b6\033[0m] Testing advanced GraphQL...\n")
			graphqlVulns = exploit.DetectGraphQL(target)
			if len(graphqlVulns) > 0 {
				fmt.Printf("  [\033[31m!\033[0m] GraphQL issues: %d\n", len(graphqlVulns))
				for _, g := range graphqlVulns {
					fmt.Printf("       [%s] %s - %s\n", g.Severity, g.Endpoint, g.Detail)
				}
			} else {
				fmt.Printf("  [\033[36m+\033[0m] GraphQL: None or protected\n")
			}
		}

		if cloudArg || deepArg {
			fmt.Printf("  [\033[95m\u25b6\033[0m] Testing cloud security...\n")
			cloudVulns = scanner.DetectCloudVulns(target)
			if len(cloudVulns) > 0 {
				fmt.Printf("  [\033[31m!\033[0m] Cloud issues: %d\n", len(cloudVulns))
				for _, c := range cloudVulns {
					fmt.Printf("       [%s] [%s] %s - %s\n", c.Severity, c.Provider, c.Endpoint, c.Detail)
				}
			} else {
				fmt.Printf("  [\033[36m+\033[0m] Cloud: No metadata endpoints accessible\n")
			}
		}

		if containerArg || deepArg {
			fmt.Printf("  [\033[95m\u25b6\033[0m] Testing container security...\n")
			containerVulns = scanner.DetectContainerVulns(target)
			if len(containerVulns) > 0 {
				fmt.Printf("  [\033[31m!\033[0m] Container issues: %d\n", len(containerVulns))
				for _, c := range containerVulns {
					if c.Severity == "critical" {
						fmt.Printf("  [\033[31m!\033[0m] [%s] %s - %s\n", c.Severity, c.Endpoint, c.Detail)
					}
				}
			} else {
				fmt.Printf("  [\033[36m+\033[0m] Container: No exposed services\n")
			}
		}

		if bizlogicArg || deepArg {
			fmt.Printf("  [\033[95m\u25b6\033[0m] Testing business logic...\n")
			bizlogicVulns = exploit.TestBusinessLogic(target, core.CFG.Auth)
			if len(bizlogicVulns) > 0 {
				fmt.Printf("  [\033[31m!\033[0m] Business logic flaws: %d\n", len(bizlogicVulns))
				for _, b := range bizlogicVulns {
					fmt.Printf("       [%s] %s - %s\n", b.Severity, b.Endpoint, b.Detail)
				}
			} else {
				fmt.Printf("  [\033[36m+\033[0m] Business logic: No flaws detected\n")
			}
		}

		if bankingArg || deepArg || pythonArg {
			fmt.Printf("  [\033[95m\u25b6\033[0m] Testing banking security (PCI/SWIFT)...\n")
			bankingVulns = exploit.TestBankingSecurity(target, core.CFG.Auth)
			if len(bankingVulns) > 0 {
				fmt.Printf("  [\033[31m!\033[0m] Banking issues: %d\n", len(bankingVulns))
				for _, b := range bankingVulns {
					pciInfo := ""
					if b.PCI != "" {
						pciInfo = " PCI:" + b.PCI
					}
					swiftInfo := ""
					if b.SWIFT != "" {
						swiftInfo = " SWIFT:" + b.SWIFT
					}
					fmt.Printf("       [%s] %s - %s%s%s\n", b.Severity, b.Endpoint, b.Detail, pciInfo, swiftInfo)
				}
			} else {
				fmt.Printf("  [\033[36m+\033[0m] Banking: No issues found\n")
			}
		}

		if pythonArg {
			fmt.Printf("  [\033[95m\u25b6\033[0m] Running multi-language Python plugins...\n")
			bankingPluginResults := scanner.RunBankingScan(target)
			if bankingPluginResults.Total() > 0 {
				pluginTotal := bankingPluginResults.Total()
				pluginCrit := bankingPluginResults.CriticalCount()
				pluginHigh := bankingPluginResults.HighCount()
				fmt.Printf("  [\033[33m!\033[0m] Python Banking Plugin: %d issues (%d critical, %d high)\n", pluginTotal, pluginCrit, pluginHigh)
				for _, issue := range bankingPluginResults.BankingEndpoints {
					fmt.Printf("       [%s] Banking: %s - %s\n", issue.Severity, issue.Endpoint, issue.Detail)
				}
				for _, issue := range bankingPluginResults.PCICompliance {
					fmt.Printf("       [%s] PCI: %s - %s\n", issue.Severity, issue.Endpoint, issue.Detail)
				}
				for _, issue := range bankingPluginResults.SWIFTSecurity {
					fmt.Printf("       [%s] SWIFT: %s - %s\n", issue.Severity, issue.Endpoint, issue.Detail)
				}
				for _, issue := range bankingPluginResults.TransferSecurity {
					fmt.Printf("       [%s] Transfer: %s - %s\n", issue.Severity, issue.Endpoint, issue.Detail)
				}
				for _, issue := range bankingPluginResults.CardSecurity {
					fmt.Printf("       [%s] Card: %s - %s\n", issue.Severity, issue.Endpoint, issue.Detail)
				}
				for _, issue := range bankingPluginResults.FraudDetection {
					fmt.Printf("       [%s] Fraud: %s - %s\n", issue.Severity, issue.Endpoint, issue.Detail)
				}
			} else {
				fmt.Printf("  [\033[36m+\033[0m] Python Banking Plugin: No issues found\n")
			}

			enterprisePluginResults := scanner.RunEnterpriseScan(target)
			if enterprisePluginResults.Total() > 0 {
				fmt.Printf("  [\033[33m!\033[0m] Python Enterprise Plugin: %d issues\n", enterprisePluginResults.Total())
				for _, issue := range enterprisePluginResults.SSRFDeep {
					fmt.Printf("       [%s] SSRF Deep: %s - %s\n", issue.Severity, issue.Endpoint, issue.Detail)
				}
				for _, issue := range enterprisePluginResults.JWTSecurity {
					fmt.Printf("       [%s] JWT: %s - %s\n", issue.Severity, issue.Endpoint, issue.Detail)
				}
				for _, issue := range enterprisePluginResults.Log4j {
					fmt.Printf("       [%s] Log4j: %s - %s\n", issue.Severity, issue.Endpoint, issue.Detail)
				}
				for _, issue := range enterprisePluginResults.WAFBypass {
					fmt.Printf("       [%s] WAF Bypass: %s - %s\n", issue.Severity, issue.Endpoint, issue.Detail)
				}
			} else {
				fmt.Printf("  [\033[36m+\033[0m] Python Enterprise Plugin: No issues found\n")
			}
		}

		if enterpriseAuthArg || deepArg {
			fmt.Printf("  [\033[95m\u25b6\033[0m] Testing enterprise auth (SAML/LDAP/ADFS)...\n")
			enterpriseVulns = exploit.TestEnterpriseAuth(target, core.CFG.Auth)
			if len(enterpriseVulns) > 0 {
				fmt.Printf("  [\033[31m!\033[0m] Enterprise auth issues: %d\n", len(enterpriseVulns))
				for _, e := range enterpriseVulns {
					std := ""
					if e.Standard != "" {
						std = " (" + e.Standard + ")"
					}
					fmt.Printf("       [%s]%s %s - %s\n", e.Severity, std, e.Endpoint, e.Detail)
				}
			} else {
				fmt.Printf("  [\033[36m+\033[0m] Enterprise auth: No issues found\n")
			}
		}

		if adArg || deepArg {
			fmt.Printf("  [\033[95m\u25b6\033[0m] Testing Active Directory exploitation...\n")
			adVulns = exploit.PerformADEnumeration(target)
			if len(adVulns) > 0 {
				critCount := 0
				for _, a := range adVulns {
					if a.Severity == "critical" {
						critCount++
					}
				}
				fmt.Printf("  [\033[31m!\033[0m] AD issues: %d (critical: %d)\n", len(adVulns), critCount)
				for _, a := range adVulns {
					if a.Severity == "critical" || a.Severity == "high" {
						fmt.Printf("       [%s] %s - %s\n", a.Severity, a.Type, a.Detail)
						if a.Command != "" {
							fmt.Printf("       \u2514\u2500 cmd: %s\n", a.Command)
						}
					}
				}
			} else {
				fmt.Printf("  [\033[36m+\033[0m] AD: No exploitation vectors found\n")
			}

			pthResults = exploit.GeneratePTHCommands(target)
			if len(pthResults) > 0 {
				fmt.Printf("  [\033[33m!\033[0m] Pass-the-Hash commands generated for %d protocols\n", len(pthResults))
			}

			dcAdCheck := exploit.CheckADAuthentication(target)
			fmt.Printf("       %s\n", dcAdCheck.Detail)
		}

		if memoryArg || deepArg {
			fmt.Printf("  [\033[95m\u25b6\033[0m] Testing memory corruption vulnerabilities...\n")
			memoryVulns = exploit.DetectMemoryCorruption(target)
			if len(memoryVulns) > 0 {
				critCount := 0
				for _, m := range memoryVulns {
					if m.Severity == "critical" {
						critCount++
					}
				}
				fmt.Printf("  [\033[31m!\033[0m] Memory corruption issues: %d (critical: %d)\n", len(memoryVulns), critCount)
				for _, m := range memoryVulns {
					if m.Severity == "critical" || m.Severity == "high" {
						fmt.Printf("       [%s] %s on %s - %s\n", m.Severity, m.Type, m.Param, m.Evidence)
					}
				}
			} else {
				fmt.Printf("  [\033[36m+\033[0m] Memory corruption: No crashes detected\n")
			}
		}

		if log4jArg || deepArg {
			fmt.Printf("  [\033[95m\u25b6\033[0m] Testing Log4Shell (CVE-2021-44228)...\n")
			log4jVulns = scanner.DetectLog4j(target)
			if len(log4jVulns) > 0 {
				critCount := 0
				for _, l := range log4jVulns {
					if l.Severity == "critical" {
						critCount++
					}
				}
				fmt.Printf("  [\033[31m!\033[0m] Log4j issues: %d (critical: %d)\n", len(log4jVulns), critCount)
				for _, l := range log4jVulns {
					if l.Severity == "critical" || l.Severity == "high" {
						cveInfo := ""
						if l.CVE != "" {
							cveInfo = " [" + l.CVE + "]"
						}
						fmt.Printf("       [%s]%s %s - %s\n", l.Severity, cveInfo, l.Param, l.Evidence)
					}
				}
			} else {
				fmt.Printf("  [\033[36m+\033[0m] Log4j: Not vulnerable to Log4Shell\n")
			}
		}

		if atoArg || deepArg {
			fmt.Printf("  [\033[95m\u25b6\033[0m] Testing Account Takeover vectors...\n")
			atoVulns = exploit.PerformATOChecks(target, core.CFG.Auth)
			if len(atoVulns) > 0 {
				critCount := 0
				for _, a := range atoVulns {
					if a.Severity == "critical" {
						critCount++
					}
				}
				fmt.Printf("  [\033[31m!\033[0m] ATO issues: %d (critical: %d)\n", len(atoVulns), critCount)
				for _, a := range atoVulns {
					if a.Severity == "critical" || a.Severity == "high" {
						fmt.Printf("       [%s] %s - %s\n", a.Severity, a.Type, a.Detail)
					}
				}
			} else {
				fmt.Printf("  [\033[36m+\033[0m] ATO: No account takeover vectors found\n")
			}
		}

		if oauthDeepArg || deepArg {
			fmt.Printf("  [\033[95m\u25b6\033[0m] Testing deep OAuth 2.0...\n")
			oauthDeepVulns = exploit.TestOAuthDeep(target, core.CFG.Auth)
			if len(oauthDeepVulns) > 0 {
				critCount := 0
				for _, o := range oauthDeepVulns {
					if o.Severity == "critical" {
						critCount++
					}
				}
				fmt.Printf("  [\033[31m!\033[0m] Deep OAuth issues: %d (critical: %d)\n", len(oauthDeepVulns), critCount)
				for _, o := range oauthDeepVulns {
					if o.Severity == "critical" || o.Severity == "high" {
						owasp := ""
						if o.OWASP != "" {
							owasp = " [" + o.OWASP + "]"
						}
						fmt.Printf("       [%s]%s %s - %s\n", o.Severity, owasp, o.Type, o.Detail)
					}
				}
			} else {
				fmt.Printf("  [\033[36m+\033[0m] Deep OAuth: No issues found\n")
			}
		}

		if http2Arg || deepArg {
			fmt.Printf("  [\033[95m\u25b6\033[0m] Testing HTTP/2 attacks...\n")
			http2Vulns = exploit.DetectHTTP2Attacks(target)
			if len(http2Vulns) > 0 {
				critCount := 0
				for _, h := range http2Vulns {
					if h.Severity == "critical" {
						critCount++
					}
				}
				fmt.Printf("  [\033[31m!\033[0m] HTTP/2 issues: %d (critical: %d)\n", len(http2Vulns), critCount)
				for _, h := range http2Vulns {
					cveInfo := ""
					if h.CVE != "" {
						cveInfo = " [" + h.CVE + "]"
					}
					fmt.Printf("       [%s]%s %s\n", h.Severity, cveInfo, h.Detail)
				}
			} else {
				fmt.Printf("  [\033[36m+\033[0m] HTTP/2: No vulnerabilities detected\n")
			}
		}

		if wafBypassArg || deepArg {
			fmt.Printf("  [\033[95m\u25b6\033[0m] Testing WAF bypass techniques...\n")
			wafType := exploit.DetectWAFType(target)
			if wafType != "" {
				fmt.Printf("  [\033[33m!\033[0m] WAF detected: %s\n", wafType)
			} else {
				fmt.Printf("  [\033[36m+\033[0m] No WAF detected\n")
			}

			testPayloads := []string{
				"' OR '1'='1", "<script>alert(1)</script>",
				"../../etc/passwd", "${jndi:ldap://test/a}",
				"1;cat /etc/passwd", "1|cat /etc/passwd",
			}
			wafBypassResults = exploit.TestWAFBypass(target, testPayloads)
			if len(wafBypassResults) > 0 {
				successCount := 0
				for _, w := range wafBypassResults {
					if w.Success {
						successCount++
					}
				}
				fmt.Printf("  [\033[31m!\033[0m] WAF bypass results: %d total (%d successful bypasses)\n", len(wafBypassResults), successCount)
				for _, w := range wafBypassResults {
					if w.Success {
						origLen := len(w.Original)
						if origLen > 30 {
							origLen = 30
						}
						fmt.Printf("       [BYPASS] %s via %s - %s\n", w.Technique, w.Param, w.Original[:origLen])
					}
				}
			} else {
				fmt.Printf("  [\033[36m+\033[0m] WAF bypass: No bypass techniques succeeded\n")
			}
		}

		if authLoginArg || deepArg {
			fmt.Printf("  [\033[95m\u25b6\033[0m] Testing authenticated access...\n")
			loginResults = scanner.DetectLoginForms(target)
			if len(loginResults) > 0 {
				loggedIn := 0
				for _, l := range loginResults {
					if l.LoggedIn {
						loggedIn++
					}
				}
				fmt.Printf("  [\033[31m!\033[0m] Login forms: %d found (%d successfully logged in)\n", len(loginResults), loggedIn)
				for _, l := range loginResults {
					status := "\033[36m+\033[0m"
					if l.LoggedIn {
						status = "\033[32m\u2713\033[0m"
					}
					fmt.Printf("       [%s] %s (user:%s, pass:%s)\n", status, l.LoginURL, l.UsernameField, l.PasswordField)
				}
			} else {
				fmt.Printf("  [\033[36m+\033[0m] Auth: No login forms found\n")
			}
		}

		if grpcArg || deepArg {
			fmt.Printf("  [\033[95m\u25b6\033[0m] Testing gRPC/Protobuf services...\n")
			grpcResults = scanner.DetectGRPC(target)
			if grpcResults != nil && len(grpcResults.Results) > 0 {
				vulnCount := 0
				critCount := 0
				for _, r := range grpcResults.Results {
					if r.Detected {
						vulnCount++
					}
					if r.Severity == "critical" {
						critCount++
					}
				}
				fmt.Printf("  [\033[31m!\033[0m] gRPC issues: %d (critical: %d), services: %d\n", vulnCount, critCount, len(grpcResults.ServicesFound))
				for _, r := range grpcResults.Results {
					if r.Detected && r.Severity != "low" {
						fmt.Printf("       [%s] %s - %s\n", r.Severity, r.Issue, r.Detail)
					}
				}
			} else {
				fmt.Printf("  [\033[36m+\033[0m] gRPC: No services detected\n")
			}
		}

		if cachePoisonDeepArg || deepArg {
			fmt.Printf("  [\033[95m\u25b6\033[0m] Testing cache poisoning vectors...\n")
			cachePoisonVulns = exploit.TestCachePoisonDeep(target)
			if len(cachePoisonVulns) > 0 {
				critCount := 0
				for _, c := range cachePoisonVulns {
					if c.Severity == "critical" {
						critCount++
					}
				}
				fmt.Printf("  [\033[31m!\033[0m] Cache poisoning issues: %d (critical: %d)\n", len(cachePoisonVulns), critCount)
				for _, c := range cachePoisonVulns {
					if c.Severity == "critical" || c.Severity == "high" {
						extra := ""
						if c.HeaderUsed != "" {
							extra = " [" + c.HeaderUsed + "]"
						}
						fmt.Printf("       [%s]%s %s - %s\n", c.Severity, extra, c.Type, c.Detail)
					}
				}
			} else {
				fmt.Printf("  [\033[36m+\033[0m] Cache poisoning: No vulnerabilities found\n")
			}
		}

		if secondOrderArg || deepArg {
			fmt.Printf("  [\033[95m\u25b6\033[0m] Testing second-order/stored injections...\n")
			secondOrderResults = scanner.DetectSecondOrderInjections(target)
			if len(secondOrderResults) > 0 {
				fmt.Printf("  [\033[31m!\033[0m] Second-order injections: %d found\n", len(secondOrderResults))
				for _, s := range secondOrderResults {
					if s.Detected {
						payloadLen := len(s.Payload)
						if payloadLen > 30 {
							payloadLen = 30
						}
						fmt.Printf("       [%s] %s - %s\n", s.Type, s.Payload[:payloadLen], s.Detail)
					}
				}
			} else {
				fmt.Printf("  [\033[36m+\033[0m] Second-order: No stored injections detected\n")
			}
		}

		if jsArg || deepArg {
			fmt.Printf("  [\033[95m\u25b6\033[0m] Analyzing JavaScript & DOM...\n")
			jsReport = scanner.AnalyzeJS(target)
			if jsReport != nil && len(jsReport.Results) > 0 {
				critCount := 0
				for _, r := range jsReport.Results {
					if r.Detected && r.Severity == "critical" {
						critCount++
					}
				}
				fmt.Printf("  [\033[31m!\033[0m] JS issues: %d (critical: %d), hidden APIs: %d, sensitive: %d\n",
					len(jsReport.Results), critCount, jsReport.TotalHiddenAPIs, len(jsReport.SensitiveExposures))
				for _, r := range jsReport.Results {
					if r.Detected && (r.Severity == "critical" || r.Severity == "high") {
						detailLen := len(r.Detail)
						if detailLen > 80 {
							detailLen = 80
						}
						fmt.Printf("       [%s] %s - %s\n", r.Severity, r.Issue, r.Detail[:detailLen])
					}
				}
				if len(jsReport.HiddenAPIs) > 0 {
					fmt.Printf("       [i] Sample hidden APIs:\n")
					for i, api := range jsReport.HiddenAPIs {
						if i >= 5 {
							break
						}
						fmt.Printf("           %s\n", api)
					}
				}
			} else {
				fmt.Printf("  [\033[36m+\033[0m] JS: No issues found (or no JS detected)\n")
			}
		}

		if dbExploitArg || deepArg {
			fmt.Printf("  [\033[95m\u25b6\033[0m] Testing database exploitation...\n")
			dbReport = exploit.DetectAndExploitDB(target)
			if dbReport != nil && len(dbReport.Vulns) > 0 {
				critCount := 0
				for _, v := range dbReport.Vulns {
					if v.Severity == "critical" {
						critCount++
					}
				}
				fmt.Printf("  [\033[31m!\033[0m] DB issues: %d (critical: %d), DB: %s, rows: %d\n",
					len(dbReport.Vulns), critCount, dbReport.DBVersion, dbReport.RowsExtracted)
				for _, v := range dbReport.Vulns {
					if v.Severity == "critical" || v.Severity == "high" {
						detailLen := len(v.Detail)
						if detailLen > 80 {
							detailLen = 80
						}
						fmt.Printf("       [%s] %s - %s\n", v.Severity, v.Issue, v.Detail[:detailLen])
					}
				}
				tablesCount := len(dbReport.TablesFound)
				if tablesCount > 5 {
					tablesCount = 5
				}
				if len(dbReport.TablesFound) > 0 {
					fmt.Printf("       [i] Tables found: %s\n", strings.Join(dbReport.TablesFound[:tablesCount], ", "))
				}
			} else {
				fmt.Printf("  [\033[36m+\033[0m] DB: No SQL injection detected\n")
			}
		}

		if openapiArg || deepArg {
			fmt.Printf("  [\033[95m\u25b6\033[0m] Analyzing OpenAPI/Swagger spec...\n")
			openapiReport = scanner.AnalyzeOpenAPI(target)
			if openapiReport != nil && openapiReport.TotalEndpoints > 0 {
				critCount := 0
				for _, v := range openapiReport.Vulns {
					if v.Severity == "critical" {
						critCount++
					}
				}
				fmt.Printf("  [\033[31m!\033[0m] OpenAPI: %d endpoints, %d vulns (critical: %d), auth: %d\n",
					openapiReport.TotalEndpoints, len(openapiReport.Vulns), critCount, openapiReport.AuthEndpoints)
				if openapiReport.Title != "" {
					fmt.Printf("       [i] API: %s v%s (%s)\n", openapiReport.Title, openapiReport.Version, openapiReport.SpecVersion)
				}
				for _, v := range openapiReport.Vulns {
					if v.Severity == "critical" || v.Severity == "high" {
						detailLen := len(v.Detail)
						if detailLen > 80 {
							detailLen = 80
						}
						fmt.Printf("       [%s] %s %s - %s\n", v.Severity, v.Method, v.Endpoint, v.Detail[:detailLen])
					}
				}
			} else {
				fmt.Printf("  [\033[36m+\033[0m] OpenAPI: No spec found\n")
			}
		}

		if nucleiArg || deepArg {
			fmt.Printf("  [\033[95m\u25b6\033[0m] Running Nuclei templates...\n")
			nucleiResults = scanner.RunNucleiTemplates(target)
			if nucleiResults != nil {
				if nucleiResults.NucleiFound {
					fmt.Printf("  [\033[36m+\033[0m] Nuclei binary found - %d templates run\n", nucleiResults.TotalTemplates)
				} else {
					fmt.Printf("  [\033[36m+\033[0m] Nuclei binary not found - using built-in templates\n")
				}
				if len(nucleiResults.Results) > 0 {
					fmt.Printf("  [\033[31m!\033[0m] Nuclei: %d findings (C:%d H:%d M:%d L:%d)\n",
						len(nucleiResults.Results), nucleiResults.CriticalCount, nucleiResults.HighCount,
						nucleiResults.MediumCount, nucleiResults.LowCount)
					for _, r := range nucleiResults.Results {
						if r.Severity == "critical" || r.Severity == "high" {
							matchedLen := len(r.Matched)
							if matchedLen > 60 {
								matchedLen = 60
							}
							fmt.Printf("       [%s] %s - %s\n", r.Severity, r.Name, r.Matched[:matchedLen])
						}
					}
				} else {
					fmt.Printf("  [\033[36m+\033[0m] Nuclei: No findings\n")
				}
			}
		}

		if postExploitArg || deepArg {
			fmt.Printf("  [\033[95m\u25b6\033[0m] Running post-exploitation...\n")
			postExploitResults = exploit.RunPostExploit(target)
			if postExploitResults != nil {
				fmt.Printf("  [\033[36m+\033[0m] Post-exploit: %d credentials, %d system info, %d network, %d processes, %d browser entries\n",
					len(postExploitResults.Credentials), len(postExploitResults.SystemInfo),
					len(postExploitResults.NetworkInfo), len(postExploitResults.Processes),
					len(postExploitResults.BrowserData))
				if postExploitResults.CredentialFiles > 0 {
					fmt.Printf("  [\033[31m!\033[0m] Post-exploit: %d credential files found\n", postExploitResults.CredentialFiles)
				}
				if postExploitResults.DockerAccess {
					fmt.Printf("  [\033[31m!\033[0m] Post-exploit: Docker socket accessible\n")
				}
				if postExploitResults.SudoNoPassword {
					fmt.Printf("  [\033[31m!\033[0m] Post-exploit: Passwordless sudo available\n")
				}
				for _, c := range postExploitResults.Credentials {
					if c.Severity == "critical" || c.Severity == "high" {
						detailLen := len(c.Detail)
						if detailLen > 50 {
							detailLen = 50
						}
						fmt.Printf("       [%s] %s: %s\n", c.Severity, c.Type, c.Detail[:detailLen])
					}
				}
			}
		}

		if mobileArg || deepArg {
			fmt.Printf("  [\033[95m\u25b6\033[0m] Analyzing mobile security...\n")
			mobileReport = scanner.AnalyzeMobileSecurity(target)
			if mobileReport != nil && len(mobileReport.Results) > 0 {
				fmt.Printf("  [\033[31m!\033[0m] Mobile: %d issues (secrets: %d, endpoints: %d)\n",
					len(mobileReport.Results), mobileReport.HardcodedSecrets, mobileReport.TotalEndpoints)
				for _, r := range mobileReport.Results {
					if r.Severity == "critical" || r.Severity == "high" {
						detailLen := len(r.Detail)
						if detailLen > 70 {
							detailLen = 70
						}
						fmt.Printf("       [%s] %s - %s\n", r.Severity, r.Type, r.Detail[:detailLen])
					}
				}
			} else {
				fmt.Printf("  [\033[36m+\033[0m] Mobile: No mobile-specific issues found\n")
			}
		}

		if cspmArg || deepArg {
			fmt.Printf("  [\033[95m\u25b6\033[0m] Scanning cloud security posture...\n")
			cspmReport = scanner.RunCSPMScan(target)
			if cspmReport != nil && len(cspmReport.Results) > 0 {
				fmt.Printf("  [\033[31m!\033[0m] CSPM: %d issues (%d critical, providers: %s)\n",
					len(cspmReport.Results), cspmReport.IamIssues, strings.Join(cspmReport.Providers, ", "))
				for _, r := range cspmReport.Results {
					if r.Severity == "critical" || r.Severity == "high" {
						detailLen := len(r.Detail)
						if detailLen > 70 {
							detailLen = 70
						}
						fmt.Printf("       [%s] [%s] %s\n", r.Severity, r.Provider, r.Detail[:detailLen])
					}
				}
			} else {
				fmt.Printf("  [\033[36m+\033[0m] CSPM: No cloud posture issues found\n")
			}
		}
	}

	if adArg || deepArg {
		fmt.Printf("  [\033[95m\u25b6\033[0m] Running AD exploitation phases...\n")
		session.PhaseAD()
		if len(session.PhaseADResults) > 0 {
			fmt.Printf("  [\033[31m!\033[0m] AD exploitation: %d findings\n", len(session.PhaseADResults))
			for _, r := range session.PhaseADResults {
				fmt.Printf("       [%s] %s - %s\n", r.Severity, r.Type, r.Detail)
			}
		}
		session.PhaseCloudPivot()
		if len(session.PhaseCloudPivotResults) > 0 {
			fmt.Printf("  [\033[33m!\033[0m] Cloud pivot: %d findings\n", len(session.PhaseCloudPivotResults))
			for _, r := range session.PhaseCloudPivotResults {
				fmt.Printf("       [%s] %s/%s - %s\n", r.Severity, r.Provider, r.Service, r.Detail)
			}
		}
		session.PhaseEvasion()
		if len(session.PhaseEvasionResults) > 0 {
			fmt.Printf("  [\033[33m!\033[0m] Evasion assessment: %d findings\n", len(session.PhaseEvasionResults))
		}
		session.PhaseML()
		if session.PhaseMLResults != nil {
			fmt.Printf("  [\033[36m+\033[0m] ML analysis: WAF=%s (%.0f%%), payload=%s (%.0f%%)\n",
				session.PhaseMLResults.WAFName, session.PhaseMLResults.WAFConfidence*100,
				session.PhaseMLResults.PayloadType, session.PhaseMLResults.PayloadScore*100)

			if session.PhaseMLResults.WAFMLBypass != nil {
				fmt.Printf("  [\033[35m+\033[0m] ML WAF bypass: class=%d (%s), confidence=%.2f\n",
					session.PhaseMLResults.MLBypassClass,
					session.PhaseMLResults.WAFMLBypass.WAFNameForClass(session.PhaseMLResults.MLBypassClass),
					session.PhaseMLResults.MLBypassConf)
				bypassLen := len(session.PhaseMLResults.MLBypassPayload)
				if bypassLen > 80 {
					bypassLen = 80
				}
				if session.PhaseMLResults.MLBypassPayload != "" {
					fmt.Printf("  [\033[35m+\033[0m] ML generated bypass: %s\n",
						session.PhaseMLResults.MLBypassPayload[:bypassLen])
				}
			}
		}
	}

	fmt.Printf("  [\033[95m\u25b6\033[0m] Testing host header injection...\n")
	hostHeaderResults := scanner.TestHostHeaderInjection(target, core.CFG.Timeout)
	if len(hostHeaderResults) > 0 {
		fmt.Printf("  [\033[31m!\033[0m] Host header injection: %d vulnerable\n", len(hostHeaderResults))
	} else {
		fmt.Printf("  [\033[36m+\033[0m] Host header injection: None detected\n")
	}

	fmt.Printf("  [\033[95m\u25b6\033[0m] Searching backup files...\n")
	backupResults := scanner.FindBackupFiles(target, core.CFG.Timeout)
	if len(backupResults) > 0 {
		fmt.Printf("  [\033[33m!\033[0m] Backup files: %d exposed\n", len(backupResults))
		for _, b := range backupResults {
			fmt.Printf("       %s (%s)\n", b.URL, b.Type)
		}
	} else {
		fmt.Printf("  [\033[36m+\033[0m] Backup files: None found\n")
	}

	fmt.Printf("  [\033[95m\u25b6\033[0m] Checking Git repository exposure...\n")
	gitLeakResults := scanner.DetectGitLeak(target, core.CFG.Timeout)
	if len(gitLeakResults) > 0 {
		for _, g := range gitLeakResults {
			fmt.Printf("  [\033[31m!\033[0m] Git repo exposed: %d files accessible\n", g.Files)
			if len(g.Branches) > 0 {
				fmt.Printf("       Branches: %s\n", strings.Join(g.Branches, ", "))
			}
		}
	} else {
		fmt.Printf("  [\033[36m+\033[0m] Git exposure: None detected\n")
	}

	duration := int(time.Since(startTime).Seconds())
	riskScore := len(vulnResults)*10 + len(ports)*2 + len(wafs)*15 + len(dirResults)*2

	if sslResult != nil && sslResult.Expired {
		riskScore += 10
	}
	if sslResult != nil && sslResult.SelfSigned {
		riskScore += 5
	}

	takeoverVulnCount := 0
	for _, t := range takeoverResults {
		if t.Vulnerable {
			takeoverVulnCount++
		}
	}
	riskScore += takeoverVulnCount * 25

	if emailResult != nil {
		riskScore += (100 - emailResult.Score) / 5
	}

	for _, s := range s3Results {
		if s.Open {
			riskScore += 15
		}
	}

	for _, j := range jwtResults {
		if j.WeakAlg {
			riskScore += 15
		}
	}

	for _, o := range openRedirectResults {
		if o.Vulnerable {
			riskScore += 12
		}
	}

	for _, x := range xxeResults {
		if x.Detected {
			riskScore += 20
		}
	}

	for _, w := range wsResults {
		if w.Reachable {
			riskScore += 3
		}
	}

	for _, g := range graphqlResults {
		if g.Introspection {
			riskScore += 15
		}
	}

	if headerResult != nil {
		riskScore += (100 - headerResult.Score) / 10
	}

	for _, s := range ssrfResults {
		if s.Detected {
			riskScore += 20
		}
	}

	for _, s := range sstiResults {
		if s.Detected {
			riskScore += 18
		}
	}

	for _, c := range cmdInjectResults {
		if c.Detected {
			riskScore += 20
		}
	}

	for _, h := range hostHeaderResults {
		if h.Vulnerable {
			riskScore += 12
			if h.CachePoison {
				riskScore += 8
			}
		}
	}

	for _, b := range backupResults {
		if b.Found {
			riskScore += 8
		}
	}

	for _, g := range gitLeakResults {
		if g.Found {
			riskScore += 15
		}
	}

	for _, m := range httpMethodResults {
		if m.Dangerous && m.Allowed {
			riskScore += 10
		}
	}

	for _, c := range csrfResults {
		if c.Vulnerable {
			riskScore += 8
		}
	}

	for _, s := range serviceResults {
		if s.Auth != "" && strings.Contains(s.Auth, "No authentication") {
			riskScore += 12
		}
		if s.Auth != "" && strings.Contains(s.Auth, "RCE") {
			riskScore += 20
		}
	}

	for _, s := range smugglingResults {
		if s.Vulnerable {
			riskScore += 20
		}
	}

	for _, n := range nosqlResults {
		if n.Detected {
			riskScore += 18
		}
	}

	for _, l := range ldapResults {
		if l.Detected {
			riskScore += 15
		}
	}

	for _, c := range crlfResults {
		if c.Detected {
			riskScore += 12
		}
	}

	for _, i := range idorResults {
		if i.Detected {
			riskScore += 15
		}
	}

	for _, r := range raceResults {
		if r.Detected {
			riskScore += 10
		}
	}

	if cspResult != nil {
		riskScore += (100 - cspResult.Score) / 15
	}

	for _, c := range cachePoisonResults {
		if c.Vulnerable {
			riskScore += 12
		}
	}

	for _, c := range cloudResults {
		if c.Metadata {
			riskScore += 20
		}
	}

	for _, o := range oauthResults {
		if o.Vulnerable {
			riskScore += 15
		}
	}

	for _, f := range fileUploadResults {
		if f.Vulnerable {
			riskScore += 18
		}
	}

	for _, p := range ppResults {
		if p.Vulnerable {
			riskScore += 15
		}
	}

	for _, h := range hppResults {
		if h.Detected {
			riskScore += 8
		}
	}

	for _, d := range deserializeResults {
		if d.Detected {
			riskScore += 18
		}
	}

	for _, o := range ognlResults {
		if o.Detected {
			riskScore += 18
		}
	}

	for _, c := range cacheDeceptionResults {
		if c.Detected {
			riskScore += 10
		}
	}

	for _, w := range webdavResults {
		if w.Detected {
			riskScore += 10
		}
	}

	for _, x := range xpathResults {
		if x.Detected {
			riskScore += 12
		}
	}

	for _, s := range ssiResults {
		if s.Detected && s.Executable {
			riskScore += 15
		} else if s.Detected {
			riskScore += 5
		}
	}

	for _, h := range httproxyResults {
		if h.Detected {
			riskScore += 10
		}
	}

	for _, c := range clickjackResults {
		if c.Vulnerable {
			riskScore += 5
		}
	}

	for _, d := range dnsRebindResults {
		if d.Vulnerable {
			riskScore += 12
		}
	}

	for _, j := range jsonpResults {
		if j.Vulnerable {
			riskScore += 8
		}
	}

	for _, c := range crossDomainResults {
		if c.Permissive {
			riskScore += 8
		}
	}

	for _, s := range samlResults {
		if s.Detected {
			riskScore += 15
		}
	}

	if adResults != nil {
		if adResults.Summary.AnonymousLDAP {
			riskScore += 30
		}
		if adResults.Summary.SmbSigningDisabled {
			riskScore += 25
		}
		riskScore += adResults.Summary.RiskScore
	}

	if dbResults != nil {
		riskScore += dbResults.RiskScore
	}

	for _, a := range apiVulns {
		if a.Severity == "critical" {
			riskScore += 18
		} else if a.Severity == "high" {
			riskScore += 12
		}
	}

	for _, j := range jwtResultsAdv {
		if j.Severity == "critical" {
			riskScore += 20
		} else if j.Severity == "high" {
			riskScore += 12
		}
	}

	for _, o := range oauthVulns {
		if o.Severity == "critical" {
			riskScore += 18
		} else if o.Severity == "high" {
			riskScore += 12
		}
	}

	for _, g := range graphqlVulns {
		if g.Severity == "high" || g.Severity == "critical" {
			riskScore += 15
		}
	}

	for _, c := range cloudVulns {
		if c.Severity == "critical" {
			riskScore += 25
		} else if c.Severity == "high" {
			riskScore += 15
		}
	}

	for _, c := range containerVulns {
		if c.Severity == "critical" {
			riskScore += 22
		} else if c.Severity == "high" {
			riskScore += 12
		}
	}

	for _, b := range bizlogicVulns {
		if b.Severity == "critical" {
			riskScore += 18
		} else if b.Severity == "high" {
			riskScore += 10
		}
	}

	for _, b := range bankingVulns {
		if b.Severity == "critical" {
			riskScore += 25
		} else if b.Severity == "high" {
			riskScore += 15
		}
	}

	for _, e := range enterpriseVulns {
		if e.Severity == "critical" {
			riskScore += 22
		} else if e.Severity == "high" {
			riskScore += 14
		}
	}

	for _, a := range adVulns {
		if a.Severity == "critical" {
			riskScore += 25
		} else if a.Severity == "high" {
			riskScore += 15
		}
	}

	for _, m := range memoryVulns {
		if m.Severity == "critical" {
			riskScore += 20
		} else if m.Severity == "high" {
			riskScore += 12
		}
	}

	for _, l := range log4jVulns {
		if l.Severity == "critical" {
			riskScore += 30
		} else if l.Severity == "high" {
			riskScore += 15
		}
	}

	for _, a := range atoVulns {
		if a.Severity == "critical" {
			riskScore += 22
		} else if a.Severity == "high" {
			riskScore += 12
		}
	}

	for _, o := range oauthDeepVulns {
		if o.Severity == "critical" {
			riskScore += 20
		} else if o.Severity == "high" {
			riskScore += 10
		}
	}

	for _, h := range http2Vulns {
		if h.Severity == "critical" {
			riskScore += 25
		} else if h.Severity == "high" {
			riskScore += 12
		}
	}

	for _, w := range wafBypassResults {
		if w.Success {
			riskScore += 8
		}
	}

	for _, l := range loginResults {
		if l.LoggedIn {
			riskScore += 18
		}
	}

	if grpcResults != nil {
		for _, r := range grpcResults.Results {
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
	}

	for _, c := range cachePoisonVulns {
		if c.Severity == "critical" {
			riskScore += 25
		} else if c.Severity == "high" {
			riskScore += 14
		} else if c.Severity == "medium" {
			riskScore += 8
		}
	}

	for _, s := range secondOrderResults {
		if s.Detected {
			if s.Confidence >= 90 {
				riskScore += 22
			} else if s.Confidence >= 70 {
				riskScore += 14
			} else {
				riskScore += 8
			}
		}
	}

	if zoneTransferResult != nil && zoneTransferResult.Vulnerable {
		riskScore += 20
	}

	if jsReport != nil {
		for _, r := range jsReport.Results {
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
	}

	if dbReport != nil {
		for _, v := range dbReport.Vulns {
			switch v.Severity {
			case "critical":
				riskScore += 30
			case "high":
				riskScore += 18
			case "medium":
				riskScore += 10
			}
		}
	}

	if openapiReport != nil {
		for _, v := range openapiReport.Vulns {
			switch v.Severity {
			case "critical":
				riskScore += 25
			case "high":
				riskScore += 14
			case "medium":
				riskScore += 8
			}
		}
	}

	if postExploitResults != nil {
		riskScore += postExploitResults.CredentialFiles * 15
		if postExploitResults.DockerAccess {
			riskScore += 20
		}
		if postExploitResults.SudoNoPassword {
			riskScore += 18
		}
		for _, c := range postExploitResults.Credentials {
			switch c.Severity {
			case "critical":
				riskScore += 25
			case "high":
				riskScore += 14
			case "medium":
				riskScore += 8
			}
		}
	}

	if nucleiResults != nil {
		riskScore += nucleiResults.CriticalCount * 30
		riskScore += nucleiResults.HighCount * 18
		riskScore += nucleiResults.MediumCount * 10
		riskScore += nucleiResults.LowCount * 4
	}

	if cvssResults != nil {
		if cvssResults.Score >= 9.0 {
			riskScore += 30
		} else if cvssResults.Score >= 7.0 {
			riskScore += 20
		} else if cvssResults.Score >= 4.0 {
			riskScore += 10
		} else if cvssResults.Score >= 0.1 {
			riskScore += 4
		}
	}

	for _, c := range cookieResults {
		if c.Score < 50 {
			riskScore += 5
		}
	}

	if riskScore > 100 {
		riskScore = 100
	}
	riskLevel := "Info"
	if riskScore >= 80 {
		riskLevel = "Critical"
	} else if riskScore >= 60 {
		riskLevel = "High"
	} else if riskScore >= 40 {
		riskLevel = "Medium"
	} else if riskScore >= 20 {
		riskLevel = "Low"
	}

	if cvssArg || deepArg {
		criticalFound := 0
		highFound := 0
		mediumFound := 0
		lowFound := 0
		for _, v := range vulnResults {
			if vm, ok := v.(map[string]interface{}); ok {
				if sev, ok := vm["severity"].(string); ok {
					switch sev {
					case "critical":
						criticalFound++
					case "high":
						highFound++
					case "medium":
						mediumFound++
					case "low":
						lowFound++
					}
				}
			}
		}
		cvssResults = core.CalculateCVSSFromScan(riskScore, riskLevel, map[string]int{
			"critical": criticalFound,
			"high":     highFound,
			"medium":   mediumFound,
			"low":      lowFound,
		})
		if cvssResults != nil {
			fmt.Printf("  [\033[36m+\033[0m] CVSS v3.1: %.1f (%s) - Vector: %s\n",
				cvssResults.Score, cvssResults.Severity, cvssResults.VectorString)
		}
	}

	wafList := make([]interface{}, len(wafs))
	for i, w := range wafs {
		wafList[i] = map[string]interface{}{
			"name": w.Name, "certainty": w.Certainty,
		}
	}

	dirList := make([]interface{}, len(dirResults))
	for i, d := range dirResults {
		dirList[i] = map[string]interface{}{
			"url": d.URL, "status": d.Status, "size": d.Size, "title": d.Title,
		}
	}

	jsList := make([]interface{}, len(jsResults))
	for i, j := range jsResults {
		jsList[i] = map[string]interface{}{
			"url": j.URL, "endpoints": j.Endpoints, "secrets": j.Secrets,
		}
	}

	scanExtra = map[string]interface{}{
		"ssl":                 sslResult,
		"dirs":                dirList,
		"js":                  jsList,
		"shodan":              shodanResult,
		"virustotal":          vtResult,
		"securitytrails":      stResult,
		"email":               emailResult,
		"takeovers":           takeoverResults,
		"s3":                  s3Results,
		"jwt":                 jwtResults,
		"cms":                 cmsResults,
		"cdn":                 cdnResult,
		"cors":                corsResults,
		"ratelimit":           rateLimitResults,
		"security_headers":    headerResult,
		"open_redirect":       openRedirectResults,
		"xxe":                 xxeResults,
		"websocket":           wsResults,
		"graphql":             graphqlResults,
		"api_endpoints":       apiResults,
		"ssrf":                ssrfResults,
		"ssti":                sstiResults,
		"cmd_inject":          cmdInjectResults,
		"host_header":         hostHeaderResults,
		"backup":              backupResults,
		"git_leak":            gitLeakResults,
		"http_methods":        httpMethodResults,
		"csrf":                csrfResults,
		"services":            serviceResults,
		"smuggling":           smugglingResults,
		"nosql":               nosqlResults,
		"ldap":                ldapResults,
		"crlf":                crlfResults,
		"idor":                idorResults,
		"race":                raceResults,
		"csp":                 cspResult,
		"cache_poison":        cachePoisonResults,
		"cloud":               cloudResults,
		"oauth":               oauthResults,
		"file_upload":         fileUploadResults,
		"prototype_pollution": ppResults,
		"zone_transfer":       zoneTransferResult,
		"whois":               whoisResult,
		"cookies":             cookieResults,
		"hpp":                 hppResults,
		"deserialize":         deserializeResults,
		"ognl":                ognlResults,
		"cache_deception":     cacheDeceptionResults,
		"webdav":              webdavResults,
		"xpath":               xpathResults,
		"ssi":                 ssiResults,
		"httproxy":            httproxyResults,
		"clickjacking":        clickjackResults,
		"dns_rebind":          dnsRebindResults,
		"jsonp":               jsonpResults,
		"crossdomain":         crossDomainResults,
		"saml":                samlResults,
		"active_directory":    adResults,
		"databases":           dbResults,
		"cves":                cveMap,
		"api_security":        apiVulns,
		"jwt_advanced":        jwtResultsAdv,
		"oauth_advanced":      oauthVulns,
		"graphql_advanced":    graphqlVulns,
		"cloud_advanced":      cloudVulns,
		"container_advanced":  containerVulns,
		"business_logic":      bizlogicVulns,
		"banking_security":    bankingVulns,
		"enterprise_auth":     enterpriseVulns,
		"ad_exploitation":     adVulns,
		"memory_corruption":   memoryVulns,
		"pass_the_hash":       pthResults,
		"log4j":               log4jVulns,
		"account_takeover":    atoVulns,
		"oauth_deep":          oauthDeepVulns,
		"http2_attacks":       http2Vulns,
		"waf_bypass":          wafBypassResults,
		"auth_login":          loginResults,
		"grpc":                grpcResults,
		"cache_poison_deep":   cachePoisonVulns,
		"second_order":        secondOrderResults,
		"js_analysis":         jsReport,
		"db_exploit":          dbReport,
		"openapi":             openapiReport,
		"cvss":                cvssResults,
		"post_exploit":        postExploitResults,
		"nuclei":              nucleiResults,
		"iot":                 iotResult,
	}

	scanReport := &report.ScanReport{
		Tool:       "Alfannan",
		Version:    core.Version,
		Author:     "Ahmed Ayman",
		Team:       "Al-Wahsh-Lab",
		Target:     target,
		Generated:  time.Now().UTC().Format(time.RFC3339),
		Duration:   time.Since(startTime).Round(time.Second).String(),
		Ports:      portListFromPorts(ports),
		Subdomains: subNames,
		WAF:        wafList,
		Tech:       techs,
		RiskScore:  riskScore,
		RiskLevel:  riskLevel,
		Vulns:      vulnResults,
		Extra:      scanExtra,
	}

	complianceReport := report.GenerateComplianceReport(scanReport)
	if complianceReport != nil {
		if scanExtra == nil {
			scanExtra = make(map[string]interface{})
		}
		scanExtra["compliance"] = complianceReport
		scanReport.Extra = scanExtra
		fmt.Print(complianceReport.String())
	}

	jsonPath, _ := report.GenerateJSON(scanReport, core.CFG.OutputDir)
	htmlPath, _ := report.GenerateHTML(scanReport, core.CFG.OutputDir)
	txtPath, _ := report.GenerateTXT(scanReport, core.CFG.OutputDir)

	var pdfPath string
	if pdfArg {
		pdfResult := &report.ScanResult{
			Target:     target,
			Date:       time.Now(),
			Duration:   time.Since(startTime).Round(time.Second).String(),
			RiskScore:  riskScore,
			TotalVulns: len(vulnResults),
			Ports:      make([]string, len(ports)),
			WAFs:       make([]string, len(wafs)),
		}
		for i, p := range ports {
			pdfResult.Ports[i] = fmt.Sprintf("%d/%s", p.Port, p.Service)
		}
		for i, w := range wafs {
			pdfResult.WAFs[i] = fmt.Sprintf("%s (%d%%)", w.Name, w.Certainty)
		}
		for _, v := range vulnResults {
			if vm, ok := v.(map[string]interface{}); ok {
				entry := report.VulnEntry{
					Type:     fmt.Sprintf("%v", vm["type"]),
					Severity: fmt.Sprintf("%v", vm["severity"]),
					Detail:   fmt.Sprintf("%v", vm["param"]),
				}
				if u, ok := vm["url"]; ok {
					entry.URL = fmt.Sprintf("%v", u)
				}
				pdfResult.Vulns = append(pdfResult.Vulns, entry)
			}
		}
		pdfResult.Recommendations = []string{
			"Apply all missing security patches and updates immediately.",
			"Implement a Web Application Firewall (WAF) to protect against common attack vectors.",
			"Enforce HTTPS with strong TLS configuration across all subdomains.",
			"Fix all identified vulnerabilities according to their severity levels.",
			"Conduct regular security assessments and penetration testing.",
			"Implement proper input validation and output encoding to prevent injection attacks.",
			"Review and harden security headers (CSP, HSTS, X-Frame-Options, etc.).",
			"Enable comprehensive logging and monitoring for early threat detection.",
			"Establish a vulnerability management program with defined SLAs.",
			"Provide security awareness training for developers and system administrators.",
		}
		pdfPath = filepath.Join(core.CFG.OutputDir, fmt.Sprintf("alfannan_%s.pdf", sanitize(target)))
		if err := report.GeneratePDFReport(pdfResult, pdfPath); err != nil {
			fmt.Printf("  [\033[31m-\033[0m] PDF report error: %v\n", err)
			pdfPath = ""
		}
	}

	fmt.Printf("\n  [\033[36m\u2713\033[0m] Reports:\n")
	if jsonPath != "" {
		fmt.Printf("       JSON: %s\n", jsonPath)
	}
	if htmlPath != "" {
		fmt.Printf("       HTML: %s\n", htmlPath)
	}
	if txtPath != "" {
		fmt.Printf("       TXT:  %s\n", txtPath)
	}
	if pdfPath != "" {
		fmt.Printf("       PDF:  %s\n", pdfPath)
	}

	summary := map[string]int{
		"ports":     len(ports),
		"subs":      len(subdomains),
		"wafs":      len(wafs),
		"vulns":     len(vulnResults),
		"dirs":      len(dirResults),
		"js_files":  len(jsResults),
		"takeovers": takeoverVulnCount,
		"s3":        len(s3Results),
		"jwt":       len(jwtResults),
		"email_score": func() int {
			if emailResult != nil {
				return emailResult.Score
			}
			return 0
		}(),
		"critical":          riskScore,
		"apis":              len(apiResults),
		"graphql":           len(graphqlResults),
		"websockets":        len(wsResults),
		"redirects":         len(openRedirectResults),
		"xxe":               len(xxeResults),
		"ssrf":              len(ssrfResults),
		"ssti":              len(sstiResults),
		"cmd_inject":        len(cmdInjectResults),
		"host_header":       len(hostHeaderResults),
		"backup":            len(backupResults),
		"git_leak":          len(gitLeakResults),
		"smuggling":         len(smugglingResults),
		"nosql":             len(nosqlResults),
		"ldap":              len(ldapResults),
		"csrf":              csrfVulnCount,
		"dangerous_methods": dangerousCount,
		"services":          len(serviceResults),
		"crlf":              len(crlfResults),
		"idor":              len(idorResults),
		"race":              len(raceResults),
		"cache_poison":      len(cachePoisonResults),
		"cloud_providers":   len(cloudResults),
		"oauth":             len(oauthResults),
		"file_upload":       len(fileUploadResults),
		"proto_pollution":   len(ppResults),
		"zone_transfer": func() int {
			if zoneTransferResult != nil && zoneTransferResult.Vulnerable {
				return 1
			}
			return 0
		}(),
		"cookies":         len(cookieResults),
		"hpp":             len(hppResults),
		"deserialize":     len(deserializeResults),
		"ognl":            len(ognlResults),
		"cache_deception": len(cacheDeceptionResults),
		"webdav":          len(webdavResults),
		"xpath":           len(xpathResults),
		"ssi":             len(ssiResults),
		"httproxy":        len(httproxyResults),
		"clickjacking":    len(clickjackResults),
		"dns_rebind":      len(dnsRebindResults),
		"jsonp":           len(jsonpResults),
		"crossdomain":     len(crossDomainResults),
		"saml":            len(samlResults),
		"ad_dc": func() int {
			if adResults != nil && adResults.Summary.DCFound {
				return 1
			}
			return 0
		}(),
		"ad_anonymous_ldap": func() int {
			if adResults != nil && adResults.Summary.AnonymousLDAP {
				return 1
			}
			return 0
		}(),
		"ad_no_smb_signing": func() int {
			if adResults != nil && adResults.Summary.SmbSigningDisabled {
				return 1
			}
			return 0
		}(),
		"exposed_dbs": func() int {
			if dbResults != nil && dbResults.ExposedDBs > 0 {
				return 1
			}
			return 0
		}(),
		"db_no_auth": func() int {
			if dbResults != nil && dbResults.NoAuthCount > 0 {
				return 1
			}
			return 0
		}(),
		"api_vulns":           len(apiVulns),
		"jwt_advanced":        len(jwtResultsAdv),
		"oauth_vulns":         len(oauthVulns),
		"graphql_advanced":    len(graphqlVulns),
		"cloud_vulns":         len(cloudVulns),
		"container_vulns":     len(containerVulns),
		"bizlogic_vulns":      len(bizlogicVulns),
		"banking_vulns":       len(bankingVulns),
		"enterprise_auth_vulns": len(enterpriseVulns),
		"ad_vulns":             len(adVulns),
		"memory_vulns":         len(memoryVulns),
		"log4j_vulns":          len(log4jVulns),
		"ato_vulns":            len(atoVulns),
		"oauth_deep_vulns":     len(oauthDeepVulns),
		"http2_vulns":          len(http2Vulns),
		"waf_bypass_count":     len(wafBypassResults),
		"login_success": func() int {
			c := 0
			for _, l := range loginResults {
				if l.LoggedIn {
					c++
				}
			}
			return c
		}(),
		"grpc_vulns": func() int {
			c := 0
			if grpcResults != nil {
				for _, r := range grpcResults.Results {
					if r.Detected {
						c++
					}
				}
			}
			return c
		}(),
		"cache_poison_vulns": len(cachePoisonVulns),
		"second_order_vulns": len(secondOrderResults),
		"js_issues": func() int {
			c := 0
			if jsReport != nil {
				for _, r := range jsReport.Results {
					if r.Detected {
						c++
					}
				}
			}
			return c
		}(),
		"js_hidden_apis": func() int {
			if jsReport != nil {
				return jsReport.TotalHiddenAPIs
			}
			return 0
		}(),
		"db_vulns": func() int {
			if dbReport != nil {
				return len(dbReport.Vulns)
			}
			return 0
		}(),
		"openapi_endpoints": func() int {
			if openapiReport != nil {
				return openapiReport.TotalEndpoints
			}
			return 0
		}(),
		"nuclei_findings": func() int {
			if nucleiResults != nil {
				return len(nucleiResults.Results)
			}
			return 0
		}(),
		"post_exploit_creds": func() int {
			if postExploitResults != nil {
				return len(postExploitResults.Credentials)
			}
			return 0
		}(),
		"post_exploit_docker": func() int {
			if postExploitResults != nil && postExploitResults.DockerAccess {
				return 1
			}
			return 0
		}(),
		"post_exploit_sudo": func() int {
			if postExploitResults != nil && postExploitResults.SudoNoPassword {
				return 1
			}
			return 0
		}(),
		"cvss_score": func() int {
			if cvssResults != nil {
				return int(cvssResults.Score * 10)
			}
			return 0
		}(),
	}

	if deepArg && len(subdomains) > 0 {
		maxSubScan := 20
		subScanCount := len(subdomains)
		if subScanCount > maxSubScan {
			subScanCount = maxSubScan
			fmt.Printf("\n  [\033[95m\u25b6\033[0m] Too many subdomains (%d), scanning first %d\n", len(subdomains), maxSubScan)
		}
		fmt.Printf("\n  [\033[95m\u25b6\033[0m] Scanning %d subdomains as separate targets...\n", subScanCount)
		successCount := 0
		for i := 0; i < subScanCount; i++ {
			subTarget := subdomains[i].Domain
			if !strings.HasPrefix(subTarget, "http://") && !strings.HasPrefix(subTarget, "https://") {
				subTarget = "https://" + subTarget
			}
			fmt.Printf("\n  [\033[95m\u25b6\033[0m] Subdomain [%d/%d]: \033[96m%s\033[0m\n",
				i+1, subScanCount, subdomains[i].Domain)
			if err := scanTarget(subTarget, db, startTime); err != nil {
				fmt.Printf("  [\033[31m!\033[0m] Subdomain scan error: %v\n", err)
			} else {
				successCount++
			}
		}
		fmt.Printf("\n  [\033[36m\u2713\033[0m] Subdomain scans: %d/%d completed\n", successCount, subScanCount)
	}

	db.SaveScan(target, riskScore, riskLevel, duration, summary)

	printScanResults(scanResult)

	return nil
}
