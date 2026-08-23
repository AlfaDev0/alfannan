package cmd

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"alfannan/core"
	"alfannan/exploit"
	"alfannan/scanner"
)

func WebUIScan(target string, opts json.RawMessage, logFn func(string)) (int, string, interface{}) {
	var options struct {
		Deep    bool   `json:"deep"`
		All     bool   `json:"all"`
		Pwn     bool   `json:"pwn"`
		CVSS    bool   `json:"cvss"`
		Audit   bool   `json:"audit"`
		Exploit bool   `json:"exploit"`
		Lang    string `json:"lang"`
	}
	if opts != nil {
		json.Unmarshal(opts, &options)
	}

	addFinding := func(findingType, name, detail, severity string) map[string]interface{} {
		f := map[string]interface{}{
			"type": findingType, "name": name, "detail": detail, "severity": severity,
		}
		if options.Lang == "ar" {
			if arName, ok := arFindingNames[findingType]; ok {
				f["name_ar"] = arName
			}
			if arDetail, ok := arFindingDetails[findingType]; ok {
				f["detail_ar"] = arDetail
			}
			switch severity {
			case "critical":
				f["severity_ar"] = "حرج"
			case "high":
				f["severity_ar"] = "عالي"
			case "medium":
				f["severity_ar"] = "متوسط"
			case "low":
				f["severity_ar"] = "منخفض"
			case "info":
				f["severity_ar"] = "معلومات"
			}
		}
		return f
	}

	startTime := time.Now()
	findings := []map[string]interface{}{}
	riskScore := 0

	host := target
	host = strings.TrimPrefix(host, "https://")
	host = strings.TrimPrefix(host, "http://")
	host = strings.TrimSuffix(host, "/")

	targetURL := target
	if !strings.HasPrefix(targetURL, "http://") && !strings.HasPrefix(targetURL, "https://") {
		targetURL = "https://" + targetURL
	}

	logFn(fmt.Sprintf("Target: %s", targetURL))

	logFn("Resolving IP...")
	ip, err := scanner.ResolveHost(host)
	if err != nil {
		logFn(fmt.Sprintf("Resolve failed: %v", err))
	} else {
		logFn(fmt.Sprintf("IP: %s", ip))
		findings = append(findings, map[string]interface{}{
			"type": "info", "name": "Resolved IP", "detail": ip, "severity": "info",
		})
	}

	logFn("Enumerating DNS...")
	dnsResults := scanner.EnumerateDNS(host)
	if len(dnsResults.Records) > 0 {
		logFn(fmt.Sprintf("DNS: %d records", len(dnsResults.Records)))
	}

	logFn("Checking email security...")
	emailResult := scanner.CheckEmailSecurity(host)
	if emailResult != nil {
		findings = append(findings, map[string]interface{}{
			"type": "email", "name": "Email Security", "detail": fmt.Sprintf("Score: %d/100", emailResult.Score), "severity": "medium",
		})
		riskScore += (100 - emailResult.Score) / 5
		if len(emailResult.Issues) > 0 {
			for _, issue := range emailResult.Issues {
				logFn(fmt.Sprintf("Email issue: %s", issue))
			}
		}
	}

	logFn("Enumerating subdomains...")
	subdomains := scanner.EnumerateSubdomains(host, core.CFG)
	logFn(fmt.Sprintf("Subdomains: %d found", len(subdomains)))
	subNames := make([]interface{}, len(subdomains))
	for i, s := range subdomains {
		subNames[i] = s.Domain
	}
	if len(subdomains) > 0 {
		for _, s := range subdomains[:min(len(subdomains), 10)] {
			findings = append(findings, map[string]interface{}{
				"type": "subdomain", "name": s.Domain, "detail": "Discovered", "severity": "info",
			})
		}
	}

	logFn("Checking subdomain takeovers...")
	takeoverResults := scanner.CheckSubdomainTakeovers(subdomains, core.CFG.Timeout)
	takeoverVulnCount := 0
	for _, t := range takeoverResults {
		if t.Vulnerable {
			takeoverVulnCount++
		}
	}
	if takeoverVulnCount > 0 {
		logFn(fmt.Sprintf("Takeovers: %d vulnerable", takeoverVulnCount))
		riskScore += takeoverVulnCount * 25
	}

	logFn("Checking DNS zone transfer...")
	zoneTransferResult := scanner.CheckZoneTransfer(host, core.CFG.Timeout)
	if zoneTransferResult != nil && zoneTransferResult.Vulnerable {
		logFn("DNS zone transfer VULNERABLE")
		riskScore += 20
	}

	logFn("WHOIS lookup...")
	whoisResult := scanner.WHOISLookup(host, core.CFG.Timeout)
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
			logFn(fmt.Sprintf("WHOIS: %s", info))
		}
	}

	logFn("Discovering CDN origin...")
	cdnResult := scanner.DiscoverOrigin(targetURL, core.CFG.Timeout)
	if cdnResult != nil && cdnResult.OriginFound {
		logFn(fmt.Sprintf("CDN origin exposed: %s", cdnResult.OriginIP))
		riskScore += 10
	}

	logFn("Detecting WAF...")
	wafs := scanner.DetectWAF(targetURL, core.CFG.Timeout)
	if len(wafs) > 0 {
		for _, w := range wafs {
			logFn(fmt.Sprintf("WAF: %s (%d%%)", w.Name, w.Certainty))
		}
		riskScore += len(wafs) * 15
	}

	logFn("Detecting technologies...")
	techs := scanner.DetectTechnologies(targetURL, core.CFG.Timeout)
	if len(techs) > 0 {
		for _, t := range techs[:min(len(techs), 5)] {
			findings = append(findings, map[string]interface{}{
				"type": "tech", "name": t.Name, "detail": t.Version, "severity": "info",
			})
		}
	}

	logFn("Fingerprinting CMS...")
	cmsResults := scanner.FingerprintCMS(targetURL, core.CFG.Timeout)
	if len(cmsResults) > 0 {
		for _, c := range cmsResults {
			ver := c.Version
			if ver == "" {
				ver = "detected"
			}
			logFn(fmt.Sprintf("CMS: %s (%s)", c.Name, ver))
		}
	}

	logFn("Checking security headers...")
	headerResult := scanner.CheckSecurityHeaders(targetURL, core.CFG.Timeout)
	if headerResult != nil {
		logFn(fmt.Sprintf("Security Headers Grade: %s (%d/100)", headerResult.Grade, headerResult.Score))
		findings = append(findings, map[string]interface{}{
			"type": "headers", "name": "Security Headers", "detail": fmt.Sprintf("Grade %s (%d/100)", headerResult.Grade, headerResult.Score), "severity": "medium",
		})
		riskScore += (100 - headerResult.Score) / 10
	}

	logFn("Discovering APIs...")
	apiResults := scanner.DiscoverAPIs(targetURL, core.CFG.Timeout)
	if len(apiResults) > 0 {
		logFn(fmt.Sprintf("API endpoints: %d", len(apiResults)))
		for _, a := range apiResults[:min(len(apiResults), 5)] {
			findings = append(findings, map[string]interface{}{
				"type": "api", "name": a.Type, "detail": a.URL, "severity": "info",
			})
		}
	}

	logFn("Scanning ports...")
	var ports []scanner.PortResult
	if ip != "" {
		ports, err = scanner.ScanPorts(ip, core.CFG)
		if err != nil {
			logFn(fmt.Sprintf("Port scan error: %v", err))
		} else {
			logFn(fmt.Sprintf("Open ports: %d", len(ports)))
			riskScore += len(ports) * 2
			portList := make([]interface{}, len(ports))
			for i, p := range ports {
				portList[i] = p.Port
				findings = append(findings, map[string]interface{}{
					"type": "port", "name": fmt.Sprintf("Port %d", p.Port), "detail": p.Service, "severity": "info",
				})
			}
			hasHTTPS := false
			for _, p := range ports {
				if p.Port == 443 {
					hasHTTPS = true
					break
				}
			}
			if hasHTTPS {
				logFn("Scanning SSL...")
				sslResult := scanner.ScanSSL(ip, 443, core.CFG.Timeout)
				if sslResult != nil {
					if sslResult.Expired {
						riskScore += 10
						findings = append(findings, map[string]interface{}{
							"type": "ssl", "name": "SSL Certificate", "detail": "EXPIRED", "severity": "high",
						})
					}
					if sslResult.SelfSigned {
						riskScore += 5
					}
				}
			}
		}
	}

	logFn("Evaluating CSP...")
	cspResult := scanner.EvaluateCSP(targetURL, core.CFG.Timeout)
	if cspResult != nil {
		logFn(fmt.Sprintf("CSP Grade: %s (%d/100)", cspResult.Grade, cspResult.Score))
		if cspResult.UnsafeInline || cspResult.WildcardSources {
			riskScore += 10
		}
		riskScore += (100 - cspResult.Score) / 15
	}

	logFn("Detecting cloud environment...")
	if ip != "" {
		cloudResults := scanner.DetectCloudEnvironment(ip, targetURL, core.CFG.Timeout)
		for _, c := range cloudResults {
			if c.Metadata {
				riskScore += 20
				findings = append(findings, map[string]interface{}{
					"type": "cloud", "name": c.Provider, "detail": "Metadata accessible", "severity": "critical",
				})
			}
		}
	}

	logFn("Checking OAuth...")
	oauthResults := scanner.DetectOAuthMisconfig(targetURL, core.CFG.Timeout)
	for _, o := range oauthResults {
		if o.Vulnerable {
			riskScore += 15
			findings = append(findings, map[string]interface{}{
				"type": "oauth", "name": "OAuth Misconfiguration", "detail": o.Endpoint, "severity": "high",
			})
		}
	}

	logFn("Testing HTTP methods...")
	httpMethodResults := scanner.TestHTTPMethods(targetURL, core.CFG.Timeout)
	for _, m := range httpMethodResults {
		if m.Dangerous && m.Allowed {
			riskScore += 10
			findings = append(findings, map[string]interface{}{
				"type": "http", "name": fmt.Sprintf("Dangerous Method: %s", m.Method), "detail": fmt.Sprintf("Status %d", m.Status), "severity": "medium",
			})
		}
	}

	logFn("Checking CSRF...")
	csrfResults := scanner.DetectCSRF(targetURL, core.CFG.Timeout)
	for _, c := range csrfResults {
		if c.Vulnerable {
			riskScore += 8
		}
	}

	logFn("Scanning services...")
	if ip != "" {
		serviceResults := scanner.ScanServices(ip, core.CFG.Timeout)
		for _, s := range serviceResults {
			if s.Auth != "" && strings.Contains(s.Auth, "No authentication") {
				riskScore += 12
			}
		}
	}

	logFn("Fuzzing directories...")
	dirResults := scanner.DirFuzz(targetURL, nil, core.CFG.Threads, core.CFG.Timeout)
	logFn(fmt.Sprintf("Directories found: %d", len(dirResults)))
	riskScore += len(dirResults) * 2

	logFn("Testing cache poisoning...")
	cachePoisonResults := scanner.DetectCachePoisoning(targetURL, core.CFG.Timeout)
	for _, c := range cachePoisonResults {
		if c.Vulnerable {
			riskScore += 12
		}
	}

	logFn("Analyzing cookies...")
	cookieResults := scanner.AnalyzeCookies(targetURL, core.CFG.Timeout)
	for _, c := range cookieResults {
		if c.Score < 50 {
			riskScore += 5
		}
	}

	var vulnResults []interface{}
	if options.Exploit || options.Deep {
		exploitTypes := []string{"sqli", "lfi", "xss"}
		logFn(fmt.Sprintf("Running exploit modules: %v", exploitTypes))
		results, err := exploit.RunExploit(targetURL, exploitTypes, core.CFG.Auth)
		if err != nil {
			logFn(fmt.Sprintf("Exploit error: %v", err))
		} else if results != nil && results.Total() > 0 {
			logFn(fmt.Sprintf("Vulnerabilities: %d (Critical: %d, High: %d)", results.Total(), results.CriticalCount(), results.HighCount()))
			for _, v := range results.SQLi {
				vulnResults = append(vulnResults, addFinding("sqli", v.Param, "SQL Injection", v.Severity))
			}
			for _, v := range results.LFI {
				vulnResults = append(vulnResults, addFinding("lfi", v.Param, "File Inclusion", v.Severity))
			}
			for _, v := range results.XSS {
				vulnResults = append(vulnResults, addFinding("xss", v.Param, "Cross-Site Scripting", v.Severity))
			}
		} else {
			logFn("No vulnerabilities detected")
		}
	}

	if options.Deep {
		logFn("Testing SSRF...")
		ssrfResults := scanner.DetectSSRF(targetURL, core.CFG.Timeout)
		for _, s := range ssrfResults {
			if s.Detected {
				riskScore += 20
			}
		}

		logFn("Testing SSTI...")
		sstiResults := scanner.DetectSSTI(targetURL, core.CFG.Timeout)
		for _, s := range sstiResults {
			if s.Detected {
				riskScore += 18
			}
		}

		logFn("Testing command injection...")
		cmdInjectResults := scanner.DetectCmdInjection(targetURL, core.CFG.Timeout)
		for _, c := range cmdInjectResults {
			if c.Detected {
				riskScore += 20
			}
		}

		logFn("Testing open redirects...")
		openRedirectResults := scanner.ScanOpenRedirect(targetURL, core.CFG.Timeout)
		for _, o := range openRedirectResults {
			if o.Vulnerable {
				riskScore += 12
			}
		}

		logFn("Testing XXE...")
		xxeResults := scanner.ScanXXE(targetURL, core.CFG.Timeout)
		for _, x := range xxeResults {
			if x.Detected {
				riskScore += 20
			}
		}

		logFn("Testing request smuggling...")
		smugglingResults := scanner.DetectSmuggling(targetURL, core.CFG.Timeout)
		for _, s := range smugglingResults {
			if s.Vulnerable {
				riskScore += 20
			}
		}

		logFn("Testing NoSQL injection...")
		nosqlResults := scanner.DetectNoSQL(targetURL, core.CFG.Timeout)
		for _, n := range nosqlResults {
			if n.Detected {
				riskScore += 18
			}
		}

		logFn("Testing LDAP injection...")
		ldapResults := scanner.DetectLDAP(targetURL, core.CFG.Timeout)
		for _, l := range ldapResults {
			if l.Detected {
				riskScore += 15
			}
		}

		logFn("Testing CRLF injection...")
		crlfResults := scanner.DetectCRLF(targetURL, core.CFG.Timeout)
		for _, c := range crlfResults {
			if c.Detected {
				riskScore += 12
			}
		}

		logFn("Testing IDOR...")
		idorResults := scanner.DetectIDOR(targetURL, core.CFG.Timeout)
		for _, i := range idorResults {
			if i.Detected {
				riskScore += 15
			}
		}

		logFn("Testing race conditions...")
		raceResults := scanner.TestRaceCondition(targetURL, core.CFG.Timeout)
		for _, r := range raceResults {
			if r.Detected {
				riskScore += 10
			}
		}

		logFn("Testing file upload...")
		fileUploadResults := scanner.TestFileUpload(targetURL, core.CFG.Timeout)
		for _, f := range fileUploadResults {
			if f.Vulnerable {
				riskScore += 18
			}
		}

		logFn("Testing prototype pollution...")
		ppResults := scanner.DetectProtoPollution(targetURL, core.CFG.Timeout)
		for _, p := range ppResults {
			if p.Vulnerable {
				riskScore += 15
			}
		}

		logFn("Checking clickjacking...")
		clickjackResults := scanner.DetectClickjacking(targetURL, core.CFG.Timeout)
		for _, c := range clickjackResults {
			if c.Vulnerable {
				riskScore += 5
			}
		}

		logFn("Scanning S3 buckets...")
		s3Results := scanner.FindS3Buckets(targetURL, core.CFG.Timeout)
		for _, s := range s3Results {
			if s.Open {
				riskScore += 15
			}
		}

		logFn("Scanning JWT tokens...")
		jwtResults := scanner.ScanJWT(targetURL, core.CFG.Timeout)
		for _, j := range jwtResults {
			if j.WeakAlg {
				riskScore += 15
			}
		}

		logFn("Checking CORS...")
		corsResults := scanner.ScanCORS(targetURL, core.CFG.Timeout)
		for _, c := range corsResults {
			if c.Vulnerable {
				riskScore += 10
			}
		}

		logFn("Checking GraphQL...")
		graphqlResults := scanner.CheckGraphQL(targetURL, core.CFG.Timeout)
		for _, g := range graphqlResults {
			if g.Introspection {
				riskScore += 15
			}
		}

		logFn("Testing host header injection...")
		hostHeaderResults := scanner.TestHostHeaderInjection(targetURL, core.CFG.Timeout)
		for _, h := range hostHeaderResults {
			if h.Vulnerable {
				riskScore += 12
			}
		}

		logFn("Checking backup files...")
		backupResults := scanner.FindBackupFiles(targetURL, core.CFG.Timeout)
		for _, b := range backupResults {
			if b.Found {
				riskScore += 8
			}
		}

		logFn("Checking Git exposure...")
		gitLeakResults := scanner.DetectGitLeak(targetURL, core.CFG.Timeout)
		for _, g := range gitLeakResults {
			if g.Found {
				riskScore += 15
			}
		}
	}

	for _, v := range vulnResults {
		if vm, ok := v.(map[string]interface{}); ok {
			riskScore += 10
			findings = append(findings, vm)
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

	duration := int(time.Since(startTime).Seconds())
	logFn(fmt.Sprintf("Scan complete: %ds | Risk Score: %d/100 (%s)", duration, riskScore, riskLevel))

	result := map[string]interface{}{
		"risk_score": riskScore,
		"risk_level": riskLevel,
		"duration":   fmt.Sprintf("%ds", duration),
		"findings":   findings,
		"subdomains": subNames,
		"ports":      ports,
		"techs":      techs,
	}

	if options.Lang == "ar" {
		result["risk_level_ar"] = arRiskLevels[riskLevel]
	}

	return riskScore, riskLevel, result
}

var arFindingNames = map[string]string{
	"info":       "معلومات",
	"sqli":       "حقن SQL",
	"xss":        "XSS",
	"lfi":        "تضمين ملفات",
	"rfi":        "تضمين ملفات عن بعد",
	"ssrf":       "تزوير من الخادم",
	"ssti":       "حقن القوالب",
	"xxe":        "الكيانات الخارجية",
	"cmd":        "حقن أوامر",
	"port":       "منفذ مفتوح",
	"subdomain":  "نطاق فرعي",
	"tech":       "تقنية",
	"api":        "API",
	"cloud":      "سحابة",
	"ssl":        "SSL/TLS",
	"headers":    "رؤوس أمنية",
	"email":      "البريد الإلكتروني",
	"oauth":      "OAuth",
	"http":       "HTTP",
	"cors":       "CORS",
}

var arFindingDetails = map[string]string{
	"sqli":   "ثغرة حقن SQL في الباراميتر - يمكن استخراج قاعدة البيانات",
	"xss":    "ثغرة XSS - يمكن تنفيذ سكريبتات ضارة في المتصفح",
	"lfi":    "ثغرة تضمين ملفات - يمكن قراءة ملفات الخادم الحساسة",
	"ssrf":   "ثغرة تزوير من الخادم - يمكن الوصول لخدمات داخلية",
	"xxe":    "ثغرة الكيانات الخارجية - يمكن قراءة ملفات الخادم",
	"cmd":    "ثغرة حقن أوامر - يمكن تنفيذ أوامر على الخادم",
	"port":   "منفذ مفتوح يمكن استغلاله للوصول للخادم",
}

var arRiskLevels = map[string]string{
	"Critical": "حرج - خطر شديد",
	"High":     "عالي - خطر كبير",
	"Medium":   "متوسط - خطر متوسط",
	"Low":      "منخفض - خطر بسيط",
	"Info":     "معلومات - لا يوجد خطر",
}
