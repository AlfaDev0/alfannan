package scanner

import (
	"sync"
	"time"

	"alfannan/core"
	"alfannan/evasion"
	"alfannan/exploit"
	"alfannan/ml"
)

type ScanSession struct {
	Target    string
	IP        string
	StartTime time.Time
	Duration  time.Duration
	Client    *core.HTTPClient
	Deep      bool
	Exploit   []string

	DNS          DNSResult
	Subdomains   []SubdomainResult
	Takeovers    []TakeoverResult
	ZoneTransfer *ZoneTransferResult
	Whois        *WHOISResult
	CDN          *CDNResult
	WAFs         []WAFResult
	Techs        []TechResult
	CMS          []CMSResult
	SecurityHdrs *HeadersReport
	CSP          *CSPResult
	APIs         []APIResult
	Ports        []PortResult
	SSL          *SSLResult
	Cookies      []CookieResult
	OAuth        []OAuthResult
	HTTPMethods  []HTTPMethodResult
	CSRF         []CSRFResult
	Services     []ServiceResult
	Dirs         []DirResult
	S3           []S3Result
	JWT          []JWTResult
	CORS         []CORSResult
	WS           []WSResult
	GraphQL      []GraphQLResult
	RateLimit    []RateLimitResult
	OpenRedir    []OpenRedirectResult
	XXE          []XXEResult
	JS           []JSResult
	HostHeader   []HostHeaderResult
	Backup       []BackupResult
	GitLeak      []GitLeakResult
	CachePoison  []CachePoisonResult
	Cloud        []CloudResult

	SSRF           []SSRFResult
	SSTI           []SSTIResult
	CmdInject      []CmdInjectResult
	Smuggling      []SmugglingResult
	NoSQL          []NoSQLResult
	LDAP           []LDAPResult
	CRLF           []CRLFResult
	IDOR           []IDORResult
	Race           []RaceResult
	FileUpload     []FileUploadResult
	ProtoPollution []ProtoPollutionResult
	HPP            []HPPResult
	Deserialize    []DeserializeResult
	OGNL           []OGNLResult
	CacheDeception []CacheDeceptionResult
	WebDAV         []WebDAVResult
	XPath          []XPathResult
	SSI            []SSIResult
	HTTPoxy        []HTTPoxyResult
	Clickjack      []ClickjackResult
	DNSRebind      []DNSRebindResult
	JSONP          []JSONPResult
	CrossDomain    []CrossDomainResult
	SAML           []SAMLResult
	AD             *ADResults
	DB             *DBResults

	Shodan *ShodanHost
	VT     *VTResult
	ST     *STResult
	CVE    map[string][]interface{}

	OOB        *core.OOBServer
	Banking    *BankingResults
	Enterprise *EnterpriseResults

	PhaseADResults         []exploit.ADVuln
	PhaseCloudPivotResults []CloudPivotResult
	PhaseEvasionResults    []evasion.EvasionResult
	PhaseMLResults         *ml.MLResult

	mu sync.Mutex
}

func NewScanSession(target string, deep bool, exploit []string) *ScanSession {
	return &ScanSession{
		Target:    target,
		StartTime: time.Now(),
		Client:    core.NewHTTPClient(10),
		Deep:      deep,
		Exploit:   exploit,
		CVE:       make(map[string][]interface{}),
	}
}

func (s *ScanSession) Resolve() error {
	ip, err := ResolveHost(s.Target)
	if err != nil {
		return err
	}
	s.IP = ip
	return nil
}

func (s *ScanSession) PhaseRecon() {
	timeout := core.CFG.Timeout

	s.DNS = EnumerateDNS(s.Target)
	s.Subdomains = EnumerateSubdomains(s.Target, core.CFG)
	s.ZoneTransfer = CheckZoneTransfer(s.Target, timeout)
	s.Whois = WHOISLookup(s.Target, timeout)
	s.CDN = DiscoverOrigin(s.Target, timeout)
	s.WAFs = DetectWAF(s.Target, timeout)
	s.Techs = DetectTechnologies(s.Target, timeout)
	s.CMS = FingerprintCMS(s.Target, timeout)
	s.Ports, _ = ScanPorts(s.IP, core.CFG)
	s.SSL = scanSSL(s.Target, s.Ports)

	if len(s.Subdomains) > 0 {
		s.Takeovers = CheckSubdomainTakeovers(s.Subdomains, timeout)
	}
	if core.CFG.ShodanKey != "" {
		s.Shodan = ShodanHostLookup(s.IP, core.CFG.ShodanKey, timeout)
	}
	if core.CFG.SecurityTrailsKey != "" {
		s.ST = SecurityTrailsSubdomains(s.Target, core.CFG.SecurityTrailsKey, timeout)
	}
	if core.CFG.VirusTotalKey != "" {
		s.VT = VirusTotalLookup(s.Target, core.CFG.VirusTotalKey, timeout)
	}
}

func (s *ScanSession) PhaseWeb() {
	timeout := core.CFG.Timeout

	s.SecurityHdrs = CheckSecurityHeaders(s.Target, timeout)
	s.CSP = EvaluateCSP(s.Target, timeout)
	s.Cookies = AnalyzeCookies(s.Target, timeout)
	s.OAuth = DetectOAuthMisconfig(s.Target, timeout)
	s.HTTPMethods = TestHTTPMethods(s.Target, timeout)
	s.CSRF = DetectCSRF(s.Target, timeout)
	s.Services = ScanServices(s.IP, timeout)
	s.APIs = DiscoverAPIs(s.Target, timeout)
	s.CachePoison = DetectCachePoisoning(s.Target, timeout)
	s.Cloud = DetectCloudEnvironment(s.IP, s.Target, timeout)
	s.HostHeader = TestHostHeaderInjection(s.Target, timeout)
	s.Backup = FindBackupFiles(s.Target, timeout)
	s.GitLeak = DetectGitLeak(s.Target, timeout)
}

func (s *ScanSession) PhaseDeep() {
	if !s.Deep {
		return
	}
	timeout := core.CFG.Timeout

	s.Dirs = DirFuzz(s.Target, nil, core.CFG.Threads, timeout)
	s.S3 = FindS3Buckets(s.Target, timeout)
	s.JWT = ScanJWT(s.Target, timeout)
	s.CORS = ScanCORS(s.Target, timeout)
	s.WS = DiscoverWebSockets(s.Target, timeout)
	s.GraphQL = CheckGraphQL(s.Target, timeout)
	s.RateLimit = TestRateLimit(s.Target, timeout)
	s.OpenRedir = ScanOpenRedirect(s.Target, timeout)
	s.XXE = ScanXXE(s.Target, timeout)
	s.JS = scanJS(s.Target, timeout)
}

func (s *ScanSession) PhaseInject() {
	if !s.Deep {
		return
	}
	timeout := core.CFG.Timeout

	s.SSRF = DetectSSRF(s.Target, timeout)
	s.SSTI = DetectSSTI(s.Target, timeout)
	s.CmdInject = DetectCmdInjection(s.Target, timeout)
	s.Smuggling = DetectSmuggling(s.Target, timeout)
	s.NoSQL = DetectNoSQL(s.Target, timeout)
	s.LDAP = DetectLDAP(s.Target, timeout)
	s.CRLF = DetectCRLF(s.Target, timeout)
	s.IDOR = DetectIDOR(s.Target, timeout)
	s.Race = TestRaceCondition(s.Target, timeout)
	s.FileUpload = TestFileUpload(s.Target, timeout)
	s.ProtoPollution = DetectProtoPollution(s.Target, timeout)
	s.HPP = DetectHPP(s.Target, timeout, core.CFG.Auth)
	s.Deserialize = DetectInsecureDeserialization(s.Target, timeout)
	s.OGNL = DetectOGNL(s.Target, timeout)
	s.CacheDeception = DetectCacheDeception(s.Target, timeout)
	s.WebDAV = DetectWebDAV(s.Target, timeout)
	s.XPath = DetectXPath(s.Target, timeout)
	s.SSI = DetectSSI(s.Target, timeout)
	s.HTTPoxy = DetectHTTPoxy(s.Target, timeout)
	s.Clickjack = DetectClickjacking(s.Target, timeout)
	s.DNSRebind = DetectDNSRebinding(s.Target, timeout)
	s.JSONP = DetectJSONPAbuse(s.Target, timeout)
	s.CrossDomain = DetectCrossDomainPolicies(s.Target, timeout)
	s.SAML = DetectSAML(s.Target, timeout)
	s.AD = DetectAD(s.Target, timeout)
	s.DB = DetectDatabases(s.Target, timeout)
}

func (s *ScanSession) PhaseCVEs() {
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)

	for _, t := range s.Techs {
		wg.Add(1)
		sem <- struct{}{}
		go func(tr TechResult) {
			defer wg.Done()
			defer func() { <-sem }()

			cves, err := GetVulnerabilities(tr.Name, tr.Version)
			if err != nil || len(cves) == 0 {
				return
			}

			s.mu.Lock()
			for _, cv := range cves {
				entry := map[string]interface{}{
					"id":      cv.ID,
					"summary": cv.Summary,
					"cvss":    cv.CVSS,
					"url":     cv.URL,
				}
				s.CVE[tr.Name] = append(s.CVE[tr.Name], entry)
			}
			s.mu.Unlock()
		}(t)
	}
	wg.Wait()
}

func (s *ScanSession) PhaseExploit() {
	if len(s.Exploit) == 0 && !s.Deep {
		return
	}
	types := s.Exploit
	if len(types) == 0 && s.Deep {
		types = []string{"sqli", "lfi", "xss"}
	}
	exploit.RunExploit(s.Target, types, core.CFG.Auth)
}

func (s *ScanSession) PhaseAD() {
	cfg := core.CFG.AD
	s.PhaseADResults = exploit.PerformFullADExploit(s.Target, cfg)
}

func (s *ScanSession) PhaseCloudPivot() {
	cfg := core.CFG.CloudPivot
	s.PhaseCloudPivotResults = PerformCloudPivotAssessment(s.Target, cfg)
}

func (s *ScanSession) PhaseEvasion() {
	cfg := core.CFG.Evasion
	s.PhaseEvasionResults = evasion.PerformEvasionAssessment(cfg)
}

func (s *ScanSession) PhaseML() {
	cfg := core.CFG.ML
	s.PhaseMLResults = ml.PerformMLAnalysis(s.Target, cfg)
}

func scanSSL(target string, ports []PortResult) *SSLResult {
	for _, p := range ports {
		if p.Port == 443 {
			return ScanSSL(target, 443, core.CFG.Timeout)
		}
	}
	return nil
}

func scanJS(target string, timeout int) []JSResult {
	analyzer := NewJSAnalyzer(timeout)
	return analyzer.Analyze(target)
}

type ScanResult struct {
	Target        string
	IP            string
	Duration      time.Duration
	OpenPorts     int
	Vulns         int
	Technologies  []string
	Subdomains    int
	WAF           string
	CMS           []string
	SSLValid      bool
	HasAPI        bool
	HasCloud      bool
	RiskScore     int
	Severity      string
	PhaseResults  []string
	ExploitStatus string
	HasSQLi       bool
	HasLFI        bool
	HasADVulns    bool
}

func (s *ScanSession) Result() *ScanResult {
	s.Duration = time.Since(s.StartTime)

	r := &ScanResult{
		Target:       s.Target,
		IP:           s.IP,
		Duration:     s.Duration,
		OpenPorts:    len(s.Ports),
		PhaseResults: s.completedPhases(),
	}

	for _, t := range s.Techs {
		r.Technologies = append(r.Technologies, t.Name)
	}
	r.Subdomains = len(s.Subdomains)
	if s.WAFs != nil && len(s.WAFs) > 0 {
		r.WAF = s.WAFs[0].Name
	}
	for _, c := range s.CMS {
		r.CMS = append(r.CMS, c.Name)
	}
	if s.SSL != nil {
		r.SSLValid = s.SSL.Valid
	}
	if len(s.APIs) > 0 {
		r.HasAPI = true
	}
	if len(s.Cloud) > 0 {
		r.HasCloud = true
	}
	if len(s.PhaseADResults) > 0 {
		r.HasADVulns = true
	}

	r.HasSQLi = false
	r.HasLFI = false
	for _, t := range s.Exploit {
		if t == "sqli" {
			r.HasSQLi = true
		}
		if t == "lfi" {
			r.HasLFI = true
		}
	}

	vulnCount := 0
	for _, cves := range s.CVE {
		vulnCount += len(cves)
	}
	vulnCount += len(s.SSRF) + len(s.SSTI) + len(s.CmdInject) + len(s.PhaseADResults)
	r.Vulns = vulnCount

	r.RiskScore = vulnCount * 10
	if r.RiskScore > 100 {
		r.RiskScore = 100
	}
	switch {
	case r.RiskScore >= 70:
		r.Severity = "Critical"
	case r.RiskScore >= 40:
		r.Severity = "High"
	case r.RiskScore >= 20:
		r.Severity = "Medium"
	default:
		r.Severity = "Low"
	}

	return r
}

func (s *ScanSession) completedPhases() []string {
	var phases []string
	if len(s.DNS.Records) > 0 || len(s.Subdomains) > 0 || len(s.Ports) > 0 {
		phases = append(phases, "Recon")
	}
	if s.SecurityHdrs != nil || len(s.APIs) > 0 || len(s.Services) > 0 {
		phases = append(phases, "Web")
	}
	if s.Deep {
		if len(s.Dirs) > 0 || s.JWT != nil || s.CORS != nil {
			phases = append(phases, "Deep")
		}
		if len(s.SSRF) > 0 || len(s.SSTI) > 0 || len(s.CmdInject) > 0 {
			phases = append(phases, "Inject")
		}
	}
	if len(s.CVE) > 0 {
		phases = append(phases, "CVEs")
	}
	if s.Deep {
		phases = append(phases, "Exploit")
	}
	if len(s.PhaseADResults) > 0 {
		phases = append(phases, "AD")
	}
	if len(s.PhaseCloudPivotResults) > 0 {
		phases = append(phases, "CloudPivot")
	}
	if len(s.PhaseEvasionResults) > 0 {
		phases = append(phases, "Evasion")
	}
	if s.PhaseMLResults != nil {
		phases = append(phases, "ML")
	}
	return phases
}

func ScanFull(target string, deep bool) *ScanSession {
	s := NewScanSession(target, deep, nil)
	s.Resolve()
	s.PhaseRecon()
	s.PhaseWeb()
	if deep {
		s.PhaseDeep()
		s.PhaseInject()
	}
	s.PhaseCVEs()
	if deep {
		s.PhaseExploit()
	}
	s.PhaseAD()
	s.PhaseCloudPivot()
	s.PhaseEvasion()
	s.PhaseML()
	s.Duration = time.Since(s.StartTime)
	return s
}
