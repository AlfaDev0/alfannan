package core

import (
	"fmt"
	"sort"
	"strings"
)

type VulnCategory struct {
	Name        string
	NameAr      string
	Description string
	Vulnerabilities []VulnEntry
}

type VulnEntry struct {
	ID          string
	Name        string
	NameAr      string
	Description string
	Severity    string
	Flags       []string
	ScanFunc    string
	ExploitFunc string
	LevelMin    SkillLevel
}

var VulnCatalog []VulnCategory

func init() {
	VulnCatalog = []VulnCategory{
		{
			Name: "Web Application", NameAr: "تطبيقات الويب",
			Description: "Common web application vulnerabilities",
			Vulnerabilities: []VulnEntry{
				{ID: "sqli", Name: "SQL Injection", NameAr: "حقن SQL", Description: "SQL injection in parameters, headers, cookies", Severity: "critical", Flags: []string{"--sqli", "--exploit"}, ScanFunc: "DetectSQLi", ExploitFunc: "ExploitSQLiBlind/Union/Error/Stacked/OOB", LevelMin: SkillBeginner},
				{ID: "sqli_blind", Name: "Blind SQL Injection", NameAr: "حقن SQL أعمى", Description: "Time-based and boolean-based blind SQL injection", Severity: "critical", Flags: []string{"--sqli"}, ScanFunc: "DetectSQLi", ExploitFunc: "ExploitSQLiBlind", LevelMin: SkillBeginner},
				{ID: "sqli_union", Name: "Union SQL Injection", NameAr: "حقن SQLUnion", Description: "Union-based SQL injection for data extraction", Severity: "critical", Flags: []string{"--sqli"}, ScanFunc: "DetectSQLi", ExploitFunc: "ExploitSQLiUnion", LevelMin: SkillIntermediate},
				{ID: "sqli_error", Name: "Error-Based SQL Injection", NameAr: "حقن SQL بالأخطاء", Description: "Error-based SQL injection", Severity: "critical", Flags: []string{"--sqli"}, ScanFunc: "DetectSQLi", ExploitFunc: "ExploitSQLiError", LevelMin: SkillIntermediate},
				{ID: "sqli_stacked", Name: "Stacked Queries SQL Injection", NameAr: "حقن SQL باستعلامات متراصة", Description: "Stacked query SQL injection", Severity: "critical", Flags: []string{"--sqli"}, ScanFunc: "DetectSQLi", ExploitFunc: "ExploitSQLiStacked", LevelMin: SkillExpert},
				{ID: "sqli_oob", Name: "Out-of-Band SQL Injection", NameAr: "حقن SQL خارج النطاق", Description: "OOB SQL injection via DNS/HTTP", Severity: "critical", Flags: []string{"--sqli"}, ScanFunc: "DetectSQLi", ExploitFunc: "ExploitSQLiOOB", LevelMin: SkillExpert},
				{ID: "sqli_second_order", Name: "Second-Order SQL Injection", NameAr: "حقن SQL من الدرجة الثانية", Description: "Second-order SQL injection", Severity: "high", Flags: []string{"--sqli", "--second-order"}, ScanFunc: "DetectSecondOrderInjections", ExploitFunc: "ExploitSQLiSecondOrder", LevelMin: SkillExpert},
				{ID: "xss", Name: "Cross-Site Scripting (XSS)", NameAr: "إكس إس إس", Description: "Reflected, stored, DOM-based XSS", Severity: "high", Flags: []string{"--xss", "--exploit"}, ScanFunc: "DetectXSS", ExploitFunc: "DetectXSS", LevelMin: SkillBeginner},
				{ID: "xss_blind", Name: "Blind XSS", NameAr: "إكس إس إس أعمى", Description: "Blind XSS detection via external callbacks", Severity: "high", Flags: []string{"--xss"}, ScanFunc: "DetectBlindXSS", ExploitFunc: "DetectBlindXSS", LevelMin: SkillIntermediate},
				{ID: "lfi", Name: "Local File Inclusion", NameAr: "تضمين ملف محلي", Description: "LFI/RFI for file read and code execution", Severity: "high", Flags: []string{"--lfi", "--exploit"}, ScanFunc: "DetectLFI", ExploitFunc: "ExploitLFIWriteShell", LevelMin: SkillBeginner},
				{ID: "rfi", Name: "Remote File Inclusion", NameAr: "تضمين ملف بعيد", Description: "Remote file inclusion", Severity: "high", Flags: []string{"--lfi"}, ScanFunc: "DetectLFI", ExploitFunc: "", LevelMin: SkillIntermediate},
				{ID: "rce", Name: "Remote Code Execution", NameAr: "تنفيذ أوامر عن بعد", Description: "RCE via various injection points", Severity: "critical", Flags: []string{"--rce", "--exploit"}, ScanFunc: "DetectAdvancedRCE", ExploitFunc: "DetectAdvancedRCE", LevelMin: SkillExpert},
				{ID: "command_injection", Name: "Command Injection", NameAr: "حقن أوامر", Description: "OS command injection in parameters", Severity: "critical", Flags: []string{"--rce"}, ScanFunc: "DetectCmdInjection", ExploitFunc: "DetectAdvancedRCE", LevelMin: SkillIntermediate},
				{ID: "ssrf", Name: "Server-Side Request Forgery", NameAr: "SSRF", Description: "SSRF to internal services and cloud metadata", Severity: "high", Flags: []string{"--ssrf", "--exploit"}, ScanFunc: "DetectSSRF", ExploitFunc: "ExploitSSRFDeep", LevelMin: SkillIntermediate},
				{ID: "xxe", Name: "XML External Entity", NameAr: "XXE", Description: "XXE injection for file read and SSRF", Severity: "high", Flags: []string{"--xxe", "--exploit"}, ScanFunc: "ScanXXE", ExploitFunc: "ExploitXXEDeep", LevelMin: SkillIntermediate},
				{ID: "ssti", Name: "Server-Side Template Injection", NameAr: "SSTI", Description: "SSTI in various template engines", Severity: "high", Flags: []string{"--ssti"}, ScanFunc: "DetectSSTI", ExploitFunc: "ExploitSSTIDeep", LevelMin: SkillExpert},
				{ID: "ssti_blind", Name: "Blind SSTI", NameAr: "SSTI أعمى", Description: "Blind SSTI detection via side channels", Severity: "high", Flags: []string{"--ssti"}, ScanFunc: "DetectBlindSSTI", ExploitFunc: "ExploitSSTIDeep", LevelMin: SkillExpert},
				{ID: "open_redirect", Name: "Open Redirect", NameAr: "إعادة توجيه مفتوحة", Description: "Open redirect vulnerability", Severity: "medium", Flags: []string{"--open-redirect", "--exploit"}, ScanFunc: "ScanOpenRedirect", ExploitFunc: "", LevelMin: SkillBeginner},
				{ID: "idor", Name: "Insecure Direct Object Reference", NameAr: "IDOR", Description: "IDOR in API endpoints and parameters", Severity: "high", Flags: []string{"--idor", "--exploit"}, ScanFunc: "DetectIDOR", ExploitFunc: "DetectIDOR", LevelMin: SkillIntermediate},
				{ID: "csrf", Name: "Cross-Site Request Forgery", NameAr: "CSRF", Description: "CSRF in forms and API endpoints", Severity: "medium", Flags: []string{"--csrf"}, ScanFunc: "DetectCSRF", ExploitFunc: "", LevelMin: SkillBeginner},
				{ID: "clickjacking", Name: "Clickjacking", NameAr: "Clickjacking", Description: "Clickjacking / UI redressing", Severity: "medium", Flags: []string{"--clickjack", "--exploit"}, ScanFunc: "DetectClickjacking", ExploitFunc: "DetectClickjack", LevelMin: SkillBeginner},
				{ID: "file_upload", Name: "File Upload Vulnerability", NameAr: "ثغرة رفع الملفات", Description: "Unrestricted file upload", Severity: "high", Flags: []string{"--file-upload"}, ScanFunc: "TestFileUpload", ExploitFunc: "DetectFileUpload", LevelMin: SkillIntermediate},
				{ID: "idor_mass_assignment", Name: "Mass Assignment", NameAr: "التخصيص الجماعي", Description: "Mass assignment / parameter pollution", Severity: "high", Flags: []string{"--api"}, ScanFunc: "DetectMassAssignment", ExploitFunc: "", LevelMin: SkillIntermediate},
				{ID: "hpp", Name: "HTTP Parameter Pollution", NameAr: "تلويث المعاملات", Description: "HPP vulnerability", Severity: "medium", Flags: []string{"--hpp"}, ScanFunc: "DetectHPP", ExploitFunc: "", LevelMin: SkillIntermediate},
				{ID: "smuggling", Name: "HTTP Request Smuggling", NameAr: "تهريب الطلبات", Description: "HTTP request smuggling (CL.TE, TE.CL, TE.TE)", Severity: "high", Flags: []string{"--smuggling"}, ScanFunc: "DetectSmuggling", ExploitFunc: "ExploitSmuggleDeep", LevelMin: SkillExpert},
				{ID: "host_header", Name: "Host Header Injection", NameAr: "حقن رأس المضيف", Description: "Host header injection / cache poisoning", Severity: "high", Flags: []string{"--host-header"}, ScanFunc: "TestHostHeaderInjection", ExploitFunc: "", LevelMin: SkillIntermediate},
				{ID: "cache_poisoning", Name: "Cache Poisoning", NameAr: "تسميم الخبئة", Description: "Web cache poisoning", Severity: "high", Flags: []string{"--cache-poison"}, ScanFunc: "DetectCachePoisoning", ExploitFunc: "TestCachePoisonDeep", LevelMin: SkillExpert},
				{ID: "cache_deception", Name: "Cache Deception", NameAr: "خداع الخبئة", Description: "Web cache deception", Severity: "medium", Flags: []string{"--cache-deception"}, ScanFunc: "DetectCacheDeception", ExploitFunc: "", LevelMin: SkillIntermediate},
				{ID: "cors", Name: "CORS Misconfiguration", NameAr: "سوء تهيئة CORS", Description: "CORS misconfiguration", Severity: "medium", Flags: []string{"--cors"}, ScanFunc: "ScanCORS", ExploitFunc: "", LevelMin: SkillBeginner},
				{ID: "deserialization", Name: "Insecure Deserialization", NameAr: "إلغاء التسلسل غير الآمن", Description: "Java/PHP/Python deserialization attacks", Severity: "critical", Flags: []string{"--deserialize"}, ScanFunc: "DetectInsecureDeserialization", ExploitFunc: "ExploitDeserDeep", LevelMin: SkillExpert},
				{ID: "ognl", Name: "OGNL/EL Injection", NameAr: "حقن OGNL", Description: "OGNL/EL expression language injection", Severity: "critical", Flags: []string{"--ognl"}, ScanFunc: "DetectOGNL", ExploitFunc: "", LevelMin: SkillExpert},
				{ID: "proto_pollution", Name: "Prototype Pollution", NameAr: "تلويث prototype", Description: "Client-side prototype pollution", Severity: "medium", Flags: []string{"--proto-pollution"}, ScanFunc: "DetectProtoPollution", ExploitFunc: "", LevelMin: SkillIntermediate},
				{ID: "nosql_injection", Name: "NoSQL Injection", NameAr: "حقن NoSQL", Description: "MongoDB/NoSQL injection", Severity: "high", Flags: []string{"--nosql"}, ScanFunc: "DetectNoSQL", ExploitFunc: "", LevelMin: SkillIntermediate},
				{ID: "ldap_injection", Name: "LDAP Injection", NameAr: "حقن LDAP", Description: "LDAP injection", Severity: "high", Flags: []string{"--ldap"}, ScanFunc: "DetectLDAP", ExploitFunc: "", LevelMin: SkillIntermediate},
				{ID: "crlf", Name: "CRLF Injection", NameAr: "حقن CRLF", Description: "CRLF / HTTP response splitting", Severity: "medium", Flags: []string{"--crlf"}, ScanFunc: "DetectCRLF", ExploitFunc: "", LevelMin: SkillIntermediate},
				{ID: "xpath_injection", Name: "XPath Injection", NameAr: "حقن XPath", Description: "XPath injection", Severity: "high", Flags: []string{"--xpath"}, ScanFunc: "DetectXPath", ExploitFunc: "", LevelMin: SkillIntermediate},
				{ID: "ssi_injection", Name: "SSI Injection", NameAr: "حقن SSI", Description: "Server-Side Includes injection", Severity: "medium", Flags: []string{"--ssi"}, ScanFunc: "DetectSSI", ExploitFunc: "", LevelMin: SkillIntermediate},
				{ID: "httproxy", Name: "HTTPoxy Attack", NameAr: "هجوم HTTPoxy", Description: "HTTPoxy proxy misconfiguration", Severity: "medium", Flags: []string{"--httproxy"}, ScanFunc: "DetectHTTPoxy", ExploitFunc: "", LevelMin: SkillIntermediate},
				{ID: "jsonp_abuse", Name: "JSONP Abuse", NameAr: "إساءة JSONP", Description: "JSONP callback abuse", Severity: "medium", Flags: []string{"--jsonp"}, ScanFunc: "DetectJSONPAbuse", ExploitFunc: "", LevelMin: SkillIntermediate},
				{ID: "race_condition", Name: "Race Condition", NameAr: "سباق التوقيت", Description: "Race condition / TOCTOU", Severity: "high", Flags: []string{"--race"}, ScanFunc: "TestRaceCondition", ExploitFunc: "", LevelMin: SkillExpert},
				{ID: "webdav", Name: "WebDAV Misconfiguration", NameAr: "سوء تهيئة WebDAV", Description: "WebDAV enabled with PUT", Severity: "medium", Flags: []string{"--webdav"}, ScanFunc: "DetectWebDAV", ExploitFunc: "", LevelMin: SkillIntermediate},
				{ID: "dns_rebinding", Name: "DNS Rebinding", NameAr: "إعادة ربط DNS", Description: "DNS rebinding attack", Severity: "high", Flags: []string{"--dns-rebind"}, ScanFunc: "DetectDNSRebinding", ExploitFunc: "", LevelMin: SkillExpert},
				{ID: "graphql_batch", Name: "GraphQL Batching Attack", NameAr: "هجوم GraphQL بالدفعات", Description: "GraphQL batching and depth attacks", Severity: "high", Flags: []string{"--graphql"}, ScanFunc: "CheckGraphQL", ExploitFunc: "ExploitGraphQLDeep", LevelMin: SkillIntermediate},
				{ID: "graphql_introspection", Name: "GraphQL Introspection", NameAr: "فحص GraphQL", Description: "GraphQL introspection enabled", Severity: "low", Flags: []string{"--graphql"}, ScanFunc: "CheckGraphQL", ExploitFunc: "", LevelMin: SkillBeginner},
			},
		},
		{
			Name: "Authentication & Authorization", NameAr: "المصادقة والصلاحيات",
			Description: "Authentication bypass, privilege escalation, session attacks",
			Vulnerabilities: []VulnEntry{
				{ID: "jwt_alg_confusion", Name: "JWT Algorithm Confusion", NameAr: "التباس خوارزمية JWT", Description: "JWT alg confusion (RS256 -> HS256)", Severity: "critical", Flags: []string{"--jwt"}, ScanFunc: "ScanJWT", ExploitFunc: "AnalyzeJWT", LevelMin: SkillIntermediate},
				{ID: "jwt_kid_injection", Name: "JWT Kid Injection", NameAr: "حقن JWT Kid", Description: "JWT kid header SQL/path injection", Severity: "critical", Flags: []string{"--jwt"}, ScanFunc: "ScanJWT", ExploitFunc: "AnalyzeJWT", LevelMin: SkillIntermediate},
				{ID: "jwt_empty_secret", Name: "JWT Empty/None Secret", NameAr: "JWT بدون توقيع", Description: "JWT with none/empty algorithm", Severity: "high", Flags: []string{"--jwt"}, ScanFunc: "ScanJWT", ExploitFunc: "AnalyzeJWT", LevelMin: SkillBeginner},
				{ID: "jwt_expired", Name: "JWT Expired Token", NameAr: "رمز JWT منتهي", Description: "Accepting expired JWT tokens", Severity: "medium", Flags: []string{"--jwt"}, ScanFunc: "ScanJWT", ExploitFunc: "", LevelMin: SkillBeginner},
				{ID: "oauth_redirect_uri", Name: "OAuth Redirect URI Bypass", NameAr: "تجاوز OAuth Redirect URI", Description: "OAuth redirect URI validation bypass", Severity: "high", Flags: []string{"--oauth"}, ScanFunc: "DetectOAuthMisconfig", ExploitFunc: "TestOAuthSecurity", LevelMin: SkillIntermediate},
				{ID: "oauth_csrf", Name: "OAuth CSRF", NameAr: "OAuth CSRF", Description: "OAuth state parameter CSRF", Severity: "high", Flags: []string{"--oauth"}, ScanFunc: "DetectOAuthMisconfig", ExploitFunc: "TestOAuthSecurity", LevelMin: SkillIntermediate},
				{ID: "oauth_token_scope", Name: "OAuth Token Scope Escalation", NameAr: "تصعيد صلاحيات OAuth", Description: "OAuth token scope escalation", Severity: "high", Flags: []string{"--oauth"}, ScanFunc: "DetectOAuthMisconfig", ExploitFunc: "TestOAuthTokenEndpoint", LevelMin: SkillExpert},
				{ID: "oauth_pkce_downgrade", Name: "OAuth PKCE Downgrade", NameAr: "خفض PKCE", Description: "PKCE downgrade attack", Severity: "high", Flags: []string{"--oauth-deep"}, ScanFunc: "DetectOAuthMisconfig", ExploitFunc: "TestOAuthDeep", LevelMin: SkillExpert},
				{ID: "saml_xml_signing", Name: "SAML XML Signature Wrapping", NameAr: "SAML توقيع XML", Description: "SAML XML signature wrapping", Severity: "critical", Flags: []string{"--enterprise-auth"}, ScanFunc: "DetectSAML", ExploitFunc: "", LevelMin: SkillExpert},
				{ID: "sso_bypass", Name: "SSO Authentication Bypass", NameAr: "تجاوز SSO", Description: "SSO authentication bypass", Severity: "critical", Flags: []string{"--enterprise-auth"}, ScanFunc: "DetectSAML", ExploitFunc: "", LevelMin: SkillExpert},
				{ID: "password_reset_poisoning", Name: "Password Reset Poisoning", NameAr: "تسميم إعادة تعيين كلمة المرور", Description: "Password reset host header poisoning", Severity: "high", Flags: []string{"--ato"}, ScanFunc: "PerformATOChecks", ExploitFunc: "TestPasswordResetPoisoning", LevelMin: SkillIntermediate},
				{ID: "2fa_bypass", Name: "2FA Bypass", NameAr: "تجاوز التحقق بخطوتين", Description: "2FA bypass techniques", Severity: "high", Flags: []string{"--ato"}, ScanFunc: "PerformATOChecks", ExploitFunc: "Test2FABypass", LevelMin: SkillIntermediate},
				{ID: "account_enumeration", Name: "Account Enumeration", NameAr: "تعداد الحسابات", Description: "Username/email enumeration via responses", Severity: "medium", Flags: []string{"--ato"}, ScanFunc: "PerformATOChecks", ExploitFunc: "TestAccountEnumeration", LevelMin: SkillBeginner},
				{ID: "login_brute_force", Name: "Login Brute Force", NameAr: "هجوم القوة العمياء", Description: "Brute force login with rate limiting bypass", Severity: "medium", Flags: []string{"--brute"}, ScanFunc: "DetectLoginForms", ExploitFunc: "", LevelMin: SkillIntermediate},
				{ID: "rate_limit", Name: "Rate Limiting Bypass", NameAr: "تجاوز حد الطلبات", Description: "Rate limiting bypass via headers/IP rotation", Severity: "low", Flags: []string{"--rate-limit"}, ScanFunc: "TestRateLimit", ExploitFunc: "", LevelMin: SkillBeginner},
			},
		},
		{
			Name: "Network & Infrastructure", NameAr: "الشبكة والبنية التحتية",
			Description: "Network scanning, port service discovery, subdomain enumeration",
			Vulnerabilities: []VulnEntry{
				{ID: "port_scan", Name: "Port Scanning", NameAr: "مسح المنافذ", Description: "TCP/UDP port scanning", Severity: "info", Flags: []string{"--port-scan"}, ScanFunc: "ScanPorts", ExploitFunc: "", LevelMin: SkillBeginner},
				{ID: "subdomain_enum", Name: "Subdomain Enumeration", NameAr: "تعداد النطاقات الفرعية", Description: "DNS subdomain enumeration", Severity: "info", Flags: []string{"--subdomain"}, ScanFunc: "EnumerateSubdomains", ExploitFunc: "", LevelMin: SkillBeginner},
				{ID: "dns_zone_transfer", Name: "DNS Zone Transfer", NameAr: "نقل نطاق DNS", Description: "DNS zone transfer attack", Severity: "high", Flags: []string{"--dns"}, ScanFunc: "CheckZoneTransfer", ExploitFunc: "", LevelMin: SkillIntermediate},
				{ID: "subdomain_takeover", Name: "Subdomain Takeover", NameAr: "الاستيلاء على النطاق الفرعي", Description: "Subdomain takeover via cloud services", Severity: "high", Flags: []string{"--takeover"}, ScanFunc: "CheckSubdomainTakeovers", ExploitFunc: "", LevelMin: SkillIntermediate},
				{ID: "ssl_tls", Name: "SSL/TLS Vulnerabilities", NameAr: "ثغرات SSL/TLS", Description: "Weak ciphers, heartbleed, poodle, etc.", Severity: "medium", Flags: []string{"--ssl"}, ScanFunc: "ScanSSL", ExploitFunc: "", LevelMin: SkillBeginner},
				{ID: "waf_detection", Name: "WAF Detection & Bypass", NameAr: "كشف وتجاوز WAF", Description: "WAF detection and 40+ bypass techniques", Severity: "info", Flags: []string{"--waf-bypass"}, ScanFunc: "DetectWAF", ExploitFunc: "TestWAFBypass", LevelMin: SkillIntermediate},
				{ID: "cdn_origin", Name: "CDN Origin Discovery", NameAr: "كشف أصل CDN", Description: "CDN origin IP discovery", Severity: "medium", Flags: []string{"--cdn"}, ScanFunc: "DiscoverOrigin", ExploitFunc: "", LevelMin: SkillBeginner},
				{ID: "whois", Name: "WHOIS Lookup", NameAr: "بحث WHOIS", Description: "Domain WHOIS information", Severity: "info", Flags: []string{"--osint"}, ScanFunc: "WHOISLookup", ExploitFunc: "", LevelMin: SkillBeginner},
				{ID: "email_security", Name: "Email Security (SPF/DKIM/DMARC)", NameAr: "أمان البريد", Description: "Email security posture assessment", Severity: "low", Flags: []string{"--email"}, ScanFunc: "CheckEmailSecurity", ExploitFunc: "", LevelMin: SkillBeginner},
			},
		},
		{
			Name: "API & Microservices", NameAr: "API والخدمات المصغرة",
			Description: "API security testing, GraphQL, gRPC, WebSocket",
			Vulnerabilities: []VulnEntry{
				{ID: "api_discovery", Name: "API Endpoint Discovery", NameAr: "اكتشاف نقاط API", Description: "REST API endpoint discovery and fuzzing", Severity: "info", Flags: []string{"--api"}, ScanFunc: "DiscoverAPIs", ExploitFunc: "FuzzAPIEndpoint", LevelMin: SkillBeginner},
				{ID: "api_auth_bypass", Name: "API Authentication Bypass", NameAr: "تجاوز مصادقة API", Description: "API auth bypass via parameter manipulation", Severity: "critical", Flags: []string{"--api"}, ScanFunc: "DetectAPIVulns", ExploitFunc: "FuzzAPIEndpoint", LevelMin: SkillIntermediate},
				{ID: "graphql_introspect", Name: "GraphQL Introspection", NameAr: "فحص GraphQL", Description: "GraphQL introspection query", Severity: "low", Flags: []string{"--graphql"}, ScanFunc: "CheckGraphQL", ExploitFunc: "DetectGraphQL", LevelMin: SkillBeginner},
				{ID: "graphql_batch_attack", Name: "GraphQL Batching", NameAr: "هجوم دفعات GraphQL", Description: "GraphQL batching DoS/data leak", Severity: "high", Flags: []string{"--graphql"}, ScanFunc: "CheckGraphQL", ExploitFunc: "ExploitGraphQLDeep", LevelMin: SkillIntermediate},
				{ID: "grpc_reflection", Name: "gRPC Reflection", NameAr: "انعكاس gRPC", Description: "gRPC server reflection enabled", Severity: "medium", Flags: []string{"--grpc"}, ScanFunc: "DetectGRPC", ExploitFunc: "", LevelMin: SkillIntermediate},
				{ID: "grpc_auth_bypass", Name: "gRPC Auth Bypass", NameAr: "تجاوز مصادقة gRPC", Description: "gRPC authentication bypass", Severity: "high", Flags: []string{"--grpc"}, ScanFunc: "DetectGRPC", ExploitFunc: "", LevelMin: SkillExpert},
				{ID: "websocket_discovery", Name: "WebSocket Discovery", NameAr: "اكتشاف WebSocket", Description: "WebSocket endpoint discovery", Severity: "info", Flags: []string{"--websocket"}, ScanFunc: "DiscoverWebSockets", ExploitFunc: "", LevelMin: SkillBeginner},
				{ID: "openapi_scan", Name: "OpenAPI/Swagger Analysis", NameAr: "تحليل OpenAPI", Description: "OpenAPI spec discovery and fuzzing", Severity: "medium", Flags: []string{"--openapi"}, ScanFunc: "AnalyzeOpenAPI", ExploitFunc: "", LevelMin: SkillIntermediate},
			},
		},
		{
			Name: "Cloud & Container", NameAr: "السحابة والحاويات",
			Description: "Cloud (AWS/GCP/Azure) and container (Docker/K8s) security",
			Vulnerabilities: []VulnEntry{
				{ID: "aws_metadata", Name: "AWS Metadata Service", NameAr: "خدمة بيانات AWS", Description: "AWS instance metadata service (IMDS)", Severity: "critical", Flags: []string{"--cloud"}, ScanFunc: "CheckAWSMetadata", ExploitFunc: "", LevelMin: SkillIntermediate},
				{ID: "gcp_metadata", Name: "GCP Metadata Service", NameAr: "خدمة بيانات GCP", Description: "GCP metadata service", Severity: "critical", Flags: []string{"--cloud"}, ScanFunc: "CheckGCPMetadata", ExploitFunc: "", LevelMin: SkillIntermediate},
				{ID: "azure_metadata", Name: "Azure Metadata Service", NameAr: "خدمة بيانات Azure", Description: "Azure instance metadata", Severity: "critical", Flags: []string{"--cloud"}, ScanFunc: "CheckAzureMetadata", ExploitFunc: "", LevelMin: SkillIntermediate},
				{ID: "s3_buckets", Name: "S3 Bucket Discovery", NameAr: "اكتشاف دلاء S3", Description: "Open S3 bucket enumeration", Severity: "high", Flags: []string{"--cloud"}, ScanFunc: "FindS3Buckets", ExploitFunc: "", LevelMin: SkillBeginner},
				{ID: "cloud_pivot", Name: "Cloud Pivot Assessment", NameAr: "تقييم التنقل السحابي", Description: "Cross-cloud pivot assessment", Severity: "critical", Flags: []string{"--cloud"}, ScanFunc: "PerformCloudPivotAssessment", ExploitFunc: "", LevelMin: SkillExpert},
				{ID: "k8s_api", Name: "Kubernetes API Exposure", NameAr: "تعرض Kubernetes API", Description: "Exposed K8s API server", Severity: "critical", Flags: []string{"--container"}, ScanFunc: "CheckK8sAPI", ExploitFunc: "", LevelMin: SkillIntermediate},
				{ID: "k8s_rbac", Name: "Kubernetes RBAC Misconfiguration", NameAr: "سوء تهيئة RBAS في K8s", Description: "K8s RBAC misconfigurations", Severity: "high", Flags: []string{"--container"}, ScanFunc: "CheckK8sRBAC", ExploitFunc: "", LevelMin: SkillExpert},
				{ID: "docker_registry", Name: "Docker Registry Exposure", NameAr: "تعرض Docker Registry", Description: "Exposed Docker registry", Severity: "high", Flags: []string{"--container"}, ScanFunc: "DetectContainerVulns", ExploitFunc: "", LevelMin: SkillIntermediate},
				{ID: "container_escape", Name: "Container Escape", NameAr: "الهروب من الحاوية", Description: "Container escape vulnerabilities", Severity: "critical", Flags: []string{"--container"}, ScanFunc: "DetectContainerVulns", ExploitFunc: "", LevelMin: SkillExpert},
				{ID: "lambda_injection", Name: "Lambda Injection", NameAr: "حقن Lambda", Description: "AWS Lambda event/config injection", Severity: "high", Flags: []string{"--cloud"}, ScanFunc: "CheckLambdaEnv", ExploitFunc: "", LevelMin: SkillExpert},
				{ID: "cspm", Name: "CSPM (Cloud Security Posture)", NameAr: "CSPM", Description: "Cloud security posture management", Severity: "high", Flags: []string{"--cspm"}, ScanFunc: "RunCSPMScan", ExploitFunc: "", LevelMin: SkillIntermediate},
			},
		},
		{
			Name: "Active Directory", NameAr: "الدليل النشط",
			Description: "Active Directory domain exploitation",
			Vulnerabilities: []VulnEntry{
				{ID: "kerberoasting", Name: "Kerberoasting", NameAr: "Kerberoasting", Description: "Kerberos TGS-REP roasting", Severity: "critical", Flags: []string{"--ad"}, ScanFunc: "DetectKerberosVulns", ExploitFunc: "PerformKerberoasting", LevelMin: SkillExpert},
				{ID: "as_rep_roast", Name: "AS-REP Roasting", NameAr: "AS-REP Roasting", Description: "Kerberos pre-auth disabled roasting", Severity: "high", Flags: []string{"--ad"}, ScanFunc: "DetectKerberosVulns", ExploitFunc: "PerformASREPRoast", LevelMin: SkillExpert},
				{ID: "dcsync", Name: "DCSync Attack", NameAr: "هجوم DCSync", Description: "DCSync replication attack", Severity: "critical", Flags: []string{"--ad"}, ScanFunc: "DetectDCSyncVuln", ExploitFunc: "PerformDCSync", LevelMin: SkillExpert},
				{ID: "golden_ticket", Name: "Golden Ticket", NameAr: "Golden Ticket", Description: "Golden ticket forgery", Severity: "critical", Flags: []string{"--ad"}, ScanFunc: "DetectKerberosVulns", ExploitFunc: "GenerateGoldenTicket", LevelMin: SkillExpert},
				{ID: "silver_ticket", Name: "Silver Ticket", NameAr: "Silver Ticket", Description: "Silver ticket forgery", Severity: "critical", Flags: []string{"--ad"}, ScanFunc: "DetectKerberosVulns", ExploitFunc: "GenerateSilverTicket", LevelMin: SkillExpert},
				{ID: "ntlm_relay", Name: "NTLM Relay", NameAr: "NTLM Relay", Description: "NTLM relay attack", Severity: "critical", Flags: []string{"--ad"}, ScanFunc: "DetectNTLMRelayVuln", ExploitFunc: "PerformNTLMRelayAttackPipeline", LevelMin: SkillExpert},
				{ID: "smb_relay", Name: "SMB Relay", NameAr: "SMB Relay", Description: "SMB relay attack", Severity: "critical", Flags: []string{"--ad"}, ScanFunc: "DetectSMBRelayVulns", ExploitFunc: "PerformSMBAttackPipeline", LevelMin: SkillExpert},
				{ID: "rbcd", Name: "Resource-Based Constrained Delegation", NameAr: "RBCD", Description: "RBCD abuse", Severity: "critical", Flags: []string{"--ad"}, ScanFunc: "DetectRBCD", ExploitFunc: "PerformRBCDAttackPipeline", LevelMin: SkillExpert},
				{ID: "adcs_esc1", Name: "AD CS ESC1", NameAr: "AD CS ESC1", Description: "AD CS ESC1-ESC13 abuse", Severity: "critical", Flags: []string{"--ad"}, ScanFunc: "DetectADCSVulns", ExploitFunc: "ExploitADCS", LevelMin: SkillExpert},
				{ID: "acl_abuse", Name: "ACL Abuse", NameAr: "إساءة ACL", Description: "Active Directory ACL abuse", Severity: "critical", Flags: []string{"--ad"}, ScanFunc: "DetectACLAbuseVulns", ExploitFunc: "", LevelMin: SkillExpert},
				{ID: "shadow_credentials", Name: "Shadow Credentials", NameAr: "Shadow Credentials", Description: "Shadow credentials attack", Severity: "critical", Flags: []string{"--ad"}, ScanFunc: "DetectShadowCredentials", ExploitFunc: "", LevelMin: SkillExpert},
				{ID: "laps_bypass", Name: "LAPS Bypass", NameAr: "تجاوز LAPS", Description: "LAPS vulnerability", Severity: "high", Flags: []string{"--ad"}, ScanFunc: "DetectLAPSVulns", ExploitFunc: "", LevelMin: SkillExpert},
				{ID: "forest_trust", Name: "Forest Trust Escalation", NameAr: "تصعيد الثقة بين الغابات", Description: "Cross-forest trust escalation", Severity: "critical", Flags: []string{"--ad"}, ScanFunc: "DetectForestTrustEscalation", ExploitFunc: "PerformFullTrustAttack", LevelMin: SkillExpert},
			},
		},
		{
			Name: "Banking & Financial", NameAr: "البنوك والمالية",
			Description: "Banking, SWIFT, PCI, financial systems",
			Vulnerabilities: []VulnEntry{
				{ID: "banking_swift", Name: "SWIFT Message Attacks", NameAr: "هجمات SWIFT", Description: "SWIFT GPI, MT/MX message attacks", Severity: "critical", Flags: []string{"--banking"}, ScanFunc: "RunBankingScan", ExploitFunc: "ExploitSWIFT", LevelMin: SkillExpert},
				{ID: "banking_iso8583", Name: "ISO 8583 Attacks", NameAr: "هجمات ISO 8583", Description: "ISO 8583 financial message attacks", Severity: "critical", Flags: []string{"--banking"}, ScanFunc: "RunBankingScan", ExploitFunc: "TestISO8583Message", LevelMin: SkillExpert},
				{ID: "banking_ach", Name: "ACH Transfer Attacks", NameAr: "هجمات ACH", Description: "ACH transfer manipulation", Severity: "critical", Flags: []string{"--banking"}, ScanFunc: "RunBankingScan", ExploitFunc: "TestACH", LevelMin: SkillExpert},
				{ID: "banking_fedwire", Name: "FedWire Attacks", NameAr: "هجمات FedWire", Description: "FedWire message attacks", Severity: "critical", Flags: []string{"--banking"}, ScanFunc: "RunBankingScan", ExploitFunc: "TestFedWire", LevelMin: SkillExpert},
				{ID: "banking_aml", Name: "AML Bypass", NameAr: "تجاوز AML", Description: "Anti-money laundering bypass", Severity: "critical", Flags: []string{"--banking"}, ScanFunc: "RunBankingScan", ExploitFunc: "TestAMLActive", LevelMin: SkillExpert},
				{ID: "banking_kyc", Name: "KYC Bypass", NameAr: "تجاوز KYC", Description: "Know Your Customer bypass", Severity: "high", Flags: []string{"--banking"}, ScanFunc: "RunBankingScan", ExploitFunc: "TestKYC", LevelMin: SkillExpert},
				{ID: "banking_3ds", Name: "3D Secure Attacks", NameAr: "هجمات 3D Secure", Description: "EMV 3DS authentication attacks", Severity: "high", Flags: []string{"--banking"}, ScanFunc: "RunBankingScan", ExploitFunc: "TestEMV3DS", LevelMin: SkillExpert},
				{ID: "banking_atm", Name: "ATM Protocol Attacks", NameAr: "هجمات أجهزة الصراف", Description: "ATM protocol and cassette attacks", Severity: "high", Flags: []string{"--banking"}, ScanFunc: "RunBankingScan", ExploitFunc: "DetectISO8583ATMExposure", LevelMin: SkillExpert},
				{ID: "banking_hsm", Name: "HSM Attacks", NameAr: "هجمات HSM", Description: "Hardware Security Module attacks", Severity: "critical", Flags: []string{"--banking"}, ScanFunc: "RunBankingScan", ExploitFunc: "", LevelMin: SkillExpert},
				{ID: "banking_pci", Name: "PCI PIN Security", NameAr: "أمان PIN PCI", Description: "PCI PIN security assessment", Severity: "critical", Flags: []string{"--banking"}, ScanFunc: "RunBankingScan", ExploitFunc: "", LevelMin: SkillExpert},
			},
		},
		{
			Name: "Memory & Binary", NameAr: "الذاكرة والثنائي",
			Description: "Memory corruption, binary exploitation, reverse engineering",
			Vulnerabilities: []VulnEntry{
				{ID: "buffer_overflow", Name: "Buffer Overflow", NameAr: "تجاوز سعة المخزن", Description: "Stack/heap buffer overflow", Severity: "critical", Flags: []string{"--memory"}, ScanFunc: "TestBufferOverflowVuln", ExploitFunc: "", LevelMin: SkillExpert},
				{ID: "format_string", Name: "Format String", NameAr: "ثغرة Format String", Description: "Format string vulnerability", Severity: "high", Flags: []string{"--memory"}, ScanFunc: "TestFormatStringVuln", ExploitFunc: "", LevelMin: SkillExpert},
				{ID: "integer_overflow", Name: "Integer Overflow", NameAr: "فيض العدد الصحيح", Description: "Integer overflow vulnerability", Severity: "high", Flags: []string{"--memory"}, ScanFunc: "TestIntegerOverflowVuln", ExploitFunc: "", LevelMin: SkillExpert},
				{ID: "heap_spray", Name: "Heap Spray", NameAr: "Heap Spray", Description: "Heap spraying technique", Severity: "high", Flags: []string{"--memory"}, ScanFunc: "TestHeapSprayVuln", ExploitFunc: "", LevelMin: SkillExpert},
				{ID: "rop_chain", Name: "ROP Chain", NameAr: "ROP Chain", Description: "Return-oriented programming", Severity: "critical", Flags: []string{"--memory"}, ScanFunc: "TestROPChainVuln", ExploitFunc: "", LevelMin: SkillExpert},
				{ID: "seh_overwrite", Name: "SEH Overwrite", NameAr: "SEH Overwrite", Description: "Structured exception handler overwrite", Severity: "critical", Flags: []string{"--memory"}, ScanFunc: "TestSEHOverwriteVuln", ExploitFunc: "", LevelMin: SkillExpert},
			},
		},
		{
			Name: "Log4j & CVEs", NameAr: "Log4j والثغرات المعروفة",
			Description: "Log4Shell and other high-profile CVEs",
			Vulnerabilities: []VulnEntry{
				{ID: "log4j", Name: "Log4Shell (CVE-2021-44228)", NameAr: "Log4Shell", Description: "Log4j JNDI injection", Severity: "critical", Flags: []string{"--log4j"}, ScanFunc: "DetectLog4j", ExploitFunc: "", LevelMin: SkillIntermediate},
				{ID: "http2_rapid_reset", Name: "HTTP/2 Rapid Reset (CVE-2023-44487)", NameAr: "HTTP/2 Rapid Reset", Description: "HTTP/2 stream reset DoS", Severity: "high", Flags: []string{"--http2"}, ScanFunc: "DetectHTTP2Attacks", ExploitFunc: "", LevelMin: SkillExpert},
				{ID: "http2_hpack", Name: "HTTP/2 HPACK Bomb", NameAr: "HTTP/2 HPACK Bomb", Description: "HPACK decompression bomb", Severity: "medium", Flags: []string{"--http2"}, ScanFunc: "DetectHTTP2Attacks", ExploitFunc: "", LevelMin: SkillExpert},
			},
		},
		{
			Name: "Post-Exploitation", NameAr: "ما بعد الاستغلال",
			Description: "Post-exploitation, persistence, privilege escalation, pivoting",
			Vulnerabilities: []VulnEntry{
				{ID: "post_exploit", Name: "Post-Exploitation", NameAr: "ما بعد الاختراق", Description: "Full post-exploitation: creds, browser, screenshots", Severity: "critical", Flags: []string{"--post-exploit"}, ScanFunc: "RunPostExploit", ExploitFunc: "RunPostExploitation", LevelMin: SkillExpert},
				{ID: "local_privesc", Name: "Local Privilege Escalation", NameAr: "تصعيد الصلاحيات المحلي", Description: "Linux/Windows local privesc", Severity: "critical", Flags: []string{"--post-exploit"}, ScanFunc: "DetectLocalPrivilegeEscalation", ExploitFunc: "", LevelMin: SkillExpert},
				{ID: "credential_dump", Name: "Credential Dumping", NameAr: "تفريغ بيانات الدخول", Description: "Credential extraction from memory/files", Severity: "critical", Flags: []string{"--post-exploit"}, ScanFunc: "RunPostExploit", ExploitFunc: "", LevelMin: SkillExpert},
				{ID: "pivot", Name: "Network Pivoting", NameAr: "التنقل في الشبكة", Description: "Network pivot and lateral movement", Severity: "critical", Flags: []string{"--pivot"}, ScanFunc: "DetectPivotVulnerabilities", ExploitFunc: "GeneratePivotShellCommands", LevelMin: SkillExpert},
				{ID: "webshell", Name: "Webshell Deployment", NameAr: "نشر Webshell", Description: "Webshell generation and deployment", Severity: "high", Flags: []string{"--pwn"}, ScanFunc: "", ExploitFunc: "GenerateWebshell", LevelMin: SkillExpert},
			},
		},
		{
			Name: "IoT & Protocols", NameAr: "إنترنت الأشياء والبروتوكولات",
			Description: "IoT protocols: MQTT, CoAP, AMQP, Bluetooth",
			Vulnerabilities: []VulnEntry{
				{ID: "mqtt_noauth", Name: "MQTT No Authentication", NameAr: "MQTT بدون مصادقة", Description: "MQTT broker without auth", Severity: "high", Flags: []string{"--iot"}, ScanFunc: "TestMQTTNoAuth", ExploitFunc: "", LevelMin: SkillIntermediate},
				{ID: "mqtt_enum", Name: "MQTT Topic Enumeration", NameAr: "تعداد مواضيع MQTT", Description: "MQTT topic enumeration", Severity: "high", Flags: []string{"--iot"}, ScanFunc: "EnumerateMQTTTopics", ExploitFunc: "", LevelMin: SkillIntermediate},
				{ID: "coap_noauth", Name: "CoAP No Authentication", NameAr: "CoAP بدون مصادقة", Description: "CoAP without auth", Severity: "high", Flags: []string{"--iot"}, ScanFunc: "ScanCoAP", ExploitFunc: "", LevelMin: SkillIntermediate},
				{ID: "amqp_noauth", Name: "AMQP No Authentication", NameAr: "AMQP بدون مصادقة", Description: "AMQP broker without auth", Severity: "high", Flags: []string{"--iot"}, ScanFunc: "TestAMQPNoAuth", ExploitFunc: "", LevelMin: SkillIntermediate},
				{ID: "bluetooth", Name: "Bluetooth Scanning", NameAr: "مسح Bluetooth", Description: "Bluetooth device discovery", Severity: "info", Flags: []string{"--iot"}, ScanFunc: "ScanBluetoothDevices", ExploitFunc: "", LevelMin: SkillBeginner},
			},
		},
		{
			Name: "OSINT & Reconnaissance", NameAr: "الاستخبارات مفتوحة المصدر",
			Description: "Open-source intelligence gathering",
			Vulnerabilities: []VulnEntry{
				{ID: "shodan", Name: "Shodan Lookup", NameAr: "بحث Shodan", Description: "Shodan host/service lookup", Severity: "info", Flags: []string{"--osint"}, ScanFunc: "ShodanHostLookup", ExploitFunc: "", LevelMin: SkillBeginner},
				{ID: "virustotal", Name: "VirusTotal Lookup", NameAr: "بحث VirusTotal", Description: "VirusTotal domain/IP lookup", Severity: "info", Flags: []string{"--osint"}, ScanFunc: "VirusTotalLookup", ExploitFunc: "", LevelMin: SkillBeginner},
				{ID: "securitytrails", Name: "SecurityTrails", NameAr: "بحث SecurityTrails", Description: "SecurityTrails subdomain enumeration", Severity: "info", Flags: []string{"--osint"}, ScanFunc: "SecurityTrailsSubdomains", ExploitFunc: "", LevelMin: SkillBeginner},
				{ID: "ai_osint", Name: "AI-Powered OSINT", NameAr: "OSINT بالذكاء الاصطناعي", Description: "AI-driven intelligence gathering", Severity: "info", Flags: []string{"--osint", "--ai"}, ScanFunc: "PerformAIOSINT", ExploitFunc: "", LevelMin: SkillIntermediate},
				{ID: "tech_fingerprint", Name: "Technology Fingerprinting", NameAr: "بصمة التقنيات", Description: "Web technology stack detection", Severity: "info", Flags: []string{"--tech"}, ScanFunc: "DetectTechnologies", ExploitFunc: "", LevelMin: SkillBeginner},
				{ID: "cms_fingerprint", Name: "CMS Fingerprinting", NameAr: "بصمة CMS", Description: "CMS detection (WordPress, Joomla, Drupal)", Severity: "info", Flags: []string{"--cms"}, ScanFunc: "FingerprintCMS", ExploitFunc: "", LevelMin: SkillBeginner},
				{ID: "crawl", Name: "Web Crawling", NameAr: "الزحف على الويب", Description: "Web page crawling and analysis", Severity: "info", Flags: []string{"--crawl"}, ScanFunc: "CrawlDomain", ExploitFunc: "", LevelMin: SkillBeginner},
				{ID: "dir_fuzz", Name: "Directory Fuzzing", NameAr: "تخمين الدلائل", Description: "Directory/file brute forcing", Severity: "medium", Flags: []string{"--dir-fuzz"}, ScanFunc: "DirFuzz", ExploitFunc: "", LevelMin: SkillIntermediate},
				{ID: "git_leak", Name: "Git Repository Leak", NameAr: "تسريب Git", Description: "Exposed .git directory", Severity: "high", Flags: []string{"--git-leak"}, ScanFunc: "DetectGitLeak", ExploitFunc: "", LevelMin: SkillBeginner},
				{ID: "backup_files", Name: "Backup File Discovery", NameAr: "اكتشاف الملفات الاحتياطية", Description: "Sensitive backup file discovery", Severity: "high", Flags: []string{"--backup"}, ScanFunc: "FindBackupFiles", ExploitFunc: "", LevelMin: SkillBeginner},
			},
		},
	}
}

func FindVulnByID(id string) *VulnEntry {
	id = strings.ToLower(strings.TrimSpace(id))
	for _, cat := range VulnCatalog {
		for _, v := range cat.Vulnerabilities {
			if strings.EqualFold(v.ID, id) {
				return &v
			}
		}
	}
	return nil
}

func SearchVulns(query string) []VulnEntry {
	query = strings.ToLower(query)
	var results []VulnEntry
	seen := make(map[string]bool)
	for _, cat := range VulnCatalog {
		for _, v := range cat.Vulnerabilities {
			if seen[v.ID] {
				continue
			}
			if strings.Contains(strings.ToLower(v.ID), query) ||
				strings.Contains(strings.ToLower(v.Name), query) ||
				strings.Contains(strings.ToLower(v.NameAr), query) ||
				strings.Contains(strings.ToLower(v.Description), query) {
				results = append(results, v)
				seen[v.ID] = true
			}
		}
	}
	return results
}

func AllVulnIDs() []string {
	var ids []string
	seen := make(map[string]bool)
	for _, cat := range VulnCatalog {
		for _, v := range cat.Vulnerabilities {
			if !seen[v.ID] {
				ids = append(ids, v.ID)
				seen[v.ID] = true
			}
		}
	}
	sort.Strings(ids)
	return ids
}

func AllVulnEntries() []VulnEntry {
	var entries []VulnEntry
	seen := make(map[string]bool)
	for _, cat := range VulnCatalog {
		for _, v := range cat.Vulnerabilities {
			if !seen[v.ID] {
				entries = append(entries, v)
				seen[v.ID] = true
			}
		}
	}
	return entries
}

func VulnsForLevel(level SkillLevel) []VulnEntry {
	var entries []VulnEntry
	seen := make(map[string]bool)
	for _, cat := range VulnCatalog {
		for _, v := range cat.Vulnerabilities {
			if seen[v.ID] {
				continue
			}
			if v.LevelMin <= level {
				entries = append(entries, v)
				seen[v.ID] = true
			}
		}
	}
	return entries
}

func ValidateVulnIDs(ids []string) (valid []string, invalid []string) {
	allValid := AllVulnIDs()
	validSet := make(map[string]bool)
	for _, v := range allValid {
		validSet[strings.ToLower(v)] = true
	}
	for _, id := range ids {
		id = strings.ToLower(strings.TrimSpace(id))
		if id == "" {
			continue
		}
		if validSet[id] {
			valid = append(valid, id)
		} else {
			invalid = append(invalid, id)
		}
	}
	return
}

func FormatVulnList(ids []string, lang string) string {
	if len(ids) == 0 {
		if lang == "ar" {
			return "الكل (جميع الثغرات)"
		}
		return "All (every vulnerability)"
	}
	var names []string
	for _, id := range ids {
		if v := FindVulnByID(id); v != nil {
			if lang == "ar" && v.NameAr != "" {
				names = append(names, v.NameAr)
			} else {
				names = append(names, v.Name)
			}
		} else {
			names = append(names, id)
		}
	}
	if len(names) <= 5 {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s +%d more", strings.Join(names[:5], ", "), len(names)-5)
}
