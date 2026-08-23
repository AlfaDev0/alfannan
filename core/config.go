package core

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
)

var Version = "1.0"
var Author = "Ahmed Ayman Fikry"
var Phone = "+20 10 36795229"
var Team = "Al-Wahsh-Lab"

type AuthContext struct {
	Headers map[string]string `json:"headers,omitempty"`
	Cookies map[string]string `json:"cookies,omitempty"`
	JWT     string            `json:"jwt,omitempty"`
}

type C2Config struct {
	Enabled       bool   `json:"enabled"`
	ListenAddr    string `json:"listen_addr"`
	ListenPort    int    `json:"listen_port"`
	JitterMin     int    `json:"jitter_min"`
	JitterMax     int    `json:"jitter_max"`
	KillDate      string `json:"kill_date"`
	UserAgent     string `json:"user_agent"`
	JA3Signature  string `json:"ja3_signature"`
	SleepTime     int    `json:"sleep_time"`
	Protocol      string `json:"protocol"`
	PSK           string `json:"psk"`
	Proxy         string `json:"proxy"`
	Domains       string `json:"domains"`
	UserAgentPath string `json:"user_agent_path"`
	DNSResolver   string `json:"dns_resolver"`
	DNSDelay      int    `json:"dns_delay"`
	WSURL         string `json:"ws_url"`
	HTTPProxy     string `json:"http_proxy"`
	CertFile      string `json:"cert_file"`
	KeyFile       string `json:"key_file"`
	MaxRetry      int    `json:"max_retry"`
	EnableHTTP    bool   `json:"enable_http"`
	EnableDNS     bool   `json:"enable_dns"`
	EnableWS      bool   `json:"enable_ws"`
	EnableProfile bool   `json:"enable_profile"`
}

type ADConfig struct {
	Domain       string   `json:"domain"`
	DCIP         string   `json:"dc_ip"`
	Username     string   `json:"username"`
	Password     string   `json:"password"`
	DomainSID    string   `json:"domain_sid"`
	KRBTGTHash   string   `json:"krbtgt_hash"`
	LDAPPort     int      `json:"ldap_port"`
	KDCPort      int      `json:"kdc_port"`
	SMBPort      int      `json:"smb_port"`
	GCDPort      int      `json:"gcd_port"`
	TargetUsers  []string `json:"target_users"`
	TargetSPNs   []string `json:"target_spns"`
	HashFile     string   `json:"hash_file"`
	OutputFormat string   `json:"output_format"`
	LDAPQuery    string   `json:"ldap_query"`
	UseLDAPS     bool     `json:"use_ldaps"`
	Kerberoast   bool     `json:"kerberoast"`
	ASREPRoast   bool     `json:"asrep_roast"`
	DCSync       bool     `json:"dcsync"`
	GoldenTicket bool     `json:"golden_ticket"`
	SilverTicket bool     `json:"silver_ticket"`
	SMBRelay     bool     `json:"smb_relay"`
	ACLAbuse     bool     `json:"acl_abuse"`
	BloodHound   bool     `json:"bloodhound"`
	NTLMRelay    bool     `json:"ntlm_relay"`
	PKINIT       bool     `json:"pkinit"`
	RBCD         bool     `json:"rbcd"`
}

type CloudPivotConfig struct {
	AWSEnabled     bool     `json:"aws_enabled"`
	GCPEnabled     bool     `json:"gcp_enabled"`
	AzureEnabled   bool     `json:"azure_enabled"`
	K8sEnabled     bool     `json:"k8s_enabled"`
	LambdaEnabled  bool     `json:"lambda_enabled"`
	CIEnabled      bool     `json:"ci_enabled"`
	SAEnabled      bool     `json:"sa_enabled"`
	AWSProfile     string   `json:"aws_profile"`
	Kubeconfig     string   `json:"kubeconfig"`
	K8sNamespace   string   `json:"k8s_namespace"`
	K8sPodName     string   `json:"k8s_pod_name"`
	LambdaRegion   string   `json:"lambda_region"`
	LambdaFuncName string   `json:"lambda_func_name"`
	CIPlatforms    []string `json:"ci_platforms"`
	SADomains      []string `json:"sa_domains"`
	SAApiKeys      []string `json:"sa_api_keys"`
	TokenFile      string   `json:"token_file"`
	MetadataIP     string   `json:"metadata_ip"`
	IAMRole        string   `json:"iam_role"`
}

type EvasionConfig struct {
	Enabled          bool   `json:"enabled"`
	AMSIBypass       bool   `json:"amsi_bypass"`
	ETWBypass        bool   `json:"etw_bypass"`
	SandboxDetect    bool   `json:"sandbox_detect"`
	Polymorphic      bool   `json:"polymorphic"`
	SyscallHooking   bool   `json:"syscall_hooking"`
	Unhooking        bool   `json:"unhooking"`
	ShellcodeEnc     string `json:"shellcode_enc"`
	SleepMask        bool   `json:"sleep_mask"`
	IndirectSyscalls bool   `json:"indirect_syscalls"`
	DelayJitter      int    `json:"delay_jitter"`
	MaxDelay         int    `json:"max_delay"`
	PPIDspoof        int    `json:"ppid_spoof"`
	AllocTech        string `json:"alloc_tech"`
	RWXPages         bool   `json:"rwx_pages"`
}

type MLConfig struct {
	Enabled         bool    `json:"enabled"`
	ModelPath       string  `json:"model_path"`
	Threshold       float64 `json:"threshold"`
	ClassifyWAF     bool    `json:"classify_waf"`
	ClassifyPayload bool    `json:"classify_payload"`
	FingerprintWAF  bool    `json:"fingerprint_waf"`
	WordlistGen     bool    `json:"wordlist_gen"`
	PythonPath      string  `json:"python_path"`
	ModelType       string  `json:"model_type"`
	FeatureExtract  bool    `json:"feature_extract"`
	BatchSize       int     `json:"batch_size"`
	GPUMode         bool    `json:"gpu_mode"`
	RLLearning      bool    `json:"rl_learning"`
	OllamaEnabled   bool    `json:"ollama_enabled"`
	OllamaURL       string  `json:"ollama_url"`
	OllamaModel     string  `json:"ollama_model"`
	RLWAFType       int     `json:"rl_waf_type"`
	RLEpisodes      int     `json:"rl_episodes"`
}

type PluginConfig struct {
	Enabled     bool     `json:"enabled"`
	GRPCListen  string   `json:"grpc_listen"`
	HotReload   bool     `json:"hot_reload"`
	PluginDir   string   `json:"plugin_dir"`
	AllowedAPIs []string `json:"allowed_apis"`
	Timeout     int      `json:"timeout"`
	MaxPlugins  int      `json:"max_plugins"`
}

type Config struct {
	Threads           int               `json:"threads"`
	Timeout           int               `json:"timeout"`
	Delay             int               `json:"delay"`
	OutputDir         string            `json:"output_dir"`
	DeepScan          bool              `json:"deep"`
	StealthMode       bool              `json:"stealth"`
	Verbose           bool              `json:"verbose"`
	PortRange         string            `json:"port_range"`
	MaxSubdomains     int               `json:"max_subdomains"`
	ShodanKey         string            `json:"shodan_key"`
	VirusTotalKey     string            `json:"virustotal_key"`
	SecurityTrailsKey string            `json:"securitytrails_key"`
	TelegramToken     string            `json:"telegram_token"`
	TelegramChat      string            `json:"telegram_chat"`
	WordlistPath      string            `json:"wordlist_path"`
	Proxy             string            `json:"proxy"`
	NvdAPIKey         string            `json:"nvd_api_key"`
	PasswordHash      string            `json:"password_hash,omitempty"`
	Silent            bool              `json:"silent"`
	BankingScan       bool              `json:"banking_scan"`
	EnterpriseScan    bool              `json:"enterprise_scan"`
	PluginScan        bool              `json:"plugin_scan"`
	Auth              AuthContext       `json:"auth,omitempty"`
	Throttle          *AdaptiveThrottle `json:"-"`
	C2                C2Config          `json:"c2,omitempty"`
	AD                ADConfig          `json:"ad,omitempty"`
	CloudPivot        CloudPivotConfig  `json:"cloud_pivot,omitempty"`
	Evasion           EvasionConfig     `json:"evasion,omitempty"`
	ML                MLConfig          `json:"ml,omitempty"`
	Plugin            PluginConfig      `json:"plugin,omitempty"`
}

var CFG = &Config{
	Threads:       200,
	Timeout:       10,
	Delay:         0,
	OutputDir:     "Alfannan_Reports",
	DeepScan:      false,
	StealthMode:   false,
	Verbose:       false,
	PortRange:     "common",
	MaxSubdomains: 2000,
	NvdAPIKey:     "",
	Silent:        false,
	C2: C2Config{
		ListenAddr:    "0.0.0.0",
		ListenPort:    443,
		JitterMin:     1000,
		JitterMax:     5000,
		SleepTime:     5000,
		Protocol:      "https",
		DNSResolver:   "8.8.8.8",
		MaxRetry:      3,
		EnableHTTP:    true,
		EnableDNS:     false,
		EnableWS:      false,
		EnableProfile: true,
	},
	AD: ADConfig{
		LDAPPort:     389,
		KDCPort:      88,
		SMBPort:      445,
		GCDPort:      3268,
		UseLDAPS:     false,
		OutputFormat: "hashcat",
	},
	CloudPivot: CloudPivotConfig{
		MetadataIP: "169.254.169.254",
	},
	Plugin: PluginConfig{
		PluginDir:  "scripts",
		Timeout:    30,
		MaxPlugins: 10,
	},
}

func (c *Config) LoadFile(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, &c)
}

func (c *Config) EnsureOutputDir() error {
	return os.MkdirAll(c.OutputDir, 0755)
}

func (c *Config) ProxyURL() (*url.URL, error) {
	if c.Proxy == "" {
		return nil, nil
	}
	return url.Parse(c.Proxy)
}

func (c *Config) HasCustomWordlist() bool {
	return c.WordlistPath != ""
}

func (c *Config) ReportPath(name, ext string) string {
	return filepath.Join(c.OutputDir, name+"."+ext)
}
