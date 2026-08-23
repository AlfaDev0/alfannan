package scanner

import (
	"fmt"
	"net/http"
	"strings"
)

type WAFResult struct {
	Name    string `json:"name"`
	Detected bool  `json:"detected"`
	Certainty int  `json:"certainty"`
}

func DetectWAF(host string, timeout int) []WAFResult {
	results := []WAFResult{}
	url := fmt.Sprintf("https://%s/", host)

	client := &http.Client{
		Timeout: timeoutDuration(timeout),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return results
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")

	resp, err := client.Do(req)
	if err != nil {
		return results
	}
	defer resp.Body.Close()

	headers := ""
	for k, v := range resp.Header {
		headers += fmt.Sprintf("%s: %s\n", strings.ToLower(k), strings.Join(v, " "))
	}

	cookies := ""
	if len(resp.Cookies()) > 0 {
		cookies = strings.Join(func() []string {
			cs := make([]string, len(resp.Cookies()))
			for i, c := range resp.Cookies() {
				cs[i] = c.Name
			}
			return cs
		}(), " ")
	}

	body := make([]byte, 2000)
	resp.Body.Read(body)
	bodyStr := strings.ToLower(string(body))

	wafs := []struct {
		Name      string
		Signatures []string
		Certainty int
	}{
		{"Cloudflare", []string{"cloudflare", "cf-ray", "__cfduid", "cf-cache-status", "cf-ray"}, 95},
		{"Cloudflare", []string{"server: cloudflare"}, 99},
		{"AkamaiGHost", []string{"akamai", "akamaighost", "x-akamai"}, 90},
		{"AWS WAF", []string{"awswaf", "aws-waf", "x-amz-cf-id", "x-amzn-requestid"}, 85},
		{"AWS WAF", []string{"x-amzn-trace-id"}, 60},
		{"Azure WAF (Front Door)", []string{"x-azure-ref", "azure-frontdoor"}, 85},
		{"Azure WAF (App Gateway)", []string{"x-powered-by: azure", "appgw"}, 80},
		{"CloudFront", []string{"x-amz-cf-id", "cloudfront", "x-amz-cf-pop"}, 80},
		{"Fastly", []string{"x-served-by: cache", "x-cache-hits", "x-cache: hit", "fastly-ssl"}, 75},
		{"Imperva / Incapsula", []string{"incapsula", "x-iinfo", "x-cdn: incapsula", "imperva"}, 90},
		{"Sucuri / CloudProxy", []string{"sucuri", "x-sucuri-id", "x-sucuri-cache"}, 90},
		{"StackPath", []string{"stackpath"}, 60},
		{"Fortinet FortiWeb", []string{"fortiweb", "x-cs-ft"}, 85},
		{"F5 BIG-IP ASM", []string{"bigip", "f5", "x-wa-info", "x-asm-info"}, 85},
		{"Barracuda WAF", []string{"barracuda", "barra"}, 70},
		{"Citrix NetScaler", []string{"netscaler", "citrix", "ns_af", "x-ns"}, 80},
		{"Palo Alto", []string{"panos", "x-pan"}, 65},
		{"ModSecurity", []string{"mod_security", "modsecurity", "no-trace"}, 70},
		{"Wordfence", []string{"wordfence"}, 65},
		{"SiteGround", []string{"sg-server", "sg-user-agent"}, 60},
		{"Comodo WAF", []string{"comodo", "protected by"}, 55},
		{"Radware", []string{"radware", "x-msns"}, 65},
		{"Sitelock", []string{"sitelock"}, 55},
		{"Airlock", []string{"airlock", "al-lb"}, 60},
		{"Varnish", []string{"x-varnish", "via: 1.1 varnish"}, 70},
		{"Naxsi", []string{"naxsi"}, 60},
		{"WebKnight", []string{"webknight"}, 60},
		{"Profense", []string{"profense"}, 55},
		{"Safe3 WAF", []string{"safe3waf", "safe3"}, 55},
		{"URLScan", []string{"urlscan"}, 50},
		{"DotDefender", []string{"dotdefender"}, 55},
		{"Kona WAF (Akamai)", []string{"x-kona"}, 75},
		{"Yundun", []string{"yundun"}, 50},
		{"Safedog", []string{"safedog", "sd-id"}, 55},
		{"DDoS-Guard", []string{"ddos-guard"}, 65},
		{"Reblaze", []string{"reblaze"}, 55},
		{"ChinaCache", []string{"chinacache", "x-cncache"}, 50},
		{"Edgecast", []string{"edgecast", "ecs-"}, 50},
		{"CrawlProtect", []string{"crawlprotect"}, 45},
		{"Aliyun WAF", []string{"aliyun", "x-cdn: aliyun"}, 75},
		{"GCP Cloud Armor", []string{"x-goog", "cloud-armor"}, 70},
		{"Qrator", []string{"qrator"}, 55},
		{"BlockDoS", []string{"blockdos"}, 50},
		{"Approach", []string{"approach"}, 50},
		{"HyperGuard", []string{"hyperguard", "x-hyperguard"}, 60},
		{"Instart", []string{"instart"}, 55},
		{"Jiasule", []string{"jiasule"}, 50},
		{"KeyCDN", []string{"keycdn"}, 50},
	}

	for _, w := range wafs {
		detected := false
		for _, sig := range w.Signatures {
			sig = strings.ToLower(sig)
			if strings.Contains(headers, sig) || strings.Contains(cookies, sig) || strings.Contains(bodyStr, sig) {
				detected = true
				break
			}
		}
		if detected {
			found := false
			for i, r := range results {
				if r.Name == w.Name {
					if w.Certainty > r.Certainty {
						results[i].Certainty = w.Certainty
					}
					found = true
					break
				}
			}
			if !found {
				results = append(results, WAFResult{Name: w.Name, Detected: true, Certainty: w.Certainty})
			}
		}
	}

	return results
}
