package scanner

import (
	"fmt"
	"net/http"
	"strings"
)

type TechResult struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	Certainty int  `json:"certainty"`
}

var techSignatures = []struct {
	Name      string
	Signature string
	Header    bool
	Body      bool
}{
	{"Apache", "Server: Apache", true, false},
	{"nginx", "Server: nginx", true, false},
	{"IIS", "Server: IIS", true, false},
	{"IIS", "Server: Microsoft-IIS", true, false},
	{"Cloudflare", "Server: cloudflare", true, false},
	{"Node.js", "x-powered-by: Express", true, false},
	{"Node.js", "Server: Node.js", true, false},
	{"PHP", "x-powered-by: PHP", true, false},
	{"Python", "Server: Python", true, false},
	{"OpenResty", "Server: openresty", true, false},
	{"Caddy", "Server: Caddy", true, false},
	{"Tomcat", "Server: Apache-Coyote", true, false},
	{"Tomcat", "Server: Tomcat", true, false},
	{"JBoss", "Server: JBoss", true, false},
	{"WebLogic", "Server: WebLogic", true, false},
	{"WebSphere", "Server: WebSphere", true, false},
	{"LiteSpeed", "Server: LiteSpeed", true, false},
	{"Jetty", "Server: Jetty", true, false},
	{"WordPress", "wp-content", false, true},
	{"WordPress", "wp-json", false, true},
	{"WordPress", "wp-includes", false, true},
	{"Drupal", "sites/default", false, true},
	{"Drupal", "Drupal.settings", false, true},
	{"Joomla", "com_content", false, true},
	{"Joomla", "joomla", false, true},
	{"Magento", "Mage.Cookies", false, true},
	{"Magento", "magento", false, true},
	{"Shopify", "myshopify.com", false, true},
	{"WooCommerce", "woocommerce", false, true},
	{"Laravel", "laravel_session", false, true},
	{"Laravel", "x-powered-by: Laravel", true, false},
	{"Symfony", "symfony", false, true},
	{"Yii", "yii_", false, true},
	{"CakePHP", "CakePHP", false, true},
	{"CodeIgniter", "ci_session", false, true},
	{"Ruby on Rails", "x-powered-by: Phusion", true, false},
	{"Ruby on Rails", "rails", false, true},
	{"Django", "csrftoken", false, true},
	{"Django", "django", false, true},
	{"Flask", "flask", false, true},
	{"ASP.NET", "x-aspnet-version", true, false},
	{"ASP.NET", "__viewstate", false, true},
	{"React", "react", false, true},
	{"Angular", "angular", false, true},
	{"Vue.js", "vue.js", false, true},
	{"jQuery", "jquery", false, true},
	{"Bootstrap", "bootstrap", false, true},
	{"Sentry", "sentry", false, true},
	{"Google Analytics", "google-analytics", false, true},
	{"Google Tag Manager", "gtm.start", false, true},
	{"Facebook Pixel", "fbq(", false, true},
	{"CloudFront", "x-amz-cf-id", true, false},
	{"Akamai", "x-akamai", true, false},
	{"Fastly", "x-served-by", true, false},
	{"Varnish", "x-varnish", true, false},
	{"Elasticsearch", "x-elasticsearch", true, false},
	{"Protected by", "protected by", false, true},
}

func DetectTechnologies(host string, timeout int) []TechResult {
	found := []TechResult{}
	seen := map[string]int{}

	urls := []string{
		fmt.Sprintf("https://%s/", host),
		fmt.Sprintf("http://%s/", host),
	}

	client := &http.Client{
		Timeout: timeoutDuration(timeout),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 2 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	var headers map[string]string
	var body string

	for _, url := range urls {
		req, err := http.NewRequest("GET", url, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; Alfannan/1.0)")

		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		defer resp.Body.Close()

		headers = make(map[string]string)
		for k, v := range resp.Header {
			headers[strings.ToLower(k)] = strings.Join(v, " ")
		}

		buf := make([]byte, 100000)
		n, _ := resp.Body.Read(buf)
		body = strings.ToLower(string(buf[:n]))
		break
	}

	if headers == nil {
		return found
	}

	headerStr := ""
	for k, v := range headers {
		headerStr += k + ": " + v + "\n"
	}
	headerLower := strings.ToLower(headerStr)

	for _, tech := range techSignatures {
		sigLower := strings.ToLower(tech.Signature)
		matched := false

		if tech.Header && strings.Contains(headerLower, sigLower) {
			matched = true
		}
		if tech.Body && strings.Contains(body, sigLower) {
			matched = true
		}

		if matched {
			seen[tech.Name]++
		}
	}

	for name, count := range seen {
		certainty := 70 + (count-1)*15
		if certainty > 99 {
			certainty = 99
		}
		found = append(found, TechResult{
			Name:      name,
			Certainty: certainty,
		})
	}

	return found
}
