package scanner

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

type TakeoverResult struct {
	Domain      string `json:"domain"`
	CNAME       string `json:"cname,omitempty"`
	Service     string `json:"service,omitempty"`
	Vulnerable  bool   `json:"vulnerable"`
	Reason      string `json:"reason,omitempty"`
}

var takeoverSignatures = []struct {
	Service    string
	CNAMEPattern string
	Indicators []string
}{
	{"AWS S3", "s3.amazonaws.com",
		[]string{"NoSuchBucket", "The specified bucket does not exist", "Code: NoSuchBucket"}},
	{"AWS CloudFront", "cloudfront.net",
		[]string{"X-Amz-Cf-Id", "cloudfront", "ERROR: The request could not be satisfied"}},
	{"AWS ELB", "elb.amazonaws.com",
		[]string{"There is no ACTIVE Load Balancer"}},
	{"Azure", "azureedge.net",
		[]string{"InvalidQueryParameterValue", "The specified resource does not exist"}},
	{"Azure", "cloudapp.net",
		[]string{"The specified resource does not exist"}},
	{"Azure", "azurewebsites.net",
		[]string{"There is no site deployed at", "404 Not Found"}},
	{"Azure Traffic Manager", "trafficmanager.net",
		[]string{"The resource you are looking for has been removed"}},
	{"GitHub Pages", "github.io",
		[]string{"There isn't a GitHub Pages site here", "404: Not Found"}},
	{"GitLab", "gitlab.io",
		[]string{"The page you're looking for could not be found"}},
	{"Heroku", "herokuapp.com",
		[]string{"No such app", "There is no app configured at that hostname"}},
	{"Shopify", "myshopify.com",
		[]string{"Sorry, this shop is currently unavailable"}},
	{"WordPress", "unblog.com",
		[]string{"Do you want to register"}},
	{"Campaign Monitor", "createsend.com",
		[]string{"Trying to access your account"}},
	{"Cargo Collective", "cargocollective.com",
		[]string{"404 Not Found"}},
	{"Fastly", "fastly.net",
		[]string{"The request could not be satisfied", "Fastly error: unknown domain"}},
	{"Fly.io", "fly.io",
		[]string{"Page not found", "401 Authorization Required"}},
	{"Ghost", "ghost.io",
		[]string{"The thing you were looking for is no longer here"}},
	{"Google Cloud Storage", "storage.googleapis.com",
		[]string{"The specified bucket does not exist", "404 Not Found"}},
	{"Google Cloud", "appspot.com",
		[]string{"Error: Not Found"}},
	{"Heroku", "herokudns.com",
		[]string{"There is no app configured at that hostname"}},
	{"Netlify", "netlify.app",
		[]string{"Not found - Request ID", "Page not found"}},
	{"Pantheon", "pantheonsite.io",
		[]string{"The gods are wise", "404: Page not found"}},
	{"Readme.io", "readme.io",
		[]string{"Project doesn't exist", "404"}},
	{"SendGrid", "sendgrid.net",
		[]string{"Domain not found", "There is no account"}},
	{"StatusPage", "statuspage.io",
		[]string{"The page you're looking for doesn't exist"}},
	{"Strikingly", "strikingly.com",
		[]string{"Page not found"}},
	{"Surge.sh", "surge.sh",
		[]string{"project not found"}},
	{"Tilda", "tilda.ws",
		[]string{"Domain has already been parked"}},
	{"Tumblr", "tumblr.com",
		[]string{"There's nothing here", "Whatever you were looking for doesn't currently exist"}},
	{"Webflow", "webflow.io",
		[]string{"The page you are looking for doesn't exist"}},
	{"WordPress", "wpengine.com",
		[]string{"The site you were looking for couldn't be found"}},
}

func CheckTakeover(domain string, timeout int) *TakeoverResult {
	cname, err := net.LookupCNAME(domain)
	if err != nil {
		return nil
	}
	cname = strings.TrimSuffix(cname, ".")
	cnameLower := strings.ToLower(cname)

	for _, sig := range takeoverSignatures {
		if !strings.Contains(cnameLower, strings.ToLower(sig.CNAMEPattern)) {
			continue
		}

		client := &http.Client{
			Timeout: time.Duration(timeout) * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}

		url := fmt.Sprintf("https://%s/", domain)
		req, _ := http.NewRequest("GET", url, nil)
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64)")

		resp, err := client.Do(req)
		if err != nil {
			return &TakeoverResult{
				Domain:     domain,
				CNAME:      cname,
				Service:    sig.Service,
				Vulnerable: false,
				Reason:     "unreachable",
			}
		}
		defer resp.Body.Close()

		body := make([]byte, 5000)
		n, _ := resp.Body.Read(body)
		bodyStr := string(body[:n])

		for _, indicator := range sig.Indicators {
			if strings.Contains(bodyStr, indicator) {
				return &TakeoverResult{
					Domain:     domain,
					CNAME:      cname,
					Service:    sig.Service,
					Vulnerable: true,
					Reason:     indicator,
				}
			}
		}

		return &TakeoverResult{
			Domain:     domain,
			CNAME:      cname,
			Service:    sig.Service,
			Vulnerable: false,
			Reason:     fmt.Sprintf("points to %s but no takeover indicators found", sig.Service),
		}
	}

	return nil
}

func CheckSubdomainTakeovers(subdomains []SubdomainResult, timeout int) []TakeoverResult {
	var results []TakeoverResult
	for _, sub := range subdomains {
		result := CheckTakeover(sub.Domain, timeout)
		if result != nil {
			results = append(results, *result)
		}
	}
	return results
}
