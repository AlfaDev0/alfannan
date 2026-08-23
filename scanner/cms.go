package scanner

import (
	"fmt"
	"io"
	"net/http"
	"regexp"
	"time"
)

type CMSResult struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	URL     string `json:"url,omitempty"`
	Files   []string `json:"files,omitempty"`
}

var cmsFingerprints = []struct {
	Name      string
	Paths     []string
	Files     map[string]*regexp.Regexp
	VersionFn func(body string) string
}{
	{
		Name:  "WordPress",
		Paths: []string{"/wp-admin/", "/wp-content/", "/wp-includes/", "/wp-login.php", "/xmlrpc.php"},
		Files: map[string]*regexp.Regexp{
			"/readme.html":            regexp.MustCompile(`WordPress\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?)`),
			"/wp-links-opml.php":      regexp.MustCompile(`generator="wordpress/([0-9.]+)"`),
			"/feed/":                  regexp.MustCompile(`WordPress\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?)`),
		},
		VersionFn: func(body string) string {
			re := regexp.MustCompile(`generator" content="WordPress ([0-9.]+)"`)
			if m := re.FindStringSubmatch(body); len(m) > 1 {
				return m[1]
			}
			re2 := regexp.MustCompile(`/wp-includes/js/wp-embed.min.js\?ver=([0-9.]+)`)
			if m := re2.FindStringSubmatch(body); len(m) > 1 {
				return m[1]
			}
			return ""
		},
	},
	{
		Name:  "Joomla",
		Paths: []string{"/administrator/", "/components/", "/modules/", "/templates/", "/includes/"},
		Files: map[string]*regexp.Regexp{
			"/administrator/manifests/files/joomla.xml": regexp.MustCompile(`<version>([0-9.]+)</version>`),
			"/README.txt":                              regexp.MustCompile(`Joomla! ([0-9.]+)`),
		},
		VersionFn: func(body string) string {
			re := regexp.MustCompile(`generator" content="Joomla! - Open Source Content Management" />\s*<meta name="version" content="([0-9.]+)"`)
			if m := re.FindStringSubmatch(body); len(m) > 1 {
				return m[1]
			}
			return ""
		},
	},
	{
		Name:  "Drupal",
		Paths: []string{"/sites/", "/core/", "/modules/", "/themes/", "/profiles/"},
		Files: map[string]*regexp.Regexp{
			"/core/CHANGELOG.txt": regexp.MustCompile(`Drupal ([0-9.]+),`),
		},
		VersionFn: func(body string) string {
			re := regexp.MustCompile(`generator" content="Drupal ([0-9.]+)"`)
			if m := re.FindStringSubmatch(body); len(m) > 1 {
				return m[1]
			}
			re2 := regexp.MustCompile(`/core/misc/drupal.js\?v=([0-9.]+)`)
			if m := re2.FindStringSubmatch(body); len(m) > 1 {
				return m[1]
			}
			return ""
		},
	},
	{
		Name:  "Magento",
		Paths: []string{"/skin/", "/media/", "/app/", "/lib/", "/errors/"},
		Files: map[string]*regexp.Regexp{
			"/magento_version": regexp.MustCompile(`([0-9]+\.[0-9]+\.[0-9]+)`),
		},
		VersionFn: func(body string) string {
			re := regexp.MustCompile(`/js/mage/translate.js\?v=([0-9.]+)`)
			if m := re.FindStringSubmatch(body); len(m) > 1 {
				return m[1]
			}
			return ""
		},
	},
	{
		Name:  "Laravel",
		Paths: []string{"/artisan", "/vendor/", "/storage/", "/bootstrap/"},
		VersionFn: func(body string) string {
			re := regexp.MustCompile(`Laravel v([0-9.]+)`)
			if m := re.FindStringSubmatch(body); len(m) > 1 {
				return m[1]
			}
			return ""
		},
	},
	{
		Name:  "ASP.NET",
		Paths: []string{"/WebResource.axd", "/ScriptResource.axd", "/__utm.gif"},
		VersionFn: func(body string) string {
			return ""
		},
	},
	{
		Name:  "Ruby on Rails",
		Paths: []string{"/assets/", "/rails/", "/rails/info"},
		VersionFn: func(body string) string {
			re := regexp.MustCompile(`Rails ([0-9.]+)`)
			if m := re.FindStringSubmatch(body); len(m) > 1 {
				return m[1]
			}
			return ""
		},
	},
	{
		Name:  "Django",
		Paths: []string{"/admin/", "/static/admin/", "/__debug__/"},
		VersionFn: func(body string) string {
			re := regexp.MustCompile(`Django ([0-9.]+)`)
			if m := re.FindStringSubmatch(body); len(m) > 1 {
				return m[1]
			}
			return ""
		},
	},
	{
		Name:  "Tomcat",
		Paths: []string{"/manager/html", "/docs/", "/examples/"},
		Files: map[string]*regexp.Regexp{
			"/README.txt": regexp.MustCompile(`Apache Tomcat/([0-9.]+)`),
		},
		VersionFn: func(body string) string {
			re := regexp.MustCompile(`Apache Tomcat/([0-9.]+)`)
			if m := re.FindStringSubmatch(body); len(m) > 1 {
				return m[1]
			}
			return ""
		},
	},
	{
		Name:  "nginx",
		Paths: []string{"/nginx-status", "/nginx_test"},
		VersionFn: func(body string) string {
			return ""
		},
	},
}

func FingerprintCMS(host string, timeout int) []CMSResult {
	var results []CMSResult
	client := &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 2 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	baseURL := fmt.Sprintf("https://%s", host)

	body := fetchBody(client, baseURL+"/")

	for _, cms := range cmsFingerprints {
		result := CMSResult{Name: cms.Name, URL: baseURL}

		pathsFound := 0
		for _, path := range cms.Paths {
			resp, err := client.Get(baseURL + path)
			if err != nil {
				continue
			}
			resp.Body.Close()
			if resp.StatusCode == 200 || resp.StatusCode == 301 || resp.StatusCode == 302 || resp.StatusCode == 403 {
				result.Files = append(result.Files, path)
				pathsFound++
			}
		}

		if cms.VersionFn != nil {
			if ver := cms.VersionFn(body); ver != "" {
				result.Version = ver
			}
		}

		if result.Version == "" {
			for filePath, pattern := range cms.Files {
				fileBody := fetchBody(client, baseURL+filePath)
				if m := pattern.FindStringSubmatch(fileBody); len(m) > 1 {
					result.Version = m[1]
					result.Files = append(result.Files, filePath)
					break
				}
			}
		}

		if pathsFound > 0 || result.Version != "" {
			results = append(results, result)
		}
	}

	return results
}

func fetchBody(client *http.Client, url string) string {
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 200000))
	return string(body)
}
