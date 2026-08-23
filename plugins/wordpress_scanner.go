package plugins

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
	"alfannan/framework"
)

type WordPressScanner struct {
	status framework.ModuleStatus
}

func init() {
	framework.GlobalRegistry.Register(&WordPressScanner{})
}

func (m *WordPressScanner) Info() framework.ModuleInfo {
	return framework.ModuleInfo{
		ID:          "wordpress-scanner",
		Name:        "WordPress Security Scanner",
		Version:     "1.0.0",
		Author:      "Qaher Team",
		Description: "فحص أمني لووردبريس - كشف الإصدار، الإضافات، المستخدمين عبر REST API",
		Type:        framework.TypeScanner,
		Tags:        []string{"wordpress", "cms", "wp", "enumeration", "rest-api"},
		Platforms:   []string{"linux", "windows", "darwin"},
		License:     "UNLICENSE",
	}
}

func (m *WordPressScanner) Init(ctx context.Context) error {
	m.status = framework.StatusActive
	return nil
}

func (m *WordPressScanner) Run(ctx context.Context, opts map[string]interface{}, auth *framework.AuthContext) (*framework.Result, error) {
	target, _ := opts["target"].(string)
	if target == "" {
		return nil, fmt.Errorf("target is required")
	}
	target = strings.TrimRight(target, "/")

	var findings []string
	client := &http.Client{Timeout: 10 * time.Second}

	versionCheck := func() {
		resp, err := client.Get(target + "/wp-includes/version.php")
		if err == nil {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			verMatch := regexp.MustCompile(`\$wp_version\s*=\s*'([^']+)'`).FindStringSubmatch(string(body))
			if len(verMatch) > 1 {
				findings = append(findings, fmt.Sprintf("WordPress version detected: %s", verMatch[1]))
				version := verMatch[1]
				parts := strings.Split(version, ".")
				if len(parts) >= 2 {
					major := parts[0] + "." + parts[1]
					outdatedVersions := map[string]string{
						"5.0": "5.0.17", "5.1": "5.1.14", "5.2": "5.2.16",
						"5.3": "5.3.11", "5.4": "5.4.9", "5.5": "5.5.8",
						"5.6": "5.6.7", "5.7": "5.7.5", "5.8": "5.8.4",
						"5.9": "5.9.3", "6.0": "6.0.3", "6.1": "6.1.1",
					}
					if latest, ok := outdatedVersions[major]; ok {
						if version < latest {
							findings = append(findings, fmt.Sprintf("WordPress version %s may be outdated (latest in branch: %s)", version, latest))
						}
					}
				}
			}
		}
		resp, err = client.Get(target + "/readme.html")
		if err == nil {
			resp.Body.Close()
			findings = append(findings, "WordPress readme.html exposed (information disclosure)")
		}
	}

	pluginCheck := func() {
		pluginPaths := []string{
			"/wp-content/plugins/akismet/akismet.php",
			"/wp-content/plugins/hello.php",
			"/wp-content/plugins/wordpress-seo/wp-seo.php",
			"/wp-content/plugins/contact-form-7/wp-contact-form-7.php",
			"/wp-content/plugins/woocommerce/woocommerce.php",
			"/wp-content/plugins/elementor/elementor.php",
			"/wp-content/plugins/jetpack/jetpack.php",
			"/wp-content/plugins/better-wp-security/better-wp-security.php",
			"/wp-content/plugins/wordfence/wordfence.php",
			"/wp-content/plugins/wp-super-cache/wp-cache.php",
			"/wp-content/plugins/all-in-one-seo-pack/all_in_one_seo_pack.php",
			"/wp-content/plugins/redirection/redirection.php",
			"/wp-content/plugins/updraftplus/updraftplus.php",
			"/wp-content/plugins/backupbuddy/backupbuddy.php",
			"/wp-content/plugins/revslider/revslider.php",
			"/wp-content/plugins/gravityforms/gravityforms.php",
			"/wp-content/plugins/wpml-translation-management/plugin.php",
			"/wp-content/plugins/yith-woocommerce-wishlist/init.php",
		}
		for _, p := range pluginPaths {
			url := target + p
			resp, err := client.Get(url)
			if err == nil {
				if resp.StatusCode == 200 || resp.StatusCode == 403 {
					pluginName := strings.TrimSuffix(strings.TrimPrefix(p, "/wp-content/plugins/"), ".php")
					findings = append(findings, fmt.Sprintf("Plugin detected: %s (HTTP %d)", pluginName, resp.StatusCode))
				}
				resp.Body.Close()
			}
		}
	}

	userEnum := func() {
		apiURL := target + "/wp-json/wp/v2/users"
		resp, err := client.Get(apiURL)
		if err == nil {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode == 200 {
				var users []map[string]interface{}
				if json.Unmarshal(body, &users) == nil {
					for _, u := range users {
						if name, ok := u["name"].(string); ok {
							findings = append(findings, fmt.Sprintf("User enumerated: %s (via REST API)", name))
						}
					}
				}
			} else {
				findings = append(findings, fmt.Sprintf("REST API user endpoint blocked (HTTP %d) - user enumeration mitigated", resp.StatusCode))
			}
		}

		xmlrpcURL := target + "/xmlrpc.php"
		resp, err = client.Head(xmlrpcURL)
		if err == nil {
			if resp.StatusCode == 200 || resp.StatusCode == 405 {
				findings = append(findings, "XML-RPC enabled on /xmlrpc.php (potential SSRF/DDoS vector)")
			}
			resp.Body.Close()
		}

		wpJSON := target + "/wp-json/"
		resp, err = client.Get(wpJSON)
		if err == nil {
			if resp.StatusCode == 200 {
				findings = append(findings, "WP REST API root accessible at /wp-json/")
			}
			resp.Body.Close()
		}
	}

	versionCheck()
	pluginCheck()
	userEnum()

	if len(findings) == 0 {
		findings = append(findings, "No WordPress installation detected or all endpoints secured")
	}

	return &framework.Result{
		Status: "success",
		Data:   map[string]interface{}{"target": target, "findings": findings},
		Output: findings,
	}, nil
}

func (m *WordPressScanner) Stop(ctx context.Context) error {
	m.status = framework.StatusInactive
	return nil
}

func (m *WordPressScanner) Status() framework.ModuleStatus {
	return m.status
}

func (m *WordPressScanner) Options() []framework.Option {
	return []framework.Option{
		{Name: "target", Type: "string", Description: "WordPress site URL (e.g. https://example.com)", Required: true},
		{Name: "check_version", Type: "bool", Default: true, Description: "Check WordPress version"},
		{Name: "enumerate_plugins", Type: "bool", Default: true, Description: "Enumerate known plugins"},
		{Name: "enumerate_users", Type: "bool", Default: true, Description: "Enumerate users via REST API"},
	}
}

func (m *WordPressScanner) Validate(opts map[string]interface{}) error {
	if _, ok := opts["target"]; !ok {
		return fmt.Errorf("target is required")
	}
	return nil
}
