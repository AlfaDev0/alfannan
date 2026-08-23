package scanner

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"
)

type NucleiResult struct {
	TemplateID  string `json:"template_id"`
	TemplateURL string `json:"template_url"`
	Name        string `json:"name"`
	Severity    string `json:"severity"`
	Type        string `json:"type"`
	Matched     string `json:"matched"`
	Extracted   string `json:"extracted,omitempty"`
	Description string `json:"description,omitempty"`
}

type NucleiReport struct {
	Results       []NucleiResult `json:"results"`
	TotalTemplates int           `json:"total_templates_run"`
	CriticalCount  int           `json:"critical_count"`
	HighCount      int           `json:"high_count"`
	MediumCount    int           `json:"medium_count"`
	LowCount       int           `json:"low_count"`
	NucleiFound    bool          `json:"nuclei_found"`
	RiskScore      int           `json:"risk_score"`
	RiskLevel      string        `json:"risk_level"`
}

type nucleiTemplate struct {
	ID           string   `json:"id"`
	Info         struct {
		Name        string `json:"name"`
		Severity    string `json:"severity"`
		Description string `json:"description"`
	} `json:"info"`
	HTTP []struct {
		Method   string   `json:"method"`
		Path     []string `json:"path"`
		Matchers []struct {
			Type  string   `json:"type"`
			Words []string `json:"words"`
		} `json:"matchers"`
	} `json:"http,omitempty"`
	Network []struct {
		Inputs []struct {
			Data string `json:"data"`
		} `json:"inputs"`
	} `json:"network,omitempty"`
}

func RunNucleiTemplates(target string) *NucleiReport {
	report := &NucleiReport{}

	nucleiPath := findNucleiBinary()
	if nucleiPath == "" {
		report.NucleiFound = false
		templates := runBuiltinTemplates(target)
		report.Results = templates
		report.NucleiFound = false
	} else {
		report.NucleiFound = true
		results := execNuclei(nucleiPath, target)
		report.Results = results
	}

	for _, r := range report.Results {
		switch r.Severity {
		case "critical":
			report.CriticalCount++
		case "high":
			report.HighCount++
		case "medium":
			report.MediumCount++
		case "low", "info":
			report.LowCount++
		}
	}

	riskScore := 0
	riskScore += report.CriticalCount * 30
	riskScore += report.HighCount * 18
	riskScore += report.MediumCount * 10
	riskScore += report.LowCount * 4
	report.RiskScore = riskScore

	if riskScore >= 40 {
		report.RiskLevel = "critical"
	} else if riskScore >= 20 {
		report.RiskLevel = "high"
	} else if riskScore >= 8 {
		report.RiskLevel = "medium"
	} else {
		report.RiskLevel = "low"
	}

	return report
}

func findNucleiBinary() string {
	paths := []string{
		"nuclei",
		"/usr/local/bin/nuclei",
		"/usr/bin/nuclei",
		"/opt/nuclei/nuclei",
		os.ExpandEnv("$HOME/go/bin/nuclei"),
		os.ExpandEnv("$HOME/.local/bin/nuclei"),
	}

	for _, path := range paths {
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}

	out, err := exec.Command("which", "nuclei").Output()
	if err == nil {
		return strings.TrimSpace(string(out))
	}

	return ""
}

func execNuclei(nucleiPath, target string) []NucleiResult {
	var results []NucleiResult

	outputFile := fmt.Sprintf("/tmp/tammam_nuclei_%d.json", time.Now().Unix())

	cmd := exec.Command(nucleiPath,
		"-u", target,
		"-json", "-o", outputFile,
		"-silent",
		"-timeout", "5",
		"-retries", "1",
		"-rate-limit", "50",
	)

	cmd.Env = append(os.Environ(),
		"NUCLEI_LOGGING=disabled",
	)

	cmd.Run()

	data, err := os.ReadFile(outputFile)
	if err != nil {
		return results
	}
	os.Remove(outputFile)

	lines := strings.Split(string(data), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var nr NucleiResult
		if err := json.Unmarshal([]byte(line), &nr); err != nil {
			nr = parseNucleiLine(line)
		}
		if nr.TemplateID != "" {
			results = append(results, nr)
		}
	}

	return results
}

func parseNucleiLine(line string) NucleiResult {
	nr := NucleiResult{}

	var raw map[string]interface{}
	if err := json.Unmarshal([]byte(line), &raw); err != nil {
		return nr
	}

	if id, ok := raw["template-id"].(string); ok {
		nr.TemplateID = id
	}
	if id, ok := raw["templateID"].(string); ok {
		nr.TemplateID = id
	}
	if name, ok := raw["name"].(string); ok {
		nr.Name = name
	}
	if info, ok := raw["info"].(map[string]interface{}); ok {
		if sev, ok := info["severity"].(string); ok {
			nr.Severity = sev
		}
		if name, ok := info["name"].(string); ok {
			nr.Name = name
		}
		if desc, ok := info["description"].(string); ok {
			nr.Description = desc
		}
	}
	if matched, ok := raw["matched-at"].(string); ok {
		nr.Matched = matched
	}
	if matched, ok := raw["matched"].(string); ok {
		nr.Matched = matched
	}
	if extracted, ok := raw["extracted-results"].(string); ok {
		nr.Extracted = extracted
	}
	if typ, ok := raw["type"].(string); ok {
		nr.Type = typ
	}
	if templateURL, ok := raw["template-url"].(string); ok {
		nr.TemplateURL = templateURL
	}

	return nr
}

func runBuiltinTemplates(target string) []NucleiResult {
	var results []NucleiResult
	client := &http.Client{Timeout: 10 * time.Second}

	templates := generateBuiltinTemplates()

	for _, tmpl := range templates {
		baseURL := strings.TrimSuffix(target, "/")

		for _, httpTmpl := range tmpl.HTTP {
			for _, path := range httpTmpl.Path {
				u := baseURL + path
				req, _ := http.NewRequest(httpTmpl.Method, u, nil)
				req.Header.Set("User-Agent", "Mozilla/5.0")

				resp, err := client.Do(req)
				if err != nil {
					continue
				}
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 32768))
				resp.Body.Close()
				bodyStr := string(body)

				for _, matcher := range httpTmpl.Matchers {
					if matcher.Type == "word" {
						for _, word := range matcher.Words {
							if strings.Contains(strings.ToLower(bodyStr), strings.ToLower(word)) {
								results = append(results, NucleiResult{
									TemplateID:  tmpl.ID,
									Name:        tmpl.Info.Name,
									Severity:    tmpl.Info.Severity,
									Type:        "http",
									Matched:     u,
									Description: tmpl.Info.Description,
								})
								goto nextTemplate
							}
						}
					}
				}
			}
		}
	nextTemplate:
	}

	return results
}

func generateBuiltinTemplates() []nucleiTemplate {
	return []nucleiTemplate{
		{
			ID: "tech-detect-php", Info: struct {
				Name        string `json:"name"`
				Severity    string `json:"severity"`
				Description string `json:"description"`
			}{Name: "PHP Technology Detection", Severity: "info", Description: "Detects PHP through common paths"},
			HTTP: []struct {
				Method   string   `json:"method"`
				Path     []string `json:"path"`
				Matchers []struct {
					Type  string   `json:"type"`
					Words []string `json:"words"`
				} `json:"matchers"`
			}{
				{Method: "GET", Path: []string{"/index.php", "/phpinfo.php", "/info.php", "/test.php"},
					Matchers: []struct {
						Type  string   `json:"type"`
						Words []string `json:"words"`
					}{{Type: "word", Words: []string{"php", "PHP", "x-powered-by"}}}},
			},
		},
		{
			ID: "tech-detect-wordpress", Info: struct {
				Name        string `json:"name"`
				Severity    string `json:"severity"`
				Description string `json:"description"`
			}{Name: "WordPress Detection", Severity: "info", Description: "Detects WordPress CMS"},
			HTTP: []struct {
				Method   string   `json:"method"`
				Path     []string `json:"path"`
				Matchers []struct {
					Type  string   `json:"type"`
					Words []string `json:"words"`
				} `json:"matchers"`
			}{
				{Method: "GET", Path: []string{"/wp-content/", "/wp-admin/", "/wp-login.php", "/wp-includes/"},
					Matchers: []struct {
						Type  string   `json:"type"`
						Words []string `json:"words"`
					}{{Type: "word", Words: []string{"wordpress", "WordPress", "wp-content"}}}},
			},
		},
		{
			ID: "config-backup-check", Info: struct {
				Name        string `json:"name"`
				Severity    string `json:"severity"`
				Description string `json:"description"`
			}{Name: "Config File Backup Check", Severity: "high", Description: "Checks for common backup/config exposure"},
			HTTP: []struct {
				Method   string   `json:"method"`
				Path     []string `json:"path"`
				Matchers []struct {
					Type  string   `json:"type"`
					Words []string `json:"words"`
				} `json:"matchers"`
			}{
				{Method: "GET",
					Path: []string{
						"/.env", "/.env.backup", "/.env.bak", "/.env.old",
						"/config.php.bak", "/config.php.old", "/config.php~",
						"/config.json", "/config.json.bak",
						"/wp-config.php.bak", "/wp-config.php.old",
						"/database.yml", "/database.yml.bak",
						"/backup.sql", "/dump.sql", "/db.sql",
						"/.git/config", "/.git/HEAD",
					},
					Matchers: []struct {
						Type  string   `json:"type"`
						Words []string `json:"words"`
					}{{Type: "word", Words: []string{"DB_NAME", "DB_PASSWORD", "mysql", "password", "secret", "api_key", "token", "root", "database"}}}},
			},
		},
		{
			ID: "debug-endpoints", Info: struct {
				Name        string `json:"name"`
				Severity    string `json:"severity"`
				Description string `json:"description"`
			}{Name: "Debug Endpoint Exposure", Severity: "high", Description: "Checks for exposed debug/status endpoints"},
			HTTP: []struct {
				Method   string   `json:"method"`
				Path     []string `json:"path"`
				Matchers []struct {
					Type  string   `json:"type"`
					Words []string `json:"words"`
				} `json:"matchers"`
			}{
				{Method: "GET",
					Path: []string{
						"/actuator", "/actuator/health", "/actuator/env", "/actuator/info",
						"/actuator/beans", "/actuator/mappings", "/actuator/heapdump",
						"/health", "/healthcheck", "/status", "/debug",
						"/metrics", "/prometheus", "/metrics.json",
						"/.well-known/", "/server-status", "/server-info",
						"/console/", "/actuator/threaddump",
					},
					Matchers: []struct {
						Type  string   `json:"type"`
						Words []string `json:"words"`
					}{{Type: "word", Words: []string{"health", "status", "UP", "DOWN", "diskSpace", "db", "mappings", "beans", "env", "{\"status\""}}}},
			},
		},
		{
			ID: "springboot-actuator", Info: struct {
				Name        string `json:"name"`
				Severity    string `json:"severity"`
				Description string `json:"description"`
			}{Name: "Spring Boot Actuator Exposure", Severity: "critical", Description: "Spring Boot actuator exposes sensitive env/beans/heapdump"},
			HTTP: []struct {
				Method   string   `json:"method"`
				Path     []string `json:"path"`
				Matchers []struct {
					Type  string   `json:"type"`
					Words []string `json:"words"`
				} `json:"matchers"`
			}{
				{Method: "GET", Path: []string{"/actuator/env", "/actuator/beans", "/actuator/heapdump"},
					Matchers: []struct {
						Type  string   `json:"type"`
						Words []string `json:"words"`
					}{{Type: "word", Words: []string{"spring", "java", "JAVA_HOME", "sun.java", "user.dir", "beans", "heapdump"}}}},
			},
		},
		{
			ID: "cve-log4shell", Info: struct {
				Name        string `json:"name"`
				Severity    string `json:"severity"`
				Description string `json:"description"`
			}{Name: "Log4Shell CVE-2021-44228 Check", Severity: "critical", Description: "Detects Log4j vulnerability via JNDI injection"},
			HTTP: []struct {
				Method   string   `json:"method"`
				Path     []string `json:"path"`
				Matchers []struct {
					Type  string   `json:"type"`
					Words []string `json:"words"`
				} `json:"matchers"`
			}{
				{Method: "GET",
					Path: []string{"/?test=${jndi:ldap://127.0.0.1/a}", "/?test=${jndi:rmi://127.0.0.1/a}", "/api/?test=${jndi:ldap://127.0.0.1/a}"},
					Matchers: []struct {
						Type  string   `json:"type"`
						Words []string `json:"words"`
					}{{Type: "word", Words: []string{"jndi", "lookup", "JNDI", "warn"}}}},
			},
		},
		{
			ID: "ssti-check", Info: struct {
				Name        string `json:"name"`
				Severity    string `json:"severity"`
				Description string `json:"description"`
			}{Name: "Server-Side Template Injection Check", Severity: "critical", Description: "Detects SSTI via {{7*7}}"},
			HTTP: []struct {
				Method   string   `json:"method"`
				Path     []string `json:"path"`
				Matchers []struct {
					Type  string   `json:"type"`
					Words []string `json:"words"`
				} `json:"matchers"`
			}{
				{Method: "GET", Path: []string{"/?name={{7*7}}", "/?name=${7*7}", "/?name=#{7*7}"},
					Matchers: []struct {
						Type  string   `json:"type"`
						Words []string `json:"words"`
					}{{Type: "word", Words: []string{"49"}}}},
			},
		},
		{
			ID: "lfi-check", Info: struct {
				Name        string `json:"name"`
				Severity    string `json:"severity"`
				Description string `json:"description"`
			}{Name: "Local File Inclusion Check", Severity: "high", Description: "Detects LFI via /etc/passwd"},
			HTTP: []struct {
				Method   string   `json:"method"`
				Path     []string `json:"path"`
				Matchers []struct {
					Type  string   `json:"type"`
					Words []string `json:"words"`
				} `json:"matchers"`
			}{
				{Method: "GET",
					Path: []string{
						"/?file=../../etc/passwd", "/?page=../../etc/passwd",
						"/?include=../../etc/passwd", "/?path=../../etc/passwd",
						"/?template=../../etc/passwd", "/?load=../../etc/passwd",
					},
					Matchers: []struct {
						Type  string   `json:"type"`
						Words []string `json:"words"`
					}{{Type: "word", Words: []string{"root:x:", "bin:x:", "daemon:x:", "nobody:x:"}}}},
			},
		},
		{
			ID: "open-redirect", Info: struct {
				Name        string `json:"name"`
				Severity    string `json:"severity"`
				Description string `json:"description"`
			}{Name: "Open Redirect Check", Severity: "medium", Description: "Detects open redirect via Location header"},
			HTTP: []struct {
				Method   string   `json:"method"`
				Path     []string `json:"path"`
				Matchers []struct {
					Type  string   `json:"type"`
					Words []string `json:"words"`
				} `json:"matchers"`
			}{
				{Method: "GET",
					Path: []string{
						"/?redirect=https://evil.com", "/?url=https://evil.com",
						"/?next=https://evil.com", "/?return=https://evil.com",
					},
					Matchers: []struct {
						Type  string   `json:"type"`
						Words []string `json:"words"`
					}{{Type: "word", Words: []string{"evil.com"}}}},
			},
		},
		{
			ID: "cors-misconfig", Info: struct {
				Name        string `json:"name"`
				Severity    string `json:"severity"`
				Description string `json:"description"`
			}{Name: "CORS Misconfiguration Check", Severity: "medium", Description: "Checks for overly permissive CORS"},
			HTTP: []struct {
				Method   string   `json:"method"`
				Path     []string `json:"path"`
				Matchers []struct {
					Type  string   `json:"type"`
					Words []string `json:"words"`
				} `json:"matchers"`
			}{
				{Method: "OPTIONS", Path: []string{"/", "/api", "/api/v1"},
					Matchers: []struct {
						Type  string   `json:"type"`
						Words []string `json:"words"`
					}{{Type: "word", Words: []string{"Access-Control-Allow-Origin: *"}}}},
			},
		},
	}
}
