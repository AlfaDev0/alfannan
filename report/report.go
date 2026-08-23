package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	htmlescape "html"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type ScanReport struct {
	Tool       string                 `json:"tool"`
	Version    string                 `json:"version"`
	Author     string                 `json:"author"`
	Team       string                 `json:"team"`
	Target     string                 `json:"target"`
	Generated  string                 `json:"generated"`
	Duration   string                 `json:"duration"`
	Ports      interface{}            `json:"ports,omitempty"`
	Subdomains interface{}            `json:"subdomains,omitempty"`
	DNS        interface{}            `json:"dns,omitempty"`
	WAF        interface{}            `json:"waf,omitempty"`
	Tech       interface{}            `json:"technology,omitempty"`
	Vulns      interface{}            `json:"vulnerabilities,omitempty"`
	Exploits   interface{}            `json:"exploits,omitempty"`
	RiskScore  int                    `json:"risk_score"`
	RiskLevel  string                 `json:"risk_level"`
	Extra      map[string]interface{} `json:"extra,omitempty"`
}

func GenerateJSON(report *ScanReport, outputDir string) (string, error) {
	path := filepath.Join(outputDir, fmt.Sprintf("tammam_%s.json", sanitize(report.Target)))
	f, err := os.Create(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	encoder := json.NewEncoder(f)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(report); err != nil {
		return "", err
	}
	return path, nil
}

func GenerateHTML(report *ScanReport, outputDir string) (string, error) {
	path := filepath.Join(outputDir, fmt.Sprintf("tammam_%s.html", sanitize(report.Target)))

	css := `
	<style>
	* { margin:0; padding:0; box-sizing:border-box; }
	body { font-family:system-ui,-apple-system,sans-serif; background:#0a0a1a; color:#e2e8f0; line-height:1.6; }
	.header { background:linear-gradient(135deg,#1a1a3e,#0a0a1a); padding:2rem; text-align:center; border-bottom:3px solid #d4af37; }
	.header h1 { color:#d4af37; font-size:2rem; letter-spacing:2px; }
	.header .sub { color:#94a3b8; margin-top:.5rem; }
	.cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:1rem; padding:1.5rem; max-width:1200px; margin:0 auto; }
	.card { background:#1e1e3a; border-radius:12px; padding:1.5rem; border-left:4px solid #d4af37; transition:transform .2s; }
	.card:hover { transform:translateY(-2px); }
	.card h3 { color:#94a3b8; font-size:.8rem; text-transform:uppercase; margin-bottom:.5rem; letter-spacing:1px; }
	.card .val { font-size:1.8rem; font-weight:700; }
	.critical { color:#ef4444; } .high { color:#f97316; } .medium { color:#eab308; } .low { color:#22c55e; }
	.section { max-width:1200px; margin:1.5rem auto; padding:0 1.5rem; }
	.scard { background:#1e1e3a; border-radius:12px; margin-bottom:1rem; overflow:hidden; box-shadow:0 4px 6px rgba(0,0,0,.3); }
	.scard h2 { background:#2a2a4a; padding:1rem 1.5rem; font-size:1.1rem; color:#d4af37; letter-spacing:1px; }
	.scard .body { padding:1.5rem; }
	table { width:100%; border-collapse:collapse; }
	th,td { text-align:left; padding:.5rem; border-bottom:1px solid #2a2a4a; }
	th { color:#94a3b8; font-size:.75rem; text-transform:uppercase; letter-spacing:1px; }
	td { font-size:.85rem; }
	tr:hover { background:#2a2a4a; }
	.badge { display:inline-block; padding:.15rem .6rem; border-radius:999px; font-size:.7rem; font-weight:600; letter-spacing:.5px; }
	.badge.critical { background:#ef4444; color:#fff; }
	.badge.high { background:#f97316; color:#fff; }
	.badge.medium { background:#eab308; color:#000; }
	.badge.low { background:#22c55e; color:#fff; }
	.badge.info { background:#64748b; color:#fff; }
	.port-badge { display:inline-block; padding:.1rem .5rem; border-radius:4px; font-size:.75rem; margin:.15rem; background:#2a2a4a; color:#e2e8f0; font-family:monospace; }
	a { color:#60a5fa; text-decoration:none; }
	a:hover { text-decoration:underline; color:#93c5fd; }
	.footer { text-align:center; padding:2rem; color:#64748b; font-size:.85rem; border-top:1px solid #2a2a4a; }
	@keyframes fadeIn { from { opacity:0; transform:translateY(10px); } to { opacity:1; transform:translateY(0); } }
	.scard { animation:fadeIn .5s ease-out; }
	</style>
	`

	html := fmt.Sprintf(`<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Alfannan Report - %s</title>
	<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.7/dist/chart.umd.min.js"></script>
	%s</head><body>
	<div class="header"><h1>ALFANNAN v%s - Security Report</h1><p class="sub">Target: %s | Generated: %s | Ahmed Ayman Fikry | Al-Wahsh-Lab</p></div>
	<div class="cards">
		<div class="card"><h3>Risk Score</h3><div class="val %s" id="riskScore">%d/100</div></div>
		<div class="card"><h3>Level</h3><div class="val %s">%s</div></div>
		<div class="card"><h3>Elapsed</h3><div class="val info">%s</div></div>
	</div>`,
		htmlescape.EscapeString(report.Target),
		css,
		report.Version,
		htmlescape.EscapeString(report.Target),
		report.Generated,
		strings.ToLower(report.RiskLevel), report.RiskScore,
		strings.ToLower(report.RiskLevel), report.RiskLevel,
		report.Duration,
	)

	if extra, ok := report.Extra["compliance"]; ok && extra != nil {
		var compPct float64
		var riskLvl string
		if cr, ok := extra.(map[string]interface{}); ok {
			if summary, ok := cr["summary"].(map[string]interface{}); ok {
				if pct, ok := summary["overall_compliance"].(float64); ok {
					compPct = pct
				}
				if rl, ok := summary["risk_level"].(string); ok {
					riskLvl = rl
				}

				html += fmt.Sprintf(`<div class="section"><div class="scard"><h2>📋 Compliance Dashboard</h2><div class="body"><div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:.75rem">`)

				frameworks := []struct{ key, label string }{
					{"pci_dss", "PCI-DSS v4.0"},
					{"hipaa", "HIPAA"},
					{"iso27001", "ISO 27001"},
					{"nist", "NIST SP 800-53"},
					{"swift", "SWIFT CSP"},
				}
				for _, fw := range frameworks {
					if fwSummary, ok := summary[fw.key].(map[string]interface{}); ok {
						total, _ := fwSummary["total"].(float64)
						passed, _ := fwSummary["passed"].(float64)
						pct, _ := fwSummary["compliance_pct"].(float64)
						colVal := "#22c55e"
					if pct < 50 {
						colVal = "#ef4444"
					} else if pct < 70 {
						colVal = "#f97316"
					} else if pct < 90 {
						colVal = "#eab308"
					}
					html += fmt.Sprintf(`<div style="background:#2a2a4a;border-radius:8px;padding:1rem;text-align:center"><div style="color:#94a3b8;font-size:.7rem;text-transform:uppercase;margin-bottom:.3rem">%s</div><div style="font-size:1.5rem;font-weight:700;color:%s">%.0f%%</div><div style="font-size:.75rem;color:#64748b;margin-top:.2rem">%v/%v passed</div></div>`, fw.label, colVal, pct, int(passed), int(total))
					}
				}

				html += `</div><hr style="border-color:#2a2a4a;margin:1rem 0">`
				compColor := "low"
				if compPct < 50 {
					compColor = "critical"
				} else if compPct < 70 {
					compColor = "high"
				} else if compPct < 90 {
					compColor = "medium"
				}
				html += fmt.Sprintf(`<div style="display:flex;justify-content:space-between;align-items:center"><span style="color:#94a3b8">Overall Compliance</span><span style="font-size:1.3rem;font-weight:700;color:%s">%.0f%%</span><span style="color:#94a3b8">Risk Level</span><span class="badge %s">%s</span></div>`, compColor, compPct, strings.ToLower(riskLvl), riskLvl)
				html += `</div></div></div>`
			}
		}
	}

	html += `<div class="section"><div class="scard"><h2>🎯 Target Summary</h2><div class="body">`

	if report.Ports != nil {
		if ports, ok := report.Ports.([]interface{}); ok {
			if len(ports) > 0 {
				html += `<h4 style="color:#22c55e">🚪 Open Ports</h4><p>`
				for _, p := range ports {
					html += fmt.Sprintf(`<span class="port-badge">%v</span> `, p)
				}
				html += `</p><hr style="border-color:#2a2a4a;margin:1rem 0">`
			}
		}
	}

	if report.Subdomains != nil {
		if subs, ok := report.Subdomains.([]interface{}); ok {
			if len(subs) > 0 {
				html += fmt.Sprintf(`<h4 style="color:#60a5fa">🌐 Subdomains (%d)</h4><table><thead><tr><th>Domain</th></tr></thead><tbody>`, len(subs))
				for _, s := range subs {
					html += fmt.Sprintf(`<tr><td>%v</td></tr>`, s)
				}
				html += `</tbody></table><hr style="border-color:#2a2a4a;margin:1rem 0">`
			}
		}
	}

	wafs, _ := report.WAF.([]interface{})
	if len(wafs) > 0 {
		html += `<h4 style="color:#f97316">🛡️ WAF Detected</h4><table><thead><tr><th>WAF</th><th>Certainty</th></tr></thead><tbody>`
		for _, w := range wafs {
			if waf, ok := w.(map[string]interface{}); ok {
				html += fmt.Sprintf(`<tr><td>%v</td><td>%v%%</td></tr>`, waf["name"], waf["certainty"])
			}
		}
		html += `</tbody></table><hr style="border-color:#2a2a4a;margin:1rem 0">`
	}

	if report.Tech != nil {
		if techs, ok := report.Tech.([]interface{}); ok && len(techs) > 0 {
			html += `<h4 style="color:#22c55e">Technologies</h4>`
			for _, t := range techs {
				if tech, ok := t.(map[string]interface{}); ok {
					html += fmt.Sprintf(`<span class="port-badge">%v</span> `, tech["name"])
				} else {
					html += fmt.Sprintf(`<span class="port-badge">%v</span> `, t)
				}
			}
			html += `<hr style="border-color:#2a2a4a;margin:1rem 0">`
		}

		// Known CVEs (if provided in Extra). Support grouped map[string][]interface{} and flat []interface{} for backward compatibility.
		if extraVal, ok := report.Extra["cves"]; ok && extraVal != nil {
			// grouped map case
			if grouped, ok := extraVal.(map[string][]interface{}); ok {
				for tech, items := range grouped {
					if len(items) == 0 {
						continue
					}
					html += fmt.Sprintf(`<h4 style="color:#ef4444">Known CVEs — %s</h4><table><thead><tr><th>ID</th><th>CVSS</th><th>Summary</th></tr></thead><tbody>`, htmlescape.EscapeString(tech))
					for _, c := range items {
						if cv, ok := c.(map[string]interface{}); ok {
							id := cv["id"]
							score := 0.0
							if s, ok := cv["cvss"].(float64); ok {
								score = s
							}
							summary := fmt.Sprintf("%v", cv["summary"])
							url := fmt.Sprintf("%v", cv["url"])
							if url == "" {
								url = fmt.Sprintf("https://nvd.nist.gov/vuln/detail/%v", id)
							}
							html += fmt.Sprintf(`<tr><td><a href="%s">%v</a></td><td>%.1f</td><td>%s</td></tr>`, htmlescape.EscapeString(url), id, score, htmlescape.EscapeString(summary))
						}
					}
					html += `</tbody></table><hr style="border-color:#2a2a4a;margin:1rem 0">`
				}
			} else if flat, ok := extraVal.([]interface{}); ok && len(flat) > 0 {
				// fallback to flat list
				html += `<h4 style="color:#ef4444">Known CVEs</h4><table><thead><tr><th>ID</th><th>CVSS</th><th>Summary</th></tr></thead><tbody>`
				for _, c := range flat {
					if cv, ok := c.(map[string]interface{}); ok {
						id := cv["id"]
						score := 0.0
						if s, ok := cv["cvss"].(float64); ok {
							score = s
						}
						summary := fmt.Sprintf("%v", cv["summary"])
						url := fmt.Sprintf("%v", cv["url"])
						if url == "" {
							url = fmt.Sprintf("https://nvd.nist.gov/vuln/detail/%v", id)
						}
						html += fmt.Sprintf(`<tr><td><a href="%s">%v</a></td><td>%.1f</td><td>%s</td></tr>`, htmlescape.EscapeString(url), id, score, htmlescape.EscapeString(summary))
					}
				}
				html += `</tbody></table><hr style="border-color:#2a2a4a;margin:1rem 0">`
			}
		}
	}

	if extra, ok := report.Extra["cms"]; ok && extra != nil {
		if cmsList, ok := extra.([]interface{}); ok && len(cmsList) > 0 {
			html += `<h4 style="color:#a78bfa">CMS</h4><table><thead><tr><th>Name</th><th>Version</th><th>URL</th></tr></thead><tbody>`
			for _, c := range cmsList {
				if cm, ok := c.(map[string]interface{}); ok {
					ver := ""
					if v, ok := cm["version"]; ok {
						ver = fmt.Sprintf("%v", v)
					}
					html += fmt.Sprintf(`<tr><td>%v</td><td>%s</td><td>%v</td></tr>`, cm["name"], ver, cm["url"])
				}
			}
			html += `</tbody></table><hr style="border-color:#2a2a4a;margin:1rem 0">`
		}
	}

	if extra, ok := report.Extra["cdn"]; ok && extra != nil {
		if cdn, ok := extra.(map[string]interface{}); ok {
			html += `<h4 style="color:#60a5fa">CDN</h4><table><tbody>`
			if v, ok := cdn["cdn"]; ok {
				html += fmt.Sprintf(`<tr><th>Provider</th><td>%v</td></tr>`, v)
			}
			if v, ok := cdn["origin_ip"]; ok {
				html += fmt.Sprintf(`<tr><th>Origin IP</th><td>%v</td></tr>`, v)
			}
			if v, ok := cdn["method"]; ok {
				html += fmt.Sprintf(`<tr><th>Discovery</th><td>%v</td></tr>`, v)
			}
			if v, ok := cdn["origin_found"].(bool); ok && v {
				html += `<tr><th style="color:#ef4444">Origin Exposed</th><td style="color:#ef4444;font-weight:700">YES</td></tr>`
			}
			html += `</tbody></table><hr style="border-color:#2a2a4a;margin:1rem 0">`
		}
	}

	vulns, _ := report.Vulns.([]interface{})
	if len(vulns) > 0 {
		html += `<h4 style="color:#ef4444">Vulnerabilities</h4><table><thead><tr><th>Type</th><th>Param</th><th>Severity</th></tr></thead><tbody>`
		for _, v := range vulns {
			if vuln, ok := v.(map[string]interface{}); ok {
				sev := fmt.Sprintf("%v", vuln["severity"])
				html += fmt.Sprintf(`<tr><td>%v</td><td>%v</td><td><span class="badge %s">%s</span></td></tr>`,
					vuln["type"], vuln["param"], sev, sev)
			}
		}
		html += `</tbody></table><hr style="border-color:#2a2a4a;margin:1rem 0">`
	}

	if extra, ok := report.Extra["ssl"]; ok && extra != nil {
		if ssl, ok := extra.(map[string]interface{}); ok {
			html += `<h4 style="color:#60a5fa">SSL/TLS</h4><table><tbody>`
			if v, ok := ssl["issuer"]; ok {
				html += fmt.Sprintf(`<tr><th>Issuer</th><td>%v</td></tr>`, v)
			}
			if v, ok := ssl["subject"]; ok {
				html += fmt.Sprintf(`<tr><th>Subject</th><td>%v</td></tr>`, v)
			}
			if v, ok := ssl["version"]; ok {
				html += fmt.Sprintf(`<tr><th>Version</th><td>%v</td></tr>`, v)
			}
			if v, ok := ssl["expiry_date"]; ok {
				html += fmt.Sprintf(`<tr><th>Expiry</th><td>%v</td></tr>`, v)
			}
			if v, ok := ssl["self_signed"]; ok && v.(bool) {
				html += `<tr><th>Self-Signed</th><td>Yes</td></tr>`
			}
			if v, ok := ssl["wildcard"]; ok && v.(bool) {
				html += `<tr><th>Wildcard</th><td>Yes</td></tr>`
			}
			html += `</tbody></table><hr style="border-color:#2a2a4a;margin:1rem 0">`
		}
	}

	if extra, ok := report.Extra["dirs"]; ok && extra != nil {
		if dirs, ok := extra.([]interface{}); ok && len(dirs) > 0 {
			html += fmt.Sprintf(`<h4 style="color:#f97316">Directories Found (%d)</h4><table><thead><tr><th>URL</th><th>Status</th><th>Size</th></tr></thead><tbody>`, len(dirs))
			for _, d := range dirs {
				if dir, ok := d.(map[string]interface{}); ok {
					html += fmt.Sprintf(`<tr><td>%v</td><td>%v</td><td>%v</td></tr>`, dir["url"], dir["status"], dir["size"])
				}
			}
			html += `</tbody></table><hr style="border-color:#2a2a4a;margin:1rem 0">`
		}
	}

	if extra, ok := report.Extra["js"]; ok && extra != nil {
		if jsList, ok := extra.([]interface{}); ok && len(jsList) > 0 {
			for _, j := range jsList {
				if js, ok := j.(map[string]interface{}); ok {
					html += fmt.Sprintf(`<h4 style="color:#a78bfa">JS: %v</h4>`, js["url"])
					if eps, ok := js["endpoints"].([]interface{}); ok && len(eps) > 0 {
						html += `<p style="font-size:.8rem">`
						for _, e := range eps {
							html += fmt.Sprintf(`<span class="port-badge">%v</span> `, e)
						}
						html += `</p>`
					}
					if secs, ok := js["secrets"].([]interface{}); ok && len(secs) > 0 {
						html += `<div style="color:#ef4444;font-size:.8rem">Secrets: `
						for _, s := range secs {
							html += fmt.Sprintf(`<div>%v</div>`, s)
						}
						html += `</div>`
					}
					html += `<hr style="border-color:#2a2a4a;margin:.5rem 0">`
				}
			}
		}
	}

	html += `</div></div></div>`

	if extra := report.Extra; extra != nil {
		if extra["email"] != nil {
			if email, ok := extra["email"].(map[string]interface{}); ok {
				html += `<div class="section"><div class="scard"><h2>Email Security</h2><div class="body">`
				html += fmt.Sprintf(`<h4 style="color:#60a5fa">Score: %v/100</h4>`, email["score"])
				if issues, ok := email["issues"].([]interface{}); ok && len(issues) > 0 {
					for _, issue := range issues {
						html += fmt.Sprintf(`<div style="color:#ef4444">- %v</div>`, issue)
					}
				}
				if spf, ok := email["spf"].(map[string]interface{}); ok {
					html += fmt.Sprintf(`<p>SPF: %v</p>`, spf["raw"])
				}
				if dkim, ok := email["dkim"].(map[string]interface{}); ok {
					html += fmt.Sprintf(`<p>DKIM: %v (key: %v)</p>`, dkim["raw"], dkim["key"])
				}
				if dmarc, ok := email["dmarc"].(map[string]interface{}); ok {
					html += fmt.Sprintf(`<p>DMARC: policy=%v rua=%v</p>`, dmarc["policy"], dmarc["rua"])
				}
				html += `</div></div></div>`
			}
		}

		if takeovers, ok := extra["takeovers"].([]interface{}); ok && len(takeovers) > 0 {
			html += `<div class="section"><div class="scard"><h2>Subdomain Takeovers</h2><div class="body"><table><thead><tr><th>Domain</th><th>Service</th><th>Vulnerable</th></tr></thead><tbody>`
			for _, t := range takeovers {
				if to, ok := t.(map[string]interface{}); ok {
					vuln := `<span style="color:#22c55e">No</span>`
					if v, ok := to["vulnerable"].(bool); ok && v {
						vuln = `<span style="color:#ef4444;font-weight:700">YES</span>`
					}
					html += fmt.Sprintf(`<tr><td>%v</td><td>%v</td><td>%s</td></tr>`, to["domain"], to["service"], vuln)
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if s3Buckets, ok := extra["s3"].([]interface{}); ok && len(s3Buckets) > 0 {
			html += `<div class="section"><div class="scard"><h2>S3 Buckets</h2><div class="body"><table><thead><tr><th>Bucket</th><th>Open</th><th>Files</th></tr></thead><tbody>`
			for _, b := range s3Buckets {
				if s3, ok := b.(map[string]interface{}); ok {
					open := `<span style="color:#22c55e">No</span>`
					if v, ok := s3["open"].(bool); ok && v {
						open = `<span style="color:#ef4444;font-weight:700">YES</span>`
					}
					html += fmt.Sprintf(`<tr><td>%v</td><td>%s</td><td>%v</td></tr>`, s3["bucket"], open, s3["files"])
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if jwtTokens, ok := extra["jwt"].([]interface{}); ok && len(jwtTokens) > 0 {
			html += `<div class="section"><div class="scard"><h2>JWT Tokens</h2><div class="body"><table><thead><tr><th>URL</th><th>Algorithm</th><th>Issues</th></tr></thead><tbody>`
			for _, j := range jwtTokens {
				if jwt, ok := j.(map[string]interface{}); ok {
					issues := ""
					if v, ok := jwt["weak_alg"].(bool); ok && v {
						issues += "WEAK "
					}
					if v, ok := jwt["expired"].(bool); ok && v {
						issues += "EXPIRED "
					}
					html += fmt.Sprintf(`<tr><td>%v</td><td>%v</td><td style="color:%s">%s</td></tr>`,
						jwt["url"], jwt["alg"],
						map[bool]string{true: "#ef4444", false: "#22c55e"}[issues != ""],
						issues)
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if corsList, ok := extra["cors"].([]interface{}); ok && len(corsList) > 0 {
			html += `<div class="section"><div class="scard"><h2>CORS Misconfigurations</h2><div class="body"><table><thead><tr><th>Origin</th><th>Endpoint</th><th>Vulnerable</th></tr></thead><tbody>`
			for _, c := range corsList {
				if cors, ok := c.(map[string]interface{}); ok {
					vuln := `<span style="color:#22c55e">No</span>`
					if v, ok := cors["vulnerable"].(bool); ok && v {
						vuln = `<span style="color:#ef4444;font-weight:700">YES</span>`
					}
					html += fmt.Sprintf(`<tr><td>%v</td><td>%v</td><td>%s</td></tr>`, cors["origin"], cors["endpoint"], vuln)
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if rlList, ok := extra["ratelimit"].([]interface{}); ok && len(rlList) > 0 {
			html += `<div class="section"><div class="scard"><h2>Rate Limiting</h2><div class="body"><table><thead><tr><th>Endpoint</th><th>Rate Limited</th><th>Status</th></tr></thead><tbody>`
			for _, r := range rlList {
				if rl, ok := r.(map[string]interface{}); ok {
					limited := `<span style="color:#22c55e">Yes</span>`
					if v, ok := rl["rate_limited"].(bool); ok && !v {
						limited = `<span style="color:#ef4444;font-weight:700">NO</span>`
					}
					status := ""
					if v, ok := rl["status"]; ok {
						status = fmt.Sprintf("%v", v)
					}
					html += fmt.Sprintf(`<tr><td>%v</td><td>%s</td><td>%s</td></tr>`, rl["endpoint"], limited, status)
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if headers, ok := extra["security_headers"].(map[string]interface{}); ok {
			html += `<div class="section"><div class="scard"><h2>Security Headers</h2><div class="body">`
			html += fmt.Sprintf(`<h4>Grade: %v | Score: %v/100</h4>`, headers["grade"], headers["score"])
			if results, ok := headers["results"].([]interface{}); ok && len(results) > 0 {
				html += `<table><thead><tr><th>Header</th><th>Present</th><th>Severity</th></tr></thead><tbody>`
				for _, r := range results {
					if h, ok := r.(map[string]interface{}); ok {
						present := `<span style="color:#22c55e">Yes</span>`
						if v, ok := h["present"].(bool); ok && !v {
							present = `<span style="color:#ef4444;font-weight:700">No</span>`
						}
						sev := ""
						if v, ok := h["severity"]; ok {
							sev = fmt.Sprintf("%v", v)
						}
						html += fmt.Sprintf(`<tr><td>%v</td><td>%s</td><td>%v</td></tr>`, h["name"], present, sev)
					}
				}
				html += `</tbody></table>`
			}
			html += `</div></div></div>`
		}

		if graphqlList, ok := extra["graphql"].([]interface{}); ok && len(graphqlList) > 0 {
			html += `<div class="section"><div class="scard"><h2>GraphQL</h2><div class="body"><table><thead><tr><th>URL</th><th>Introspection</th><th>Types</th></tr></thead><tbody>`
			for _, g := range graphqlList {
				if graphql, ok := g.(map[string]interface{}); ok {
					intro := `<span style="color:#22c55e">No</span>`
					if v, ok := graphql["introspection"].(bool); ok && v {
						intro = `<span style="color:#ef4444;font-weight:700">ENABLED</span>`
					}
					html += fmt.Sprintf(`<tr><td>%v</td><td>%s</td><td>%v</td></tr>`, graphql["url"], intro, graphql["types"])
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if wsList, ok := extra["websocket"].([]interface{}); ok && len(wsList) > 0 {
			html += `<div class="section"><div class="scard"><h2>WebSocket Endpoints</h2><div class="body"><table><thead><tr><th>URL</th><th>Available</th></tr></thead><tbody>`
			for _, w := range wsList {
				if ws, ok := w.(map[string]interface{}); ok {
					avail := `<span style="color:#22c55e">No</span>`
					if v, ok := ws["available"].(bool); ok && v {
						avail = `<span style="color:#ef4444;font-weight:700">YES</span>`
					}
					html += fmt.Sprintf(`<tr><td>%v</td><td>%s</td></tr>`, ws["url"], avail)
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if redirectList, ok := extra["open_redirect"].([]interface{}); ok && len(redirectList) > 0 {
			html += `<div class="section"><div class="scard"><h2>Open Redirects</h2><div class="body"><table><thead><tr><th>URL</th><th>Param</th><th>Vulnerable</th></tr></thead><tbody>`
			for _, o := range redirectList {
				if redir, ok := o.(map[string]interface{}); ok {
					vuln := `<span style="color:#22c55e">No</span>`
					if v, ok := redir["vulnerable"].(bool); ok && v {
						vuln = `<span style="color:#ef4444;font-weight:700">YES</span>`
					}
					html += fmt.Sprintf(`<tr><td>%v</td><td>%v</td><td>%s</td></tr>`, redir["url"], redir["param"], vuln)
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if xxeList, ok := extra["xxe"].([]interface{}); ok && len(xxeList) > 0 {
			html += `<div class="section"><div class="scard"><h2>XXE Injection</h2><div class="body"><table><thead><tr><th>URL</th><th>Payload Type</th><th>Vulnerable</th></tr></thead><tbody>`
			for _, x := range xxeList {
				if xxe, ok := x.(map[string]interface{}); ok {
					vuln := `<span style="color:#22c55e">No</span>`
					if v, ok := xxe["vulnerable"].(bool); ok && v {
						vuln = `<span style="color:#ef4444;font-weight:700">YES</span>`
					}
					html += fmt.Sprintf(`<tr><td>%v</td><td>%v</td><td>%s</td></tr>`, xxe["url"], xxe["payload_type"], vuln)
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if apiList, ok := extra["api_endpoints"].([]interface{}); ok && len(apiList) > 0 {
			html += `<div class="section"><div class="scard"><h2>API Endpoints</h2><div class="body"><table><thead><tr><th>Type</th><th>URL</th></tr></thead><tbody>`
			for _, a := range apiList {
				if api, ok := a.(map[string]interface{}); ok {
					html += fmt.Sprintf(`<tr><td>%v</td><td>%v</td></tr>`, api["type"], api["url"])
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if ssrfList, ok := extra["ssrf"].([]interface{}); ok && len(ssrfList) > 0 {
			html += `<div class="section"><div class="scard"><h2>SSRF</h2><div class="body"><table><thead><tr><th>Param</th><th>Payload</th><th>Evidence</th></tr></thead><tbody>`
			for _, s := range ssrfList {
				if ssrf, ok := s.(map[string]interface{}); ok {
					detected := `<span style="color:#22c55e">No</span>`
					if v, ok := ssrf["detected"].(bool); ok && v {
						detected = `<span style="color:#ef4444;font-weight:700">YES</span>`
					}
					html += fmt.Sprintf(`<tr><td>%v</td><td>%v</td><td>%s <small>%v</small></td></tr>`, ssrf["param"], ssrf["payload"], detected, ssrf["evidence"])
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		// Exploit results (from exploit.RunExploit) - render SSRF and Clickjack findings
		if erVal, ok := extra["exploit_results"]; ok && erVal != nil {
			// marshal/unmarshal so we can treat pointers/structs and maps uniformly
			if b, err := json.Marshal(erVal); err == nil {
				var erMap map[string]interface{}
				if err := json.Unmarshal(b, &erMap); err == nil {
					exploitSectionOpen := false
					if ss, ok := erMap["ssrf"].([]interface{}); ok && len(ss) > 0 {
						html += `<div class="section"><div class="scard"><h2>Exploit Results</h2><div class="body">`
						exploitSectionOpen = true
						html += `<h4 style="color:#ef4444">SSRF</h4><table><thead><tr><th>Param</th><th>Payload</th><th>Severity</th><th>URL</th></tr></thead><tbody>`
						for _, s := range ss {
							if item, ok := s.(map[string]interface{}); ok {
								param := fmt.Sprintf("%v", item["param"])
								payload := fmt.Sprintf("%v", item["payload"])
								sev := fmt.Sprintf("%v", item["severity"])
								urlv := fmt.Sprintf("%v", item["url"])
								html += fmt.Sprintf(`<tr><td>%s</td><td>%s</td><td><span class="badge %s">%s</span></td><td><a href="%s">%s</a></td></tr>`, htmlescape.EscapeString(param), htmlescape.EscapeString(payload), strings.ToLower(sev), htmlescape.EscapeString(sev), htmlescape.EscapeString(urlv), htmlescape.EscapeString(urlv))
							}
						}
						html += `</tbody></table>`
					}
					if cj, ok := erMap["clickjack"].([]interface{}); ok && len(cj) > 0 {
						if !exploitSectionOpen {
							html += `<div class="section"><div class="scard"><h2>Exploit Results</h2><div class="body">`
							exploitSectionOpen = true
						}
						html += `<h4 style="color:#60a5fa">Clickjacking</h4><table><thead><tr><th>Param</th><th>Severity</th><th>URL</th></tr></thead><tbody>`
						for _, c := range cj {
							if item, ok := c.(map[string]interface{}); ok {
								param := fmt.Sprintf("%v", item["param"])
								sev := fmt.Sprintf("%v", item["severity"])
								urlv := fmt.Sprintf("%v", item["url"])
								html += fmt.Sprintf(`<tr><td>%s</td><td><span class="badge %s">%s</span></td><td><a href="%s">%s</a></td></tr>`, htmlescape.EscapeString(param), strings.ToLower(sev), htmlescape.EscapeString(sev), htmlescape.EscapeString(urlv), htmlescape.EscapeString(urlv))
							}
						}
						html += `</tbody></table>`
					}
					if exploitSectionOpen {
						html += `<hr style="border-color:#2a2a4a;margin:1rem 0"></div></div></div>`
					}
				}
			}
		}

		if sstiList, ok := extra["ssti"].([]interface{}); ok && len(sstiList) > 0 {
			html += `<div class="section"><div class="scard"><h2>SSTI</h2><div class="body"><table><thead><tr><th>Param</th><th>Engine</th><th>Payload</th></tr></thead><tbody>`
			for _, s := range sstiList {
				if ssti, ok := s.(map[string]interface{}); ok {
					html += fmt.Sprintf(`<tr><td>%v</td><td>%v</td><td>%v</td></tr>`, ssti["param"], ssti["engine"], ssti["payload"])
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if cmdList, ok := extra["cmd_inject"].([]interface{}); ok && len(cmdList) > 0 {
			html += `<div class="section"><div class="scard"><h2>Command Injection</h2><div class="body"><table><thead><tr><th>Param</th><th>Payload</th><th>Detected</th></tr></thead><tbody>`
			for _, c := range cmdList {
				if cmd, ok := c.(map[string]interface{}); ok {
					detected := `<span style="color:#22c55e">No</span>`
					if v, ok := cmd["detected"].(bool); ok && v {
						detected = `<span style="color:#ef4444;font-weight:700">YES</span>`
					}
					html += fmt.Sprintf(`<tr><td>%v</td><td>%v</td><td>%s</td></tr>`, cmd["param"], cmd["payload"], detected)
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if hostHeaderList, ok := extra["host_header"].([]interface{}); ok && len(hostHeaderList) > 0 {
			html += `<div class="section"><div class="scard"><h2>Host Header Injection</h2><div class="body"><table><thead><tr><th>Host</th><th>Cache Poison</th><th>Evidence</th></tr></thead><tbody>`
			for _, h := range hostHeaderList {
				if hh, ok := h.(map[string]interface{}); ok {
					cp := `<span style="color:#22c55e">No</span>`
					if v, ok := hh["cache_poison"].(bool); ok && v {
						cp = `<span style="color:#ef4444;font-weight:700">YES</span>`
					}
					html += fmt.Sprintf(`<tr><td>%v</td><td>%s</td><td>%v</td></tr>`, hh["host"], cp, hh["evidence"])
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if backupList, ok := extra["backup"].([]interface{}); ok && len(backupList) > 0 {
			html += `<div class="section"><div class="scard"><h2>Backup Files</h2><div class="body"><table><thead><tr><th>URL</th><th>Type</th><th>Size</th></tr></thead><tbody>`
			for _, b := range backupList {
				if backup, ok := b.(map[string]interface{}); ok {
					size := "?"
					if v, ok := backup["size"].(float64); ok && v > 0 {
						size = fmt.Sprintf("%.0f bytes", v)
					}
					html += fmt.Sprintf(`<tr><td>%v</td><td>%v</td><td>%s</td></tr>`, backup["url"], backup["type"], size)
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if gitList, ok := extra["git_leak"].([]interface{}); ok && len(gitList) > 0 {
			html += `<div class="section"><div class="scard"><h2>Git Repository Exposure</h2><div class="body"><table><thead><tr><th>URL</th><th>Files</th><th>Details</th></tr></thead><tbody>`
			for _, g := range gitList {
				if git, ok := g.(map[string]interface{}); ok {
					html += fmt.Sprintf(`<tr><td>%v</td><td>%v</td><td>%v</td></tr>`, git["url"], git["files"], git["details"])
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if httpMethods, ok := extra["http_methods"].([]interface{}); ok && len(httpMethods) > 0 {
			html += `<div class="section"><div class="scard"><h2>HTTP Methods</h2><div class="body"><table><thead><tr><th>Method</th><th>Status</th><th>Dangerous</th></tr></thead><tbody>`
			for _, h := range httpMethods {
				if hm, ok := h.(map[string]interface{}); ok {
					dangerous := `<span style="color:#22c55e">No</span>`
					if v, ok := hm["dangerous"].(bool); ok && v {
						dangerous = `<span style="color:#ef4444;font-weight:700">YES</span>`
					}
					html += fmt.Sprintf(`<tr><td>%v</td><td>%v</td><td>%s</td></tr>`, hm["method"], hm["status"], dangerous)
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if csrfList, ok := extra["csrf"].([]interface{}); ok && len(csrfList) > 0 {
			html += `<div class="section"><div class="scard"><h2>CSRF</h2><div class="body"><table><thead><tr><th>URL</th><th>Has Token</th><th>Vulnerable</th></tr></thead><tbody>`
			for _, c := range csrfList {
				if cs, ok := c.(map[string]interface{}); ok {
					hasToken := `<span style="color:#22c55e">Yes</span>`
					if v, ok := cs["has_token"].(bool); ok && !v {
						hasToken = `<span style="color:#ef4444;font-weight:700">No</span>`
					}
					vuln := `<span style="color:#22c55e">No</span>`
					if v, ok := cs["vulnerable"].(bool); ok && v {
						vuln = `<span style="color:#ef4444;font-weight:700">YES</span>`
					}
					html += fmt.Sprintf(`<tr><td>%v</td><td>%s</td><td>%s</td></tr>`, cs["url"], hasToken, vuln)
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if svcList, ok := extra["services"].([]interface{}); ok && len(svcList) > 0 {
			html += `<div class="section"><div class="scard"><h2>Network Services</h2><div class="body"><table><thead><tr><th>Service</th><th>Port</th><th>Banner</th><th>Auth</th></tr></thead><tbody>`
			for _, s := range svcList {
				if svc, ok := s.(map[string]interface{}); ok {
					auth := ""
					if v, ok := svc["auth"]; ok {
						auth = fmt.Sprintf("%v", v)
					}
					banner := ""
					if v, ok := svc["banner"]; ok {
						banner = fmt.Sprintf("%.80v", v)
					}
					html += fmt.Sprintf(`<tr><td>%v</td><td>%v</td><td>%s</td><td>%s</td></tr>`, svc["service"], svc["port"], banner, auth)
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if smugglingList, ok := extra["smuggling"].([]interface{}); ok && len(smugglingList) > 0 {
			html += `<div class="section"><div class="scard"><h2>HTTP Request Smuggling</h2><div class="body"><table><thead><tr><th>Type</th><th>Detected</th><th>Evidence</th></tr></thead><tbody>`
			for _, s := range smugglingList {
				if sm, ok := s.(map[string]interface{}); ok {
					detected := `<span style="color:#22c55e">No</span>`
					if v, ok := sm["vulnerable"].(bool); ok && v {
						detected = `<span style="color:#ef4444;font-weight:700">YES</span>`
					}
					html += fmt.Sprintf(`<tr><td>%v</td><td>%s</td><td>%v</td></tr>`, sm["type"], detected, sm["evidence"])
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if nosqlList, ok := extra["nosql"].([]interface{}); ok && len(nosqlList) > 0 {
			html += `<div class="section"><div class="scard"><h2>NoSQL Injection</h2><div class="body"><table><thead><tr><th>Param</th><th>Payload</th><th>Type</th></tr></thead><tbody>`
			for _, n := range nosqlList {
				if ns, ok := n.(map[string]interface{}); ok {
					html += fmt.Sprintf(`<tr><td>%v</td><td>%v</td><td>%v</td></tr>`, ns["param"], ns["payload"], ns["type"])
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if ldapList, ok := extra["ldap"].([]interface{}); ok && len(ldapList) > 0 {
			html += `<div class="section"><div class="scard"><h2>LDAP Injection</h2><div class="body"><table><thead><tr><th>Param</th><th>Payload</th><th>Evidence</th></tr></thead><tbody>`
			for _, l := range ldapList {
				if ld, ok := l.(map[string]interface{}); ok {
					html += fmt.Sprintf(`<tr><td>%v</td><td>%v</td><td>%v</td></tr>`, ld["param"], ld["payload"], ld["evidence"])
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if crlfList, ok := extra["crlf"].([]interface{}); ok && len(crlfList) > 0 {
			html += `<div class="section"><div class="scard"><h2>CRLF Injection</h2><div class="body"><table><thead><tr><th>Param</th><th>Type</th><th>Detected</th></tr></thead><tbody>`
			for _, c := range crlfList {
				if cr, ok := c.(map[string]interface{}); ok {
					detected := `<span style="color:#22c55e">No</span>`
					if v, ok := cr["detected"].(bool); ok && v {
						detected = `<span style="color:#ef4444;font-weight:700">YES</span>`
					}
					html += fmt.Sprintf(`<tr><td>%v</td><td>%v</td><td>%s</td></tr>`, cr["param"], cr["type"], detected)
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if idorList, ok := extra["idor"].([]interface{}); ok && len(idorList) > 0 {
			html += `<div class="section"><div class="scard"><h2>IDOR</h2><div class="body"><table><thead><tr><th>Param</th><th>Original ID</th><th>Test ID</th></tr></thead><tbody>`
			for _, i := range idorList {
				if id, ok := i.(map[string]interface{}); ok {
					html += fmt.Sprintf(`<tr><td>%v</td><td>%v</td><td>%v</td></tr>`, id["param"], id["original_id"], id["test_id"])
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if raceList, ok := extra["race"].([]interface{}); ok && len(raceList) > 0 {
			html += `<div class="section"><div class="scard"><h2>Race Conditions</h2><div class="body"><table><thead><tr><th>Endpoint</th><th>Concurrency</th><th>Evidence</th></tr></thead><tbody>`
			for _, r := range raceList {
				if rc, ok := r.(map[string]interface{}); ok {
					html += fmt.Sprintf(`<tr><td>%v</td><td>%v</td><td>%v</td></tr>`, rc["endpoint"], rc["concurrency"], rc["evidence"])
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if cspData, ok := extra["csp"].(map[string]interface{}); ok {
			html += `<div class="section"><div class="scard"><h2>CSP Evaluation</h2><div class="body">`
			html += fmt.Sprintf(`<h4>Grade: %v | Score: %v/100</h4>`, cspData["grade"], cspData["score"])
			if unsafe, _ := cspData["unsafe_inline"].(bool); unsafe {
				html += `<div style="color:#ef4444">unsafe-inline detected</div>`
			}
			if wildcard, _ := cspData["wildcard_sources"].(bool); wildcard {
				html += `<div style="color:#ef4444">Wildcard sources detected</div>`
			}
			if missing, ok := cspData["missing_directives"].([]interface{}); ok && len(missing) > 0 {
				html += `<div>Missing directives: `
				for _, m := range missing {
					html += fmt.Sprintf(`<span style="color:#f59e0b">%v</span> `, m)
				}
				html += `</div>`
			}
			html += `</div></div></div>`
		}

		if cacheList, ok := extra["cache_poison"].([]interface{}); ok && len(cacheList) > 0 {
			html += `<div class="section"><div class="scard"><h2>Cache Poisoning</h2><div class="body"><table><thead><tr><th>Header</th><th>Value</th><th>Vulnerable</th></tr></thead><tbody>`
			for _, c := range cacheList {
				if cp, ok := c.(map[string]interface{}); ok {
					vuln := `<span style="color:#22c55e">No</span>`
					if v, ok := cp["vulnerable"].(bool); ok && v {
						vuln = `<span style="color:#ef4444;font-weight:700">YES</span>`
					}
					html += fmt.Sprintf(`<tr><td>%v</td><td>%v</td><td>%s</td></tr>`, cp["header"], cp["value"], vuln)
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if cloudList, ok := extra["cloud"].([]interface{}); ok && len(cloudList) > 0 {
			html += `<div class="section"><div class="scard"><h2>Cloud Environment</h2><div class="body"><table><thead><tr><th>Provider</th><th>Region</th><th>Metadata</th></tr></thead><tbody>`
			for _, c := range cloudList {
				if cl, ok := c.(map[string]interface{}); ok {
					meta := `<span style="color:#22c55e">No</span>`
					if v, ok := cl["metadata"].(bool); ok && v {
						meta = `<span style="color:#ef4444;font-weight:700">ACCESSIBLE</span>`
					}
					region := ""
					if v, ok := cl["region"]; ok {
						region = fmt.Sprintf("%v", v)
					}
					html += fmt.Sprintf(`<tr><td>%v</td><td>%s</td><td>%s</td></tr>`, cl["provider"], region, meta)
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if oauthList, ok := extra["oauth"].([]interface{}); ok && len(oauthList) > 0 {
			html += `<div class="section"><div class="scard"><h2>OAuth</h2><div class="body"><table><thead><tr><th>Endpoint</th><th>Vulnerable</th><th>Misconfigs</th></tr></thead><tbody>`
			for _, o := range oauthList {
				if oa, ok := o.(map[string]interface{}); ok {
					vuln := `<span style="color:#22c55e">No</span>`
					if v, ok := oa["vulnerable"].(bool); ok && v {
						vuln = `<span style="color:#ef4444;font-weight:700">YES</span>`
					}
					misconfigs := ""
					if m, ok := oa["misconfigs"].([]interface{}); ok {
						misconfigs = strings.Join(toStringSlice(m), ", ")
					}
					html += fmt.Sprintf(`<tr><td>%v</td><td>%s</td><td>%v</td></tr>`, oa["endpoint"], vuln, misconfigs)
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if uploadList, ok := extra["file_upload"].([]interface{}); ok && len(uploadList) > 0 {
			html += `<div class="section"><div class="scard"><h2>File Upload</h2><div class="body"><table><thead><tr><th>Endpoint</th><th>Param</th><th>Content Type</th></tr></thead><tbody>`
			for _, u := range uploadList {
				if fu, ok := u.(map[string]interface{}); ok {
					html += fmt.Sprintf(`<tr><td>%v</td><td>%v</td><td>%v</td></tr>`, fu["endpoint"], fu["param"], fu["content_type"])
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if ppList, ok := extra["prototype_pollution"].([]interface{}); ok && len(ppList) > 0 {
			html += `<div class="section"><div class="scard"><h2>Prototype Pollution</h2><div class="body"><table><thead><tr><th>Param</th><th>Payload</th><th>Vulnerable</th></tr></thead><tbody>`
			for _, p := range ppList {
				if pp, ok := p.(map[string]interface{}); ok {
					vuln := `<span style="color:#22c55e">No</span>`
					if v, ok := pp["vulnerable"].(bool); ok && v {
						vuln = `<span style="color:#ef4444;font-weight:700">YES</span>`
					}
					html += fmt.Sprintf(`<tr><td>%v</td><td>%v</td><td>%s</td></tr>`, pp["param"], pp["payload"], vuln)
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if hppList, ok := extra["hpp"].([]interface{}); ok && len(hppList) > 0 {
			html += `<div class="section"><div class="scard"><h2>HTTP Parameter Pollution</h2><div class="body"><table><thead><tr><th>Param</th><th>Type</th><th>Evidence</th></tr></thead><tbody>`
			for _, h := range hppList {
				if hp, ok := h.(map[string]interface{}); ok {
					html += fmt.Sprintf(`<tr><td>%v</td><td>%v</td><td>%v</td></tr>`, hp["param"], hp["type"], hp["evidence"])
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if deserList, ok := extra["deserialize"].([]interface{}); ok && len(deserList) > 0 {
			html += `<div class="section"><div class="scard"><h2>Insecure Deserialization</h2><div class="body"><table><thead><tr><th>Type</th><th>Param</th><th>Detected</th></tr></thead><tbody>`
			for _, d := range deserList {
				if ds, ok := d.(map[string]interface{}); ok {
					detected := `<span style="color:#ef4444;font-weight:700">YES</span>`
					if v, ok := ds["detected"].(bool); ok && !v {
						detected = `<span style="color:#22c55e">No</span>`
					}
					html += fmt.Sprintf(`<tr><td>%v</td><td>%v</td><td>%s</td></tr>`, ds["type"], ds["param"], detected)
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if ognlList, ok := extra["ognl"].([]interface{}); ok && len(ognlList) > 0 {
			html += `<div class="section"><div class="scard"><h2>OGNL / EL Injection</h2><div class="body"><table><thead><tr><th>Engine</th><th>Param</th><th>Payload</th></tr></thead><tbody>`
			for _, o := range ognlList {
				if og, ok := o.(map[string]interface{}); ok {
					html += fmt.Sprintf(`<tr><td>%v</td><td>%v</td><td>%v</td></tr>`, og["engine"], og["param"], og["payload"])
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if cacheDeceptList, ok := extra["cache_deception"].([]interface{}); ok && len(cacheDeceptList) > 0 {
			html += `<div class="section"><div class="scard"><h2>Cache Deception</h2><div class="body"><table><thead><tr><th>Extension</th><th>CDN</th><th>Evidence</th></tr></thead><tbody>`
			for _, c := range cacheDeceptList {
				if cd, ok := c.(map[string]interface{}); ok {
					cdn := ""
					if v, ok := cd["cdn"]; ok {
						cdn = fmt.Sprintf("%v", v)
					}
					html += fmt.Sprintf(`<tr><td>%v</td><td>%s</td><td>%v</td></tr>`, cd["extension"], cdn, cd["evidence"])
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if webdavList, ok := extra["webdav"].([]interface{}); ok && len(webdavList) > 0 {
			html += `<div class="section"><div class="scard"><h2>WebDAV</h2><div class="body"><table><thead><tr><th>Method</th><th>URL</th><th>Status</th><th>Auth</th></tr></thead><tbody>`
			for _, w := range webdavList {
				if wd, ok := w.(map[string]interface{}); ok {
					auth := ""
					if v, ok := wd["auth_method"]; ok {
						auth = fmt.Sprintf("%v", v)
					}
					html += fmt.Sprintf(`<tr><td>%v</td><td>%v</td><td>%v</td><td>%s</td></tr>`, wd["method"], wd["url"], wd["status"], auth)
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if xpathList, ok := extra["xpath"].([]interface{}); ok && len(xpathList) > 0 {
			html += `<div class="section"><div class="scard"><h2>XPath Injection</h2><div class="body"><table><thead><tr><th>Param</th><th>Payload</th><th>Detected</th></tr></thead><tbody>`
			for _, x := range xpathList {
				if xp, ok := x.(map[string]interface{}); ok {
					detected := `<span style="color:#ef4444;font-weight:700">YES</span>`
					if v, ok := xp["detected"].(bool); ok && !v {
						detected = `<span style="color:#22c55e">No</span>`
					}
					html += fmt.Sprintf(`<tr><td>%v</td><td>%v</td><td>%s</td></tr>`, xp["param"], xp["payload"], detected)
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if ssiList, ok := extra["ssi"].([]interface{}); ok && len(ssiList) > 0 {
			html += `<div class="section"><div class="scard"><h2>SSI Injection</h2><div class="body"><table><thead><tr><th>URL</th><th>Executable</th><th>Evidence</th></tr></thead><tbody>`
			for _, s := range ssiList {
				if si, ok := s.(map[string]interface{}); ok {
					exec := `<span style="color:#22c55e">No</span>`
					if v, ok := si["executable"].(bool); ok && v {
						exec = `<span style="color:#ef4444;font-weight:700">YES</span>`
					}
					html += fmt.Sprintf(`<tr><td>%v</td><td>%s</td><td>%v</td></tr>`, si["url"], exec, si["evidence"])
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if httproxyList, ok := extra["httproxy"].([]interface{}); ok && len(httproxyList) > 0 {
			html += `<div class="section"><div class="scard"><h2>HTTPoxy Attack</h2><div class="body"><table><thead><tr><th>Header</th><th>Detected</th><th>Evidence</th></tr></thead><tbody>`
			for _, h := range httproxyList {
				if hp, ok := h.(map[string]interface{}); ok {
					detected := `<span style="color:#ef4444;font-weight:700">YES</span>`
					if v, ok := hp["detected"].(bool); ok && !v {
						detected = `<span style="color:#22c55e">No</span>`
					}
					html += fmt.Sprintf(`<tr><td>%v</td><td>%s</td><td>%v</td></tr>`, hp["header"], detected, hp["evidence"])
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if cjList, ok := extra["clickjacking"].([]interface{}); ok && len(cjList) > 0 {
			html += `<div class="section"><div class="scard"><h2>Clickjacking</h2><div class="body"><table><thead><tr><th>URL</th><th>Vulnerable</th><th>X-Frame-Options</th></tr></thead><tbody>`
			for _, c := range cjList {
				if cj, ok := c.(map[string]interface{}); ok {
					vuln := `<span style="color:#ef4444;font-weight:700">YES</span>`
					if v, ok := cj["vulnerable"].(bool); ok && v {
						vuln = `<span style="color:#ef4444;font-weight:700">YES</span>`
					} else {
						vuln = `<span style="color:#22c55e">No</span>`
					}
					xfo := ""
					if v, ok := cj["x_frame_options"]; ok {
						xfo = fmt.Sprintf("%v", v)
					}
					html += fmt.Sprintf(`<tr><td>%v</td><td>%s</td><td>%v</td></tr>`, cj["url"], vuln, xfo)
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if drList, ok := extra["dns_rebind"].([]interface{}); ok && len(drList) > 0 {
			html += `<div class="section"><div class="scard"><h2>DNS Rebinding</h2><div class="body"><table><thead><tr><th>Domain</th><th>Vulnerable</th><th>Evidence</th></tr></thead><tbody>`
			for _, d := range drList {
				if dr, ok := d.(map[string]interface{}); ok {
					vuln := `<span style="color:#22c55e">No</span>`
					if v, ok := dr["vulnerable"].(bool); ok && v {
						vuln = `<span style="color:#ef4444;font-weight:700">YES</span>`
					}
					html += fmt.Sprintf(`<tr><td>%v</td><td>%s</td><td>%v</td></tr>`, dr["domain"], vuln, dr["evidence"])
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if jsonpList, ok := extra["jsonp"].([]interface{}); ok && len(jsonpList) > 0 {
			html += `<div class="section"><div class="scard"><h2>JSONP Abuse</h2><div class="body"><table><thead><tr><th>Endpoint</th><th>Vulnerable</th><th>Callback</th></tr></thead><tbody>`
			for _, j := range jsonpList {
				if jp, ok := j.(map[string]interface{}); ok {
					vuln := `<span style="color:#22c55e">No</span>`
					if v, ok := jp["vulnerable"].(bool); ok && v {
						vuln = `<span style="color:#ef4444;font-weight:700">YES</span>`
					}
					html += fmt.Sprintf(`<tr><td>%v</td><td>%s</td><td>%v</td></tr>`, jp["endpoint"], vuln, jp["callback"])
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if cdList, ok := extra["crossdomain"].([]interface{}); ok && len(cdList) > 0 {
			html += `<div class="section"><div class="scard"><h2>Cross-Domain Policies</h2><div class="body"><table><thead><tr><th>Type</th><th>Permissive</th><th>Evidence</th></tr></thead><tbody>`
			for _, c := range cdList {
				if cd, ok := c.(map[string]interface{}); ok {
					perm := `<span style="color:#22c55e">No</span>`
					if v, ok := cd["permissive"].(bool); ok && v {
						perm = `<span style="color:#ef4444;font-weight:700">YES</span>`
					}
					html += fmt.Sprintf(`<tr><td>%v</td><td>%s</td><td>%v</td></tr>`, cd["type"], perm, cd["evidence"])
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if samlList, ok := extra["saml"].([]interface{}); ok && len(samlList) > 0 {
			html += `<div class="section"><div class="scard"><h2>SAML</h2><div class="body"><table><thead><tr><th>URL</th><th>Detected</th><th>Evidence</th></tr></thead><tbody>`
			for _, s := range samlList {
				if sa, ok := s.(map[string]interface{}); ok {
					detected := `<span style="color:#ef4444;font-weight:700">YES</span>`
					if v, ok := sa["detected"].(bool); ok && !v {
						detected = `<span style="color:#22c55e">No</span>`
					}
					html += fmt.Sprintf(`<tr><td>%v</td><td>%s</td><td>%v</td></tr>`, sa["url"], detected, sa["evidence"])
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if zt, ok := extra["zone_transfer"].(map[string]interface{}); ok {
			if success, _ := zt["success"].(bool); success {
				html += `<div class="section"><div class="scard"><h2>DNS Zone Transfer</h2><div class="body">`
				html += `<div style="color:#ef4444;font-weight:700">VULNERABLE</div>`
				if records, ok := zt["records"].([]interface{}); ok && len(records) > 0 {
					html += `<table><thead><tr><th>Record</th></tr></thead><tbody>`
					for _, r := range records {
						html += fmt.Sprintf(`<tr><td>%v</td></tr>`, r)
					}
					html += `</tbody></table>`
				}
				html += `</div></div></div>`
			}
		}

		if wi, ok := extra["whois"].(map[string]interface{}); ok {
			html += `<div class="section"><div class="scard"><h2>WHOIS / ASN</h2><div class="body"><table><tbody>`
			if v, ok := wi["registrar"]; ok && fmt.Sprintf("%v", v) != "" {
				html += fmt.Sprintf(`<tr><th>Registrar</th><td>%v</td></tr>`, v)
			}
			if v, ok := wi["org"]; ok && fmt.Sprintf("%v", v) != "" {
				html += fmt.Sprintf(`<tr><th>Organization</th><td>%v</td></tr>`, v)
			}
			if v, ok := wi["country"]; ok && fmt.Sprintf("%v", v) != "" {
				html += fmt.Sprintf(`<tr><th>Country</th><td>%v</td></tr>`, v)
			}
			asn := 0
			if v, ok := wi["asn"].(float64); ok && v > 0 {
				asn = int(v)
				html += fmt.Sprintf(`<tr><th>ASN</th><td>AS%d</td></tr>`, asn)
			}
			if v, ok := wi["asn_org"]; ok && fmt.Sprintf("%v", v) != "" {
				html += fmt.Sprintf(`<tr><th>ASN Org</th><td>%v</td></tr>`, v)
			}
			if v, ok := wi["cidr"]; ok && fmt.Sprintf("%v", v) != "" {
				html += fmt.Sprintf(`<tr><th>CIDR</th><td>%v</td></tr>`, v)
			}
			html += `</tbody></table></div></div></div>`
		}

		if cookieList, ok := extra["cookies"].([]interface{}); ok && len(cookieList) > 0 {
			html += `<div class="section"><div class="scard"><h2>Cookie Analysis</h2><div class="body"><table><thead><tr><th>Name</th><th>Secure</th><th>HttpOnly</th><th>SameSite</th><th>Score</th></tr></thead><tbody>`
			for _, c := range cookieList {
				if co, ok := c.(map[string]interface{}); ok {
					secure := `<span style="color:#ef4444">No</span>`
					if v, ok := co["secure"].(bool); ok && v {
						secure = `<span style="color:#22c55e">Yes</span>`
					}
					httponly := `<span style="color:#ef4444">No</span>`
					if v, ok := co["httponly"].(bool); ok && v {
						httponly = `<span style="color:#22c55e">Yes</span>`
					}
					score := 0
					if v, ok := co["score"].(float64); ok {
						score = int(v)
					}
					scoreColor := "#22c55e"
					if score < 50 {
						scoreColor = "#ef4444"
					} else if score < 80 {
						scoreColor = "#f59e0b"
					}
					html += fmt.Sprintf(`<tr><td>%v</td><td>%s</td><td>%s</td><td>%v</td><td style="color:%s">%d</td></tr>`,
						co["cookie_name"], secure, httponly, co["samesite"], scoreColor, score)
				}
			}
			html += `</tbody></table></div></div></div>`
		}

		if extra["shodan"] != nil || extra["virustotal"] != nil || extra["securitytrails"] != nil {
			html += `<div class="section"><div class="scard"><h2>External Intelligence</h2><div class="body">`
			if shodan, ok := extra["shodan"].(map[string]interface{}); ok {
				html += `<h4>Shodan</h4><table><tbody>`
				if v, ok := shodan["ip_str"]; ok {
					html += fmt.Sprintf(`<tr><th>IP</th><td>%v</td></tr>`, v)
				}
				if v, ok := shodan["org"]; ok {
					html += fmt.Sprintf(`<tr><th>Organization</th><td>%v</td></tr>`, v)
				}
				if v, ok := shodan["country_name"]; ok {
					html += fmt.Sprintf(`<tr><th>Country</th><td>%v</td></tr>`, v)
				}
				if v, ok := shodan["os"]; ok {
					html += fmt.Sprintf(`<tr><th>OS</th><td>%v</td></tr>`, v)
				}
				html += `</tbody></table><hr style="border-color:#2a2a4a;margin:1rem 0">`
			}
			if vt, ok := extra["virustotal"].(map[string]interface{}); ok {
				html += `<h4>VirusTotal</h4><table><tbody>`
				if v, ok := vt["domain"]; ok {
					html += fmt.Sprintf(`<tr><th>Domain</th><td>%v</td></tr>`, v)
				}
				if v, ok := vt["reputation"]; ok {
					html += fmt.Sprintf(`<tr><th>Reputation</th><td>%v</td></tr>`, v)
				}
				if subs, ok := vt["subdomains"].([]interface{}); ok && len(subs) > 0 {
					html += fmt.Sprintf(`<tr><th>Subdomains</th><td>%d</td></tr>`, len(subs))
				}
				html += `</tbody></table><hr style="border-color:#2a2a4a;margin:1rem 0">`
			}
			if st, ok := extra["securitytrails"].(map[string]interface{}); ok {
				html += `<h4>SecurityTrails</h4><table><tbody>`
				if v, ok := st["domain"]; ok {
					html += fmt.Sprintf(`<tr><th>Domain</th><td>%v</td></tr>`, v)
				}
				if subs, ok := st["subdomains"].([]interface{}); ok && len(subs) > 0 {
					html += fmt.Sprintf(`<tr><th>Subdomains</th><td>%d</td></tr>`, len(subs))
				}
				html += `</tbody></table>`
			}
			html += `</div></div></div>`
		}

		if ad, ok := extra["active_directory"]; ok && ad != nil {
			if adMap, ok := ad.(map[string]interface{}); ok {
				if results, ok := adMap["results"].([]interface{}); ok && len(results) > 0 {
					html += `<div class="section"><div class="scard"><h2>Active Directory Security</h2><div class="body"><table><thead><tr><th>Port</th><th>Service</th><th>Status</th><th>Issue</th></tr></thead><tbody>`
					for _, r := range results {
						if res, ok := r.(map[string]interface{}); ok {
							port := fmt.Sprintf("%v", res["port"])
							service := fmt.Sprintf("%v", res["service"])
							open, _ := res["open"].(bool)
							risk, _ := res["risk"].(string)
							issue, _ := res["issue"].(string)
							status := `<span style="color:#22c55e">Protected</span>`
							if !open {
								status = `<span style="color:#64748b">Closed</span>`
							} else if risk == "high" || risk == "critical" {
								status = fmt.Sprintf(`<span class="badge %s">%s</span>`, risk, strings.ToUpper(risk))
							}
							if anonymousBind, ok := res["anonymous_bind"].(bool); ok && anonymousBind {
								issue = "Anonymous LDAP bind enabled - information disclosure"
								status = `<span class="badge critical">CRITICAL</span>`
							}
							if smbSigning, ok := res["smb_signing_enabled"].(bool); ok && !smbSigning {
								issue = "SMB signing not required - relay attack potential"
								status = `<span class="badge high">HIGH</span>`
							}
							html += fmt.Sprintf(`<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>`, port, service, status, issue)
						}
					}
					html += `</tbody></table></div></div></div>`
				}
			}
		}

		if db, ok := extra["databases"]; ok && db != nil {
			if dbMap, ok := db.(map[string]interface{}); ok {
				if results, ok := dbMap["results"].([]interface{}); ok && len(results) > 0 {
					html += `<div class="section"><div class="scard"><h2>Database Security</h2><div class="body"><table><thead><tr><th>Type</th><th>Port</th><th>Auth</th><th>Issue</th></tr></thead><tbody>`
					for _, r := range results {
						if res, ok := r.(map[string]interface{}); ok {
							dbType := fmt.Sprintf("%v", res["type"])
							port := fmt.Sprintf("%v", res["port"])
							hasAuth, _ := res["has_auth"].(bool)
							issue, _ := res["issue"].(string)
							risk, _ := res["risk"].(string)
							auth := `<span style="color:#22c55e">Yes</span>`
							if !hasAuth {
								auth = `<span class="badge critical">NO AUTH</span>`
							}
							sev := ""
							if risk == "critical" {
								sev = `<span class="badge critical">CRITICAL</span>`
							} else if risk == "high" {
								sev = `<span class="badge high">HIGH</span>`
							}
							html += fmt.Sprintf(`<tr><td>%s</td><td>%s</td><td>%s</td><td>%s %s</td></tr>`, dbType, port, auth, sev, issue)
						}
					}
					html += `</tbody></table></div></div></div>`
				}
			}
		}
	}
	html += `<div class="section"><div class="scard"><h2>Charts & Visualizations</h2><div class="body">
	<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:1.5rem">
		<div><canvas id="vulnPieChart" height="200"></canvas></div>
		<div><canvas id="findingsBarChart" height="200"></canvas></div>
	</div>
	<div style="margin-top:1.5rem"><canvas id="riskGauge" height="80"></canvas></div>
	</div></div></div>`

	chartData := buildChartData(report)
	html += fmt.Sprintf(`<script>
	const vulnCtx = document.getElementById('vulnPieChart').getContext('2d');
	new Chart(vulnCtx, {
		type: 'pie',
		data: {
			labels: %#v,
			datasets: [{
				data: %#v,
				backgroundColor: ['#ef4444','#f97316','#eab308','#22c55e','#64748b'],
				borderColor: '#1e1e3a',
				borderWidth: 2
			}]
		},
		options: {
			responsive: true,
			plugins: {
				legend: { position: 'right', labels: { color: '#e2e8f0' } },
				title: { display: true, text: 'Vulnerability Severity', color: '#d4af37', font: { size: 14 } }
			}
		}
	});

	const barCtx = document.getElementById('findingsBarChart').getContext('2d');
	new Chart(barCtx, {
		type: 'bar',
		data: {
			labels: %#v,
			datasets: [{
				label: 'Findings',
				data: %#v,
				backgroundColor: ['#ef4444','#f97316','#eab308','#22c55e','#60a5fa','#a78bfa','#f472b6','#34d399'],
				borderRadius: 4
			}]
		},
		options: {
			responsive: true,
			indexAxis: 'y',
			plugins: {
				legend: { display: false },
				title: { display: true, text: 'Findings by Category', color: '#d4af37', font: { size: 14 } }
			},
			scales: {
				x: { ticks: { color: '#94a3b8', stepSize: 1 }, grid: { color: '#2a2a4a' } },
				y: { ticks: { color: '#e2e8f0' }, grid: { display: false } }
			}
		}
	});

	const gaugeCtx = document.getElementById('riskGauge').getContext('2d');
	const score = %d;
	new Chart(gaugeCtx, {
		type: 'doughnut',
		data: {
			labels: ['Score', 'Remaining'],
			datasets: [{
				data: [score, 100 - score],
				backgroundColor: [score >= 71 ? '#ef4444' : score >= 41 ? '#f97316' : score >= 21 ? '#eab308' : '#22c55e', '#2a2a4a'],
				borderWidth: 0
			}]
		},
		options: {
			cutout: '70%%',
			responsive: true,
			plugins: {
				legend: { display: false },
				title: { display: true, text: 'Overall Risk Score: ' + score + '/100', color: '#d4af37', font: { size: 16 } }
			}
		}
	});
	</script>`, chartData.labels, chartData.values, chartData.catLabels, chartData.catValues, report.RiskScore)

	html += fmt.Sprintf(`<div class="footer"><p>Alfannan v%s by Ahmed Ayman Fikry | +20 10 36795229 | Al-Wahsh-Lab</p><p style="color:#ef4444;margin-top:.5rem;font-weight:700">&#127987;&#65039;&#8205;&#9760;&#65039; Palestine Is Free &#127987;&#65039;&#8205;&#9760;&#65039;</p></div></body></html>`, report.Version)

	f, err := os.Create(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	if _, err := f.WriteString(html); err != nil {
		return "", err
	}

	return path, nil
}

func GenerateTXT(report *ScanReport, outputDir string) (string, error) {
	path := filepath.Join(outputDir, fmt.Sprintf("tammam_%s.txt", sanitize(report.Target)))

	sep := strings.Repeat("=", 60)
	lines := []string{
		sep,
		fmt.Sprintf("TAMMAM v%s - Security Report", report.Version),
		fmt.Sprintf("Target: %s", report.Target),
		fmt.Sprintf("Generated: %s", report.Generated),
		fmt.Sprintf("Author: %s | Team: %s", report.Author, report.Team),
		sep,
		fmt.Sprintf("Risk Score: %d/100 | Level: %s", report.RiskScore, report.RiskLevel),
		fmt.Sprintf("Duration: %s", report.Duration),
		sep,
	}

	if report.Ports != nil {
		if ports, ok := report.Ports.([]interface{}); ok && len(ports) > 0 {
			lines = append(lines, fmt.Sprintf("Open Ports: %v", ports))
		}
	}

	if report.WAF != nil {
		if wafs, ok := report.WAF.([]interface{}); ok && len(wafs) > 0 {
			lines = append(lines, "WAF Detected:")
			for _, w := range wafs {
				if waf, ok := w.(map[string]interface{}); ok {
					lines = append(lines, fmt.Sprintf("  - %s", waf["name"]))
				}
			}
		}
	}

	vulns, _ := report.Vulns.([]interface{})
	if len(vulns) > 0 {
		lines = append(lines, fmt.Sprintf("Vulnerabilities: %d", len(vulns)))
		for _, v := range vulns {
			if vuln, ok := v.(map[string]interface{}); ok {
				lines = append(lines, fmt.Sprintf("  - [%s] %s: %s", vuln["severity"], vuln["type"], vuln["param"]))
			}
		}
	}

	// CVE summaries (support grouped map[string][]interface{} or flat []interface{})
	if extra := report.Extra; extra != nil {
		if cvesVal, ok := extra["cves"]; ok && cvesVal != nil {
			lines = append(lines, "", "Known CVEs:")
			// grouped map case
			if grouped, ok := cvesVal.(map[string][]interface{}); ok {
				for tech, items := range grouped {
					if len(items) == 0 {
						continue
					}
					lines = append(lines, fmt.Sprintf("- %s:", tech))
					for _, it := range items {
						if cv, ok := it.(map[string]interface{}); ok {
							id := fmt.Sprintf("%v", cv["id"])
							score := "?"
							if s, ok := cv["cvss"].(float64); ok {
								score = fmt.Sprintf("%.1f", s)
							}
							summary := fmt.Sprintf("%v", cv["summary"])
							lines = append(lines, fmt.Sprintf("    - %s (CVSS: %s) %s", id, score, summary))
						}
					}
				}
			} else if flat, ok := cvesVal.([]interface{}); ok {
				for _, it := range flat {
					if cv, ok := it.(map[string]interface{}); ok {
						id := fmt.Sprintf("%v", cv["id"])
						score := "?"
						if s, ok := cv["cvss"].(float64); ok {
							score = fmt.Sprintf("%.1f", s)
						}
						summary := fmt.Sprintf("%v", cv["summary"])
						lines = append(lines, fmt.Sprintf("- %s (CVSS: %s) %s", id, score, summary))
					}
				}
			}
		}
	}

	// Exploit results summary (from exploit.RunExploit)
	if extra := report.Extra; extra != nil {
		if erVal, ok := extra["exploit_results"]; ok && erVal != nil {
			lines = append(lines, "", "Exploit Results:")
			if b, err := json.Marshal(erVal); err == nil {
				var erMap map[string]interface{}
				if err := json.Unmarshal(b, &erMap); err == nil {
					if ss, ok := erMap["ssrf"].([]interface{}); ok && len(ss) > 0 {
						lines = append(lines, "- SSRF Findings:")
						for _, s := range ss {
							if item, ok := s.(map[string]interface{}); ok {
								param := fmt.Sprintf("%v", item["param"])
								payload := fmt.Sprintf("%v", item["payload"])
								sev := fmt.Sprintf("%v", item["severity"])
								urlv := fmt.Sprintf("%v", item["url"])
								lines = append(lines, fmt.Sprintf("    - target=%s | param=%s | severity=%s | payload=%s", urlv, param, sev, payload))
							}
						}
					}
					if cj, ok := erMap["clickjack"].([]interface{}); ok && len(cj) > 0 {
						lines = append(lines, "- Clickjacking Findings:")
						for _, c := range cj {
							if item, ok := c.(map[string]interface{}); ok {
								param := fmt.Sprintf("%v", item["param"])
								sev := fmt.Sprintf("%v", item["severity"])
								urlv := fmt.Sprintf("%v", item["url"])
								lines = append(lines, fmt.Sprintf("    - target=%s | param=%s | severity=%s", urlv, param, sev))
							}
						}
					}
				}
			}
		}
	}

	lines = append(lines, "", sep, "Alfannan by Ahmed Ayman Fikry", "+20 10 36795229 | Al-Wahsh-Lab | Palestine 🇵🇸")

	f, err := os.Create(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	if _, err := f.WriteString(strings.Join(lines, "\n")); err != nil {
		return "", err
	}

	return path, nil
}

func SendTelegramReport(botToken, chatID string, report *ScanReport) error {
	if botToken == "" {
		return fmt.Errorf("telegram bot token is required")
	}
	if chatID == "" {
		return fmt.Errorf("telegram chat id is required")
	}

	msg := buildTelegramMessage(report)
	payload := map[string]interface{}{
		"chat_id":    chatID,
		"text":       msg,
		"parse_mode": "MarkdownV2",
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal telegram payload: %v", err)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Post(fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", botToken), "application/json", bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("send telegram message: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("telegram API error: %s", strings.TrimSpace(string(respBody)))
	}

	return nil
}

func buildTelegramMessage(report *ScanReport) string {
	countVulns := 0
	if report.Vulns != nil {
		if vulns, ok := report.Vulns.([]interface{}); ok {
			countVulns = len(vulns)
		}
	}

	message := strings.Builder{}
	message.WriteString("*Alfannan Scan Report*\n")
	message.WriteString(fmt.Sprintf("*Target:* %s\n", escapeMarkdownV2(report.Target)))
	message.WriteString(fmt.Sprintf("*Risk Score:* %d/100\n", report.RiskScore))
	message.WriteString(fmt.Sprintf("*Risk Level:* %s\n", escapeMarkdownV2(report.RiskLevel)))
	message.WriteString(fmt.Sprintf("*Duration:* %s\n", escapeMarkdownV2(report.Duration)))
	message.WriteString(fmt.Sprintf("*Generated:* %s\n", escapeMarkdownV2(report.Generated)))
	message.WriteString(fmt.Sprintf("*Vulnerabilities:* %d\n", countVulns))

	if report.Extra != nil {
		if ssrfList, ok := report.Extra["ssrf"].([]interface{}); ok && len(ssrfList) > 0 {
			message.WriteString(fmt.Sprintf("*SSRF Findings:* %d\n", len(ssrfList)))
		}
		if sstiList, ok := report.Extra["ssti"].([]interface{}); ok && len(sstiList) > 0 {
			message.WriteString(fmt.Sprintf("*SSTI Findings:* %d\n", len(sstiList)))
		}
		if clickjacking, ok := report.Extra["clickjacking"].([]interface{}); ok && len(clickjacking) > 0 {
			message.WriteString(fmt.Sprintf("*Clickjacking:* %d\n", len(clickjacking)))
		}
	}

	if countVulns > 0 {
		if vulns, ok := report.Vulns.([]interface{}); ok {
			for i, v := range vulns {
				if i >= 3 {
					break
				}
				if vuln, ok := v.(map[string]interface{}); ok {
					severity := escapeMarkdownV2(fmt.Sprintf("%v", vuln["severity"]))
					typeName := escapeMarkdownV2(fmt.Sprintf("%v", vuln["type"]))
					param := escapeMarkdownV2(fmt.Sprintf("%v", vuln["param"]))
					message.WriteString(fmt.Sprintf("- *%s* (%s) on `%s`\n", typeName, severity, param))
				}
			}
		}
	}

	return message.String()
}

func escapeMarkdownV2(value string) string {
	replacer := strings.NewReplacer(
		"\\", "\\\\",
		"_", "\\_",
		"*", "\\*",
		"[", "\\[",
		"]", "\\]",
		"(", "\\(",
		")", "\\)",
		"~", "\\~",
		"`", "\\`",
		">", "\\>",
		"#", "\\#",
		"+", "\\+",
		"-", "\\-",
		"=", "\\=",
		"|", "\\|",
		"{", "\\{",
		"}", "\\}",
		".", "\\.",
		"!", "\\!",
	)
	return replacer.Replace(value)
}

func sanitize(name string) string {
	return strings.NewReplacer(
		"/", "_", "\\", "_", ":", "_", "*", "_",
		"?", "_", "\"", "_", "<", "_", ">", "_", "|", "_",
	).Replace(name)
}

type chartData struct {
	labels    []string
	values    []int
	catLabels []string
	catValues []int
}

func buildChartData(report *ScanReport) chartData {
	sevCounts := map[string]int{"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
	catCounts := map[string]int{}

	if vulns, ok := report.Vulns.([]interface{}); ok {
		for _, v := range vulns {
			if vuln, ok := v.(map[string]interface{}); ok {
				sev := fmt.Sprintf("%v", vuln["severity"])
				sevCounts[sev]++
				cat := fmt.Sprintf("%v", vuln["type"])
				catCounts[cat]++
			}
		}
	}

	if extra := report.Extra; extra != nil {
		for _, key := range []string{"ssrf", "ssti", "cmd_inject", "smuggling", "nosql", "ldap", "crlf", "idor"} {
			if list, ok := extra[key].([]interface{}); ok {
				for _, item := range list {
					if m, ok := item.(map[string]interface{}); ok {
						if detected, _ := m["detected"].(bool); detected {
							catCounts[key]++
						}
						if vuln, _ := m["vulnerable"].(bool); vuln {
							catCounts[key]++
						}
					}
				}
			}
		}
		if exploitVal, ok := extra["exploit_results"]; ok && exploitVal != nil {
			if b, err := json.Marshal(exploitVal); err == nil {
				var erMap map[string]interface{}
				if err := json.Unmarshal(b, &erMap); err == nil {
					for _, expType := range []string{"sqli", "xss", "lfi", "rce", "ssrf", "clickjack", "openredirect"} {
						if list, ok := erMap[expType].([]interface{}); ok {
							catCounts[expType] = len(list)
						}
					}
				}
			}
		}
	}

	severityOrder := []string{"Critical", "High", "Medium", "Low", "Info"}
	var labels, catLabels []string
	var values, catValues []int
	for _, s := range severityOrder {
		if sevCounts[s] > 0 {
			labels = append(labels, s)
			values = append(values, sevCounts[s])
		}
	}
	if len(labels) == 0 {
		labels = []string{"No Findings"}
		values = []int{1}
	}

	for k, v := range catCounts {
		if v > 0 {
			displayName := map[string]string{
				"ssrf": "SSRF", "ssti": "SSTI", "cmd_inject": "CMD Injection",
				"smuggling": "Smuggling", "nosql": "NoSQL", "ldap": "LDAP",
				"crlf": "CRLF", "idor": "IDOR", "sqli": "SQLi",
				"xss": "XSS", "lfi": "LFI", "rce": "RCE",
				"clickjack": "Clickjack", "openredirect": "Open Redirect",
			}[k]
			if displayName == "" {
				displayName = k
			}
			catLabels = append(catLabels, displayName)
			catValues = append(catValues, v)
		}
	}
	if len(catLabels) == 0 {
		catLabels = []string{"No Issues"}
		catValues = []int{1}
	}

	return chartData{labels: labels, values: values, catLabels: catLabels, catValues: catValues}
}

func toStringSlice(v interface{}) []string {
	if s, ok := v.([]string); ok {
		return s
	}
	var result []string
	if ifaceSlice, ok := v.([]interface{}); ok {
		for _, item := range ifaceSlice {
			if str, ok := item.(string); ok {
				result = append(result, str)
			}
		}
	}
	return result
}
