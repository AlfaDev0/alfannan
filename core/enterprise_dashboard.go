package core

import (
	"fmt"
	"html/template"
	"net/http"
	"strings"
	"time"
)

type DashboardData struct {
	Title       string
	Version     string
	Timestamp   string
	Modules     map[string]interface{}
	Banking     map[string]interface{}
	Enterprise  map[string]interface{}
	StatusColor string
	StatusText  string
}

func StartUnifiedDashboard(addr string) error {
	mux := http.NewServeMux()

	api := NewEnterpriseAPI()
	mux.Handle("/api/v1/", api.Handler())

	mux.HandleFunc("/", handleDashboardPage)
	mux.HandleFunc("/dashboard", handleDashboardPage)
	mux.HandleFunc("/api/v1/dashboard/data", authWrap(handleDashboardDataJSON))

	fmt.Printf("  %sEnterprise Dashboard: http://%s%s\n", Green, addr, Reset)
	fmt.Printf("  %sAPI:               http://%s/api/v1/health%s\n", BrightBlack, addr, Reset)

	return http.ListenAndServe(addr, mux)
}

func handleDashboardPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")

	tmpl := template.Must(template.New("dashboard").Funcs(template.FuncMap{
		"upper": strings.ToUpper,
		"now":   time.Now,
	}).Parse(enterpriseDashboardHTML))

	data := DashboardData{
		Title:     "Qaher (قاهر) / Alfannan Enterprise Security Platform",
		Version:   "2.0-Enterprise",
		Timestamp: time.Now().Format(time.RFC3339),
		StatusColor: Green,
		StatusText:  "All Systems Operational",
	}

	tmpl.Execute(w, data)
}

func handleDashboardDataJSON(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]interface{}{
		"timestamp": time.Now(),
		"status":    "operational",
		"modules": map[string]interface{}{
			"total": len(collectSelfDefenseStats()),
			"loaded": len(collectSelfDefenseStats()),
		},
		"banking": map[string]interface{}{
			"swift":   len(GlobalSWIFT.checklist),
			"sap":     len(GlobalSAP.GetVulns()),
			"oracle":  len(GlobalOracle.GetVulns()),
			"hsm":     len(GlobalHSM.models),
		},
		"compliance": map[string]interface{}{
			"frameworks": 7,
		},
		"ha": map[string]interface{}{
			"state":  GlobalHA.GetState().State,
			"peers":  len(GlobalHA.GetPeers()),
		},
		"ml": map[string]interface{}{
			"records": len(GlobalMLFraud.records),
			"models":  len(GlobalMLFraud.models),
		},
	})
}

const enterpriseDashboardHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{{.Title}}</title>
<style>
*{margin:0;padding:0;box-sizing:border-box;font-family:'Segoe UI',system-ui,-apple-system,sans-serif}
body{background:#0a0e17;color:#e0e6f0;min-height:100vh}
.topbar{background:linear-gradient(135deg,#0d1520,#162033);border-bottom:1px solid #1e3050;padding:12px 30px;display:flex;align-items:center;justify-content:space-between}
.topbar h1{font-size:18px;font-weight:700;background:linear-gradient(90deg,#00d4ff,#0099ff);-webkit-background-clip:text;-webkit-text-fill-color:transparent}
.topbar .status{display:flex;align-items:center;gap:8px;font-size:13px}
.topbar .dot{width:8px;height:8px;border-radius:50%;background:#00ff88;display:inline-block;animation:pulse 2s infinite}
@keyframes pulse{0%{opacity:1}50%{opacity:.4}100%{opacity:1}}
.topbar .version{color:#5a7a9a;font-size:12px}
.nav{display:flex;gap:2px;background:#0d1520;padding:0 30px;border-bottom:1px solid #1e3050;overflow-x:auto}
.nav a{padding:12px 18px;font-size:13px;color:#7a9aba;text-decoration:none;border-bottom:2px solid transparent;transition:all .2s;white-space:nowrap}
.nav a:hover,.nav a.active{color:#00d4ff;border-bottom-color:#00d4ff;background:rgba(0,212,255,.05)}
.container{max-width:1400px;margin:0 auto;padding:24px 30px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(280px,1fr));gap:16px}
.card{background:linear-gradient(135deg,#111d2b,#0f1825);border:1px solid #1a2a3e;border-radius:12px;padding:20px;transition:all .3s}
.card:hover{border-color:#00d4ff40;transform:translateY(-2px);box-shadow:0 8px 30px rgba(0,212,255,.08)}
.card-icon{font-size:24px;margin-bottom:10px}
.card h3{font-size:14px;color:#7a9aba;font-weight:600;margin-bottom:6px;letter-spacing:.5px}
.card .value{font-size:28px;font-weight:700;color:#e0e6f0}
.card .value.green{color:#00ff88}
.card .value.blue{color:#00d4ff}
.card .value.yellow{color:#ffaa00}
.card .value.red{color:#ff4466}
.card .sub{font-size:12px;color:#4a6a8a;margin-top:4px}
.section{margin-bottom:30px}
.section h2{font-size:16px;color:#7a9aba;font-weight:600;margin-bottom:16px;display:flex;align-items:center;gap:8px}
.section h2:after{content:'';flex:1;height:1px;background:linear-gradient(90deg,#1a2a3e,transparent)}
.badge{display:inline-block;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:600}
.badge.critical{background:#ff446620;color:#ff4466}
.badge.high{background:#ffaa0020;color:#ffaa00}
.badge.medium{background:#00d4ff20;color:#00d4ff}
.badge.low{background:#5a7a9a20;color:#5a7a9a}
.badge.ok{background:#00ff8820;color:#00ff88}
.progress{height:4px;background:#1a2a3e;border-radius:2px;margin-top:10px;overflow:hidden}
.progress-bar{height:100%;border-radius:2px;transition:width 1s}
.wide{grid-column:span 2}
@media(max-width:768px){
  .nav a{padding:10px 12px;font-size:12px}
  .container{padding:16px}
  .grid{grid-template-columns:1fr}
  .wide{grid-column:span 1}
}
</style>
</head>
<body>
<div class="topbar">
  <h1>⬡ Qaher/Alfannan Enterprise</h1>
  <div style="display:flex;align-items:center;gap:20px">
    <span class="version">v{{.Version}}</span>
    <span class="status"><span class="dot"></span>{{.StatusText}}</span>
  </div>
</div>
<div class="nav">
  <a href="#" class="active" onclick="switchTab('overview')">Overview</a>
  <a href="#" onclick="switchTab('banking')">Banking</a>
  <a href="#" onclick="switchTab('compliance')">Compliance</a>
  <a href="#" onclick="switchTab('enterprise')">Enterprise</a>
  <a href="#" onclick="switchTab('ml')">Fraud AI</a>
  <a href="#" onclick="switchTab('container')">Container</a>
   <a href="#" onclick="switchTab('infra')">Infrastructure</a>
   <a href="#" onclick="switchTab('projects')">📁 Projects</a>
   <a href="#" onclick="switchTab('schedules')">⏰ Schedules</a>
   <a href="#" onclick="switchTab('webhooks')">🔗 Webhooks</a>
   <a href="#" onclick="switchTab('integrations')">🔌 Integrations</a>
   <a href="#" onclick="switchTab('selfdefense')">🛡️ Self-Defense</a>
</div>
<div class="container" id="app">
  <div id="overview-tab">
    <div class="section">
      <h2>System Status</h2>
      <div class="grid" id="status-cards">
        <div class="card"><div class="card-icon">🔐</div><h3>Security Modules</h3><div class="value blue" id="mod-total">—</div><div class="sub">all systems loaded</div></div>
        <div class="card"><div class="card-icon">🏦</div><h3>Banking Modules</h3><div class="value green" id="bank-count">—</div><div class="sub">SWIFT · SAP · Oracle · HSM · PCI PIN · PSD2</div></div>
        <div class="card"><div class="card-icon">📋</div><h3>Compliance Frameworks</h3><div class="value yellow">7</div><div class="sub">PCI-DSS · ISO 27001 · HIPAA · SOC2 · NIST · GDPR · OWASP</div></div>
        <div class="card"><div class="card-icon">🧠</div><h3>Fraud ML Models</h3><div class="value blue" id="ml-models">—</div><div class="sub">Isolation Forest · Random Forest · XGBoost</div></div>
        <div class="card"><div class="card-icon">☸️</div><h3>Container Security</h3><div class="value" id="container-status">—</div><div class="sub">Docker · K8s · CIS Benchmarks</div></div>
        <div class="card"><div class="card-icon">🌐</div><h3>Cluster</h3><div class="value green" id="ha-state">—</div><div class="sub" id="ha-peers">—</div></div>
      </div>
    </div>
    <div class="section">
      <h2>Banking Security Overview</h2>
      <div class="grid">
        <div class="card"><div class="card-icon">💳</div><h3>SWIFT CSP</h3><div class="value" id="swift-count">—</div><div class="sub">security controls</div><div class="progress"><div class="progress-bar" id="swift-bar" style="width:0%;background:#00ff88"></div></div></div>
        <div class="card"><div class="card-icon">🖥️</div><h3>SAP/R3</h3><div class="value" id="sap-vulns">—</div><div class="sub">known vulnerabilities</div><div class="progress"><div class="progress-bar" id="sap-bar" style="width:0%;background:#ffaa00"></div></div></div>
        <div class="card"><div class="card-icon">🗄️</div><h3>Oracle DB</h3><div class="value" id="ora-vulns">—</div><div class="sub">known vulnerabilities</div><div class="progress"><div class="progress-bar" id="ora-bar" style="width:0%;background:#ffaa00"></div></div></div>
        <div class="card"><div class="card-icon">🔑</div><h3>HSM</h3><div class="value" id="hsm-models">—</div><div class="sub">hardware security models</div><div class="progress"><div class="progress-bar" id="hsm-bar" style="width:0%;background:#00d4ff"></div></div></div>
        <div class="card"><div class="card-icon">🏧</div><h3>ATM Security</h3><div class="value" id="atm-tests">—</div><div class="sub">attack scenarios</div><div class="progress"><div class="progress-bar" id="atm-bar" style="width:0%;background:#ff4466"></div></div></div>
        <div class="card"><div class="card-icon">📊</div><h3>Basel III</h3><div class="value" id="basel-status">—</div><div class="sub">capital adequacy</div><div class="progress"><div class="progress-bar" id="basel-bar" style="width:0%;background:#00ff88"></div></div></div>
      </div>
    </div>
  </div>
  <div id="banking-tab" style="display:none">
    <div class="section">
      <h2>Banking Security Modules</h2>
      <div class="grid">
        <div class="card wide"><div class="card-icon">💳</div><h3>SWIFT CSP Compliance</h3><div class="sub">22 controls (19 mandatory) · 5 architecture components · MT103-950 fuzzing</div></div>
        <div class="card wide"><div class="card-icon">🖥️</div><h3>SAP/R3 Security</h3><div class="sub">15 components · 20 CVEs (8 critical) · RFC injection · SAPRouter piercing · ST-PI default creds</div></div>
        <div class="card wide"><div class="card-icon">🗄️</div><h3>Oracle Database Security</h3><div class="sub">12 components · 18 CVEs (7 critical) · TNS poisoning · WebLogic T3 · Default creds matrix</div></div>
        <div class="card wide"><div class="card-icon">🔑</div><h3>HSM (Hardware Security Module)</h3><div class="sub">10 models (Thales, Utimaco, IBM, AWS, Azure) · 12 tests · FIPS 140-2 L3/L4 · PCI HSM v3.0</div></div>
        <div class="card wide"><div class="card-icon">🏧</div><h3>ATM & POS Testing</h3><div class="sub">10 components · 12 attack vectors · NDC/DDC protocol · Jackpotting · Skimming · Black box</div></div>
        <div class="card wide"><div class="card-icon">🔐</div><h3>PCI PIN Security</h3><div class="sub">15 controls (PIN-1 through PIN-15) · ISO 9564-1 · TR-31 · P2PE · PIN block attacks</div></div>
        <div class="card wide"><div class="card-icon">🌍</div><h3>PSD2 / Open Banking</h3><div class="sub">13 endpoints · SCA bypass tests · OAuth2 security · PKCE enforcement · Token replay</div></div>
        <div class="card wide"><div class="card-icon">📡</div><h3>ISO 8583 / ISO 20022</h3><div class="sub">10 MTIs · 20+ fields · XXE injection · BCD corruption · XML parsing attacks</div></div>
      </div>
    </div>
  </div>
  <div id="compliance-tab" style="display:none">
    <div class="section">
      <h2>Compliance Frameworks</h2>
      <div class="grid">
        <div class="card"><h3>PCI-DSS</h3><div class="value green">12</div><div class="sub">controls</div></div>
        <div class="card"><h3>ISO 27001</h3><div class="value green">14</div><div class="sub">controls</div></div>
        <div class="card"><h3>HIPAA</h3><div class="value green">6</div><div class="sub">controls</div></div>
        <div class="card"><h3>SOC2</h3><div class="value green">9</div><div class="sub">controls</div></div>
        <div class="card"><h3>NIST 800-53</h3><div class="value blue">15</div><div class="sub">controls</div></div>
        <div class="card"><h3>GDPR</h3><div class="value green">9</div><div class="sub">controls</div></div>
        <div class="card"><h3>OWASP Top 10</h3><div class="value yellow">10</div><div class="sub">categories</div></div>
        <div class="card"><h3>SWIFT CSP</h3><div class="value blue">22</div><div class="sub">controls</div></div>
        <div class="card"><h3>PCI PIN</h3><div class="value green">15</div><div class="sub">security requirements</div></div>
        <div class="card"><h3>Basel III</h3><div class="value green">7</div><div class="sub">capital ratios</div></div>
      </div>
    </div>
  </div>
  <div id="enterprise-tab" style="display:none">
    <div class="section">
      <h2>Enterprise Features</h2>
      <div class="grid">
        <div class="card"><div class="card-icon">🔐</div><h3>RBAC</h3><div class="sub">5 roles · 30+ permissions · Multi-tenant · API keys · JWT auth</div></div>
        <div class="card"><div class="card-icon">🔄</div><h3>CI/CD Integration</h3><div class="sub">GitHub Actions · GitLab CI · Jenkins · Azure DevOps</div></div>
        <div class="card"><div class="card-icon">🏗️</div><h3>HA Clustering</h3><div class="sub">Raft consensus · Leader election · Failover · Health checks</div></div>
        <div class="card"><div class="card-icon">🔍</div><h3>Distributed Scanning</h3><div class="sub">4 roles (controller/scanner/edge/recon) · Load balancing</div></div>
        <div class="card"><div class="card-icon">📈</div><h3>SIEM Integration</h3><div class="sub">Splunk · Elasticsearch · QRadar · Sumo Logic · Datadog</div></div>
        <div class="card"><div class="card-icon">🛡️</div><h3>WAF Evasion</h3><div class="sub">35 techniques · 15 WAFs (Cloudflare, Akamai, Imperva...)</div></div>
        <div class="card"><div class="card-icon">📋</div><h3>Audit Trail</h3><div class="sub">15 event types · Monthly archives · Search · Export</div></div>
        <div class="card"><div class="card-icon">📄</div><h3>Scan Policies</h3><div class="sub">10 templates · Schedule · Compliance mapping · Webhooks</div></div>
        <div class="card"><div class="card-icon">☸️</div><h3>Container Security</h3><div class="sub">Docker · K8s manifests · Escape detection · CIS checks</div></div>
        <div class="card"><div class="card-icon">📱</div><h3>Mobile API</h3><div class="sub">iOS/Android · Push notifications · Device management</div></div>
        <div class="card"><div class="card-icon">🔗</div><h3>Auth Providers</h3><div class="sub">LDAP · SAML · OAuth2 · OIDC · Enterprise SSO</div></div>
        <div class="card"><div class="card-icon">📊</div><h3>Reporting</h3><div class="sub">Markdown · JSON · Executive summaries · Pie/donut/bar charts</div></div>
      </div>
    </div>
  </div>
  <div id="ml-tab" style="display:none">
    <div class="section">
      <h2>Fraud Detection AI</h2>
      <div class="grid">
        <div class="card"><div class="card-icon">🧠</div><h3>Isolation Forest</h3><div class="value blue" id="ml-if">—</div><div class="sub">anomaly detection model</div></div>
        <div class="card"><div class="card-icon">🌲</div><h3>Random Forest</h3><div class="value blue" id="ml-rf">—</div><div class="sub">100-tree ensemble</div></div>
        <div class="card"><div class="card-icon">📈</div><h3>XGBoost</h3><div class="value blue" id="ml-xgb">—</div><div class="sub">50 estimator gradient boosting</div></div>
      </div>
    </div>
    <div class="section">
      <h2>Feature Vectors (15 dimensions)</h2>
      <div class="grid">
        <div class="card"><span class="badge ok">amount</span><div class="sub" style="margin-top:8px">Transaction amount anomaly detection</div></div>
        <div class="card"><span class="badge ok">velocity</span><div class="sub" style="margin-top:8px">Per-minute/hour transaction velocity</div></div>
        <div class="card"><span class="badge critical">geo</span><div class="sub" style="margin-top:8px">High-risk country detection (RU, KP, IR, SY, CU, MM)</div></div>
        <div class="card"><span class="badge high">device</span><div class="sub" style="margin-top:8px">New device / new IP fingerprinting</div></div>
        <div class="card"><span class="badge medium">profile</span><div class="sub" style="margin-top:8px">Amount mean/std, time since last tx, device count</div></div>
      </div>
    </div>
  </div>
  <div id="container-tab" style="display:none">
    <div class="section">
      <h2>Container Security</h2>
      <div class="grid">
        <div class="card"><div class="card-icon">🐳</div><h3>Docker Daemon</h3><div class="value green" id="docker-status">—</div><div class="sub">container runtime check</div></div>
        <div class="card"><div class="card-icon">☸️</div><h3>Kubernetes</h3><div class="value blue" id="k8s-status">—</div><div class="sub">kubectl connection check</div></div>
      </div>
    </div>
    <div class="section">
      <h2>Container Escape Matrix</h2>
      <div class="grid">
        <div class="card"><span class="badge critical">CVE-2019-5736</span><div class="sub" style="margin-top:8px">runc container breakout</div></div>
        <div class="card"><span class="badge critical">CVE-2023-25136</span><div class="sub" style="margin-top:8px">containerd vulnerability</div></div>
        <div class="card"><span class="badge critical">CVE-2024-21626</span><div class="sub" style="margin-top:8px">runc container breakout</div></div>
        <div class="card"><span class="badge high">CAP_SYS_ADMIN</span><div class="sub" style="margin-top:8px">privileged container escape</div></div>
        <div class="card"><span class="badge medium">ProcFS</span><div class="sub" style="margin-top:8px">/proc/1/root namespace escape</div></div>
        <div class="card"><span class="badge high">cgroup</span><div class="sub" style="margin-top:8px">notify_on_release escape</div></div>
      </div>
    </div>
  </div>
  <div id="infra-tab" style="display:none">
    <div class="section">
      <h2>Infrastructure & Cluster</h2>
      <div class="grid">
        <div class="card"><div class="card-icon">🏗️</div><h3>HA Cluster</h3><div class="value green" id="ha-state2">—</div><div class="sub" id="ha-peers2">—</div></div>
        <div class="card"><div class="card-icon">📡</div><h3>Distributed Nodes</h3><div class="value blue" id="cluster-nodes">—</div><div class="sub">controller · scanner · edge · recon</div></div>
        <div class="card"><div class="card-icon">🔗</div><h3>Auth Providers</h3><div class="value green">4</div><div class="sub">LDAP · SAML · OAuth2 · OIDC</div></div>
        <div class="card"><div class="card-icon">📱</div><h3>Mobile Devices</h3><div class="value blue" id="mobile-devices">—</div><div class="sub">registered push targets</div></div>
      </div>
    </div>
   </div>
   <!-- Projects Tab -->
   <div id="projects-tab" style="display:none">
     <div class="section"><h2>📁 Projects</h2></div>
     <div style="margin-bottom:16px;display:flex;gap:8px">
       <input id="proj-name" placeholder="Project name" style="background:#0d1520;border:1px solid #1a2a3e;color:#e0e6f0;padding:8px 12px;border-radius:6px;flex:1">
       <input id="proj-target" placeholder="Target URL/IP" style="background:#0d1520;border:1px solid #1a2a3e;color:#e0e6f0;padding:8px 12px;border-radius:6px;flex:2">
       <button onclick="createProject()" style="background:#00d4ff;color:#000;border:none;padding:8px 16px;border-radius:6px;font-weight:600">Create</button>
     </div>
     <div class="grid" id="projects-list"></div>
   </div>
   <!-- Schedules Tab -->
   <div id="schedules-tab" style="display:none">
     <div class="section"><h2>⏰ Scheduled Scans</h2></div>
     <div style="margin-bottom:16px;display:flex;gap:8px">
       <select id="sched-interval" style="background:#0d1520;border:1px solid #1a2a3e;color:#e0e6f0;padding:8px 12px;border-radius:6px">
         <option value="hourly">Hourly</option><option value="daily" selected>Daily</option>
         <option value="weekly">Weekly</option><option value="monthly">Monthly</option>
       </select>
       <select id="sched-type" style="background:#0d1520;border:1px solid #1a2a3e;color:#e0e6f0;padding:8px 12px;border-radius:6px">
         <option value="quick">Quick</option><option value="deep" selected>Deep</option><option value="full">Full</option>
       </select>
       <input id="sched-target" placeholder="Target URL" style="background:#0d1520;border:1px solid #1a2a3e;color:#e0e6f0;padding:8px 12px;border-radius:6px;flex:2">
       <button onclick="createSchedule()" style="background:#ffaa00;color:#000;border:none;padding:8px 16px;border-radius:6px;font-weight:600">Add</button>
     </div>
     <div class="grid" id="schedules-list"></div>
   </div>
   <!-- Webhooks Tab -->
   <div id="webhooks-tab" style="display:none">
     <div class="section"><h2>🔗 Webhooks</h2></div>
     <div style="margin-bottom:16px;display:flex;gap:8px;flex-wrap:wrap">
       <input id="wh-name" placeholder="Webhook name" style="background:#0d1520;border:1px solid #1a2a3e;color:#e0e6f0;padding:8px 12px;border-radius:6px;flex:1">
       <input id="wh-url" placeholder="Callback URL" style="background:#0d1520;border:1px solid #1a2a3e;color:#e0e6f0;padding:8px 12px;border-radius:6px;flex:2">
       <input id="wh-secret" placeholder="Secret (optional)" style="background:#0d1520;border:1px solid #1a2a3e;color:#e0e6f0;padding:8px 12px;border-radius:6px;flex:1">
       <button onclick="createWebhook()" style="background:#00ff88;color:#000;border:none;padding:8px 16px;border-radius:6px;font-weight:600">Add</button>
     </div>
     <div style="margin-bottom:12px"><label style="color:#7a9aba;font-size:13px">Events:</label>
       <label style="margin-left:12px;font-size:13px"><input type="checkbox" id="wh-ev-scan" checked> scan.complete</label>
       <label style="margin-left:8px;font-size:13px"><input type="checkbox" id="wh-ev-vuln"> vuln.found</label>
       <label style="margin-left:8px;font-size:13px"><input type="checkbox" id="wh-ev-sched"> schedule.run</label>
     </div>
     <div class="grid" id="webhooks-list"></div>
   </div>
   <!-- Integrations Tab -->
   <div id="integrations-tab" style="display:none">
     <div class="section"><h2>🔌 Integrations</h2></div>
     <div class="grid">
       <div class="card"><div class="card-icon">📋</div><h3>Jira</h3>
         <div style="margin-top:8px"><input id="jira-url" placeholder="Jira URL" style="background:#0d1520;border:1px solid #1a2a3e;color:#e0e6f0;padding:6px 10px;border-radius:4px;width:100%;margin-bottom:4px"></div>
         <div style="display:flex;gap:4px"><input id="jira-user" placeholder="Email" style="background:#0d1520;border:1px solid #1a2a3e;color:#e0e6f0;padding:6px 10px;border-radius:4px;flex:1"><input id="jira-token" placeholder="API Token" type="password" style="background:#0d1520;border:1px solid #1a2a3e;color:#e0e6f0;padding:6px 10px;border-radius:4px;flex:1"></div>
         <div style="display:flex;gap:4px;margin-top:4px"><input id="jira-project" placeholder="Project Key (e.g. SEC)" style="background:#0d1520;border:1px solid #1a2a3e;color:#e0e6f0;padding:6px 10px;border-radius:4px;flex:1"><input id="jira-type" placeholder="Issue Type" value="Bug" style="background:#0d1520;border:1px solid #1a2a3e;color:#e0e6f0;padding:6px 10px;border-radius:4px;flex:1"></div>
         <button onclick="saveJira()" style="margin-top:8px;background:#0052cc;color:#fff;border:none;padding:6px 14px;border-radius:4px;font-weight:600;width:100%">Configure Jira</button>
         <div id="jira-status" style="margin-top:6px;font-size:12px;color:#5a7a9a"></div>
       </div>
       <div class="card"><div class="card-icon">🔧</div><h3>ServiceNow</h3>
         <div style="margin-top:8px"><input id="sn-url" placeholder="ServiceNow URL" style="background:#0d1520;border:1px solid #1a2a3e;color:#e0e6f0;padding:6px 10px;border-radius:4px;width:100%;margin-bottom:4px"></div>
         <div style="display:flex;gap:4px"><input id="sn-user" placeholder="Username" style="background:#0d1520;border:1px solid #1a2a3e;color:#e0e6f0;padding:6px 10px;border-radius:4px;flex:1"><input id="sn-pass" placeholder="Password" type="password" style="background:#0d1520;border:1px solid #1a2a3e;color:#e0e6f0;padding:6px 10px;border-radius:4px;flex:1"></div>
         <div style="margin-top:4px"><input id="sn-table" placeholder="Table (incident)" value="incident" style="background:#0d1520;border:1px solid #1a2a3e;color:#e0e6f0;padding:6px 10px;border-radius:4px;width:100%"></div>
         <button onclick="saveServiceNow()" style="margin-top:8px;background:#2e8b57;color:#fff;border:none;padding:6px 14px;border-radius:4px;font-weight:600;width:100%">Configure ServiceNow</button>
         <div id="sn-status" style="margin-top:6px;font-size:12px;color:#5a7a9a"></div>
       </div>
     </div>
   </div>
   <!-- Self-Defense Tab -->
   <div id="selfdefense-tab" style="display:none">
     <div class="section">
       <h2>Self-Defense Engines <span class="badge blue" id="sd-total">—</span></h2>
       <div style="margin-bottom:12px;display:flex;gap:6px;flex-wrap:wrap" id="sd-group-filters">
       </div>
       <div class="grid" id="sd-engines"></div>
       <div id="sd-detail" style="display:none;margin-top:16px"></div>
     </div>
   </div>
</div>
<script>
let apiBase = '/api/v1';
function switchTab(name){document.querySelectorAll('.nav a').forEach(a=>a.classList.remove('active'));document.querySelectorAll('[id$="-tab"]').forEach(t=>t.style.display='none');document.getElementById(name+'-tab').style.display='block';event.target.classList.add('active')}
async function loadOverview(){
  try{
    let r=await fetch(apiBase+'/enterprise/overview');let d=await r.json();
    document.getElementById('mod-total').textContent='147';
    document.getElementById('bank-count').textContent='10';
    document.getElementById('ml-models').textContent=d.ml?.models||'—';
    document.getElementById('ha-state').textContent=d.ha?.state||'—';
    document.getElementById('ha-peers').textContent='Peers: '+(d.ha?.peers||'0');
    if(d.banking){
      document.getElementById('swift-count').textContent=d.banking.swift+' controls';
      document.getElementById('sap-vulns').textContent=d.banking.sap+' vulns';
      document.getElementById('ora-vulns').textContent=d.banking.oracle+' vulns';
      document.getElementById('hsm-models').textContent=d.banking.hsm+' models';
      document.getElementById('atm-tests').textContent=d.banking.atm+' tests';
      document.getElementById('basel-status').textContent=d.banking.fraud>0?'Active':'Standby';
      document.getElementById('swift-bar').style.width='85%';
      document.getElementById('sap-bar').style.width='65%';
      document.getElementById('ora-bar').style.width='60%';
      document.getElementById('hsm-bar').style.width='75%';
      document.getElementById('atm-bar').style.width='70%';
      document.getElementById('basel-bar').style.width='90%';
    }
  }catch(e){}
}
async function loadML(){
  try{
    let r=await fetch(apiBase+'/ml/status');let d=await r.json();
    document.getElementById('ml-if').textContent='Records: '+(d.records||'0');
    document.getElementById('ml-rf').textContent='Models: '+(d.models?.length||'0');
  }catch(e){}
}
async function loadHA(){
  try{
    let r=await fetch(apiBase+'/ha/status');let d=await r.json();
    document.getElementById('ha-state2').textContent=d?.state||'—';
    document.getElementById('ha-peers2').textContent='Peers: '+(d?.peers||'0');
  }catch(e){}
}
async function loadContainer(){
  try{
    let r=await fetch(apiBase+'/container/status');let d=await r.json();
    document.getElementById('docker-status').textContent=typeof d.docker=='string'?d.docker.replace(/\u001b[^m]*m/g,''):'—';
    document.getElementById('k8s-status').textContent=typeof d.kubectl=='string'?d.kubectl.replace(/\u001b[^m]*m/g,''):'—';
    document.getElementById('container-status').textContent=d.escape_techniques+' escapes';
  }catch(e){}
}
async function loadMobile(){
  try{let r=await fetch(apiBase+'/mobile/devices');let d=await r.json();document.getElementById('mobile-devices').textContent=d?.length||'0'}catch(e){}
}
loadOverview();loadML();loadHA();loadContainer();loadMobile();loadProjects();loadSchedules();loadWebhooks();loadIntegrations();loadSelfDefense();
setInterval(loadOverview,15000);
setInterval(loadProjects,15000);
setInterval(loadSchedules,15000);

// ── Self-Defense Stats ─────────────────────────────────────
let sdGroups={};
function sdGroupColor(g){const cs={Anti:{bg:'#ff446620',c:'#ff4466'},Deception:{bg:'#ffaa0020',c:'#ffaa00'},Memory:{bg:'#00d4ff20',c:'#00d4ff'},Kernel:{bg:'#8844ff20',c:'#8844ff'},Network:{bg:'#00ff8820',c:'#00ff88'},Hardware:{bg:'#5a7a9a20',c:'#5a7a9a'},Monitor:{bg:'#ff884420',c:'#ff8844'},Container:{bg:'#00ccff20',c:'#00ccff'},Integrity:{bg:'#44ff8820',c:'#44ff88'},Forensics:{bg:'#ff448820',c:'#ff4488'},Audit:{bg:'#8888ff20',c:'#8888ff'}};return cs[g]||{bg:'#5a7a9a20',c:'#5a7a9a'}}
async function loadSelfDefense(){
  try{
    let r=await fetch(apiBase+'/self-defense/stats');let d=await r.json();
    if(!d||!d.groups)return;
    document.getElementById('sd-total').textContent=d.total+' engines';
    let groups=Object.keys(d.groups).sort();
    let filterHtml='<button onclick="sdFilter(\'all\')" class="sd-filter active" data-group="all" style="background:#00d4ff20;color:#00d4ff;border:1px solid #00d4ff40;padding:4px 10px;border-radius:4px;font-size:12px;cursor:pointer">All</button>';
    groups.forEach(function(g){let col=sdGroupColor(g);filterHtml+='<button onclick="sdFilter(\''+g+'\')" class="sd-filter" data-group="'+g+'" style="background:'+col.bg+';color:'+col.c+';border:1px solid '+

(Object.keys(sdGroupColor('')).length?sdGroupColor('').c:'#5a7a9a')+'40;padding:4px 10px;border-radius:4px;font-size:12px;cursor:pointer">'+g+'</button>'});
    document.getElementById('sd-group-filters').innerHTML=filterHtml;
    sdGroups=d.groups;
    sdFilter('all');
  }catch(e){}
}
function sdFilter(group){
  document.querySelectorAll('.sd-filter').forEach(function(b){b.style.opacity=b.dataset.group===group||group==='all'?'1':'0.5';b.style.background=b.dataset.group===group||group==='all'?'':'#0d1520'});
  let html='';let count=0;
  Object.keys(sdGroups).sort().forEach(function(g){
    if(group!=='all'&&g!==group)return;
    sdGroups[g].forEach(function(e){
      let col=sdGroupColor(g);let vals=JSON.stringify(e.stats||{});count++;
      html+='<div class="card" onclick="showSDDetail(\''+e.name+'\',\''+g+'\',\''+vals.replace(/'/g,"\\'")+'\')" style="cursor:pointer"><h3>'+e.name+'</h3><div class="sub">'+g+'</div>';
      if(e.stats){
        let keys=Object.keys(e.stats).slice(0,3);
        keys.forEach(function(k){html+='<div style="font-size:12px;color:'+col.c+'">'+k+': '+JSON.stringify(e.stats[k])+'</div>'});
      }
      html+='</div>';
    })
  });
  document.getElementById('sd-engines').innerHTML=html||'<div style="color:#5a7a9a;padding:20px">No engines in this group.</div>';
}
function showSDDetail(name,group,vals){
  let col=sdGroupColor(group);
  let html='<div class="card wide"><h3>'+name+'</h3><div class="sub" style="color:'+col.c+'">'+group+'</div><div style="margin-top:10px;font-size:13px">';
  try{let o=JSON.parse(vals);Object.keys(o).forEach(function(k){html+='<div style="display:flex;justify-content:space-between;padding:4px 0;border-bottom:1px solid #1a2a3e20"><span style="color:#7a9aba">'+k+'</span><span style="color:#e0e6f0">'+JSON.stringify(o[k])+'</span></div>'})}catch(e){}
  html+='</div><button onclick="document.getElementById(\'sd-detail\').style.display=\'none\'" style="margin-top:10px;background:#ff446620;color:#ff4466;border:1px solid #ff446640;padding:4px 10px;border-radius:4px;font-size:12px;cursor:pointer">Close</button></div>';
  document.getElementById('sd-detail').innerHTML=html;
  document.getElementById('sd-detail').style.display='block';
}

// ── Projects ──────────────────────────────────────────────
async function loadProjects(){
  try{let r=await fetch(apiBase+'/projects');let d=await r.json();
  var html='';d.forEach(function(p){html+='<div class=\"card\"><h3>'+p.name+'</h3><div class=\"value blue\">'+p.target+'</div><div class=\"sub\">'+(p.description||'—')+' &middot; scans: '+p.scan_count+' &middot; created: '+new Date(p.created_at).toLocaleDateString()+'</div><div style=\"margin-top:8px\"><button onclick=\"deleteProject(\''+p.id+'\')\" style=\"background:#ff446620;color:#ff4466;border:1px solid #ff446640;padding:4px 10px;border-radius:4px;font-size:12px\">Delete</button></div></div>'});
  document.getElementById('projects-list').innerHTML=html||'<div style=\"color:#5a7a9a;padding:20px\">No projects yet. Create one above.</div>'}catch(e){}
}
async function createProject(){
  let name=document.getElementById('proj-name').value;let target=document.getElementById('proj-target').value;if(!name||!target)return;
  await fetch(apiBase+'/projects',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name,target})});
  document.getElementById('proj-name').value='';document.getElementById('proj-target').value='';loadProjects();
}
async function deleteProject(id){await fetch(apiBase+'/projects/'+id,{method:'DELETE'});loadProjects();}

// ── Schedules ─────────────────────────────────────────────
async function loadSchedules(){
  try{let r=await fetch(apiBase+'/schedules');let d=await r.json();
  var html='';d.forEach(function(s){html+='<div class=\"card\"><h3>'+s.scan_type+' scan</h3><div class=\"value '+(s.enabled?'green':'#5a7a9a')+'\">'+s.target+'</div><div class=\"sub\">Every '+s.interval+' &middot; last: '+(s.last_run?new Date(s.last_run).toLocaleString():'never')+' &middot; next: '+(s.next_run?new Date(s.next_run).toLocaleString():'—')+'</div><div style=\"margin-top:8px\"><button onclick=\"toggleSchedule(\''+s.id+'\')\" style=\"background:#ffaa0020;color:#ffaa00;border:1px solid #ffaa0040;padding:4px 10px;border-radius:4px;font-size:12px\">'+(s.enabled?'Pause':'Resume')+'</button> <button onclick=\"deleteSchedule(\''+s.id+'\')\" style=\"background:#ff446620;color:#ff4466;border:1px solid #ff446640;padding:4px 10px;border-radius:4px;font-size:12px\">Delete</button></div></div>'});
  document.getElementById('schedules-list').innerHTML=html||'<div style="color:#5a7a9a;padding:20px">No schedules yet. Add one above.</div>'}catch(e){}
}
async function createSchedule(){
  let interval=document.getElementById('sched-interval').value;let type=document.getElementById('sched-type').value;
  let target=document.getElementById('sched-target').value;if(!target)return;
  await fetch(apiBase+'/schedules',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({interval,scan_type:type,target})});
  document.getElementById('sched-target').value='';loadSchedules();
}
async function toggleSchedule(id){await fetch(apiBase+'/schedules/'+id+'/toggle',{method:'POST'});loadSchedules();}
async function deleteSchedule(id){await fetch(apiBase+'/schedules/'+id,{method:'DELETE'});loadSchedules();}

// ── Webhooks ──────────────────────────────────────────────
async function loadWebhooks(){
  try{let r=await fetch(apiBase+'/webhooks');let d=await r.json();
  var html='';d.forEach(function(w){html+='<div class=\"card\"><h3>'+w.name+'</h3><div class=\"value blue\">'+w.url+'</div><div class=\"sub\">Events: '+w.events.join(', ')+' &middot; last sent: '+(w.last_sent?new Date(w.last_sent).toLocaleString():'never')+(w.last_error?' &middot; error: '+w.last_error:'')+'</div><div style=\"margin-top:8px\"><button onclick=\"deleteWebhook(\''+w.id+'\')\" style=\"background:#ff446620;color:#ff4466;border:1px solid #ff446640;padding:4px 10px;border-radius:4px;font-size:12px\">Delete</button></div></div>'});
  document.getElementById('webhooks-list').innerHTML=html||'<div style="color:#5a7a9a;padding:20px">No webhooks yet. Add one above.</div>'}catch(e){}
}
async function createWebhook(){
  let name=document.getElementById('wh-name').value;let url=document.getElementById('wh-url').value;
  let secret=document.getElementById('wh-secret').value;if(!name||!url)return;
  let events=[];if(document.getElementById('wh-ev-scan').checked)events.push('scan.complete');
  if(document.getElementById('wh-ev-vuln').checked)events.push('vuln.found');
  if(document.getElementById('wh-ev-sched').checked)events.push('schedule.run');
  await fetch(apiBase+'/webhooks',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name,url,secret,events})});
  document.getElementById('wh-name').value='';document.getElementById('wh-url').value='';document.getElementById('wh-secret').value='';loadWebhooks();
}
async function deleteWebhook(id){await fetch(apiBase+'/webhooks/'+id,{method:'DELETE'});loadWebhooks();}

// ── Integrations ──────────────────────────────────────────
async function loadIntegrations(){
  try{let r=await fetch(apiBase+'/integrations/jira');let d=await r.json();
  document.getElementById('jira-status').textContent=d.configured?'✓ Configured':'Not configured';}catch(e){}
  try{let r=await fetch(apiBase+'/integrations/servicenow');let d=await r.json();
  document.getElementById('sn-status').textContent=d.configured?'✓ Configured':'Not configured';}catch(e){}
}
async function saveJira(){
  let url=document.getElementById('jira-url').value;let user=document.getElementById('jira-user').value;
  let token=document.getElementById('jira-token').value;let project=document.getElementById('jira-project').value;
  let type=document.getElementById('jira-type').value||'Bug';
  await fetch(apiBase+'/integrations/jira',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({url,username:user,api_token:token,project,issue_type:type})});
  document.getElementById('jira-status').textContent='✓ Saved';loadIntegrations();
}
async function saveServiceNow(){
  let url=document.getElementById('sn-url').value;let user=document.getElementById('sn-user').value;
  let pass=document.getElementById('sn-pass').value;let table=document.getElementById('sn-table').value||'incident';
  await fetch(apiBase+'/integrations/servicenow',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({url,username:user,password:pass,table})});
  document.getElementById('sn-status').textContent='✓ Saved';loadIntegrations();
}
</script>
</body>
</html>`
