package core

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"alfannan/database"

	_ "github.com/mattn/go-sqlite3"

	"golang.org/x/net/websocket"
)

var (
	WebUIScanFn func(target string, opts json.RawMessage, logFn func(string)) (int, string, interface{})
)

const dashboardHTML = `<!DOCTYPE html>
<html lang="{{.Lang}}">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{if eq .Lang "ar"}}قاهر - إطار الفنان الأمني{{else}}QAHR (قاهر) - Alfannan Security Framework{{end}}</title>
<link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.1/css/all.min.css">
<style>
*{margin:0;padding:0;box-sizing:border-box;}
body{font-family:system-ui,-apple-system,'Segoe UI',sans-serif;background:#0a0a1a;color:#e2e8f0;min-height:100vh;overflow-x:hidden;}
::-webkit-scrollbar{width:6px;}
::-webkit-scrollbar-track{background:#0a0a1a;}
::-webkit-scrollbar-thumb{background:#d4af37;border-radius:3px;}
.top-bar{background:linear-gradient(135deg,#0d0d2b,#1a1a3e);border-bottom:2px solid #d4af37;padding:.75rem 2rem;display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:.5rem;}
.top-bar .logo{font-size:1.5rem;font-weight:900;color:#d4af37;letter-spacing:3px;text-shadow:0 0 20px rgba(212,175,55,.3);}
.top-bar .logo i{color:#d4af37;margin-right:8px;}
.top-bar .info{display:flex;align-items:center;gap:1.5rem;flex-wrap:wrap;font-size:.8rem;}
.top-bar .info span{color:#94a3b8;}
.top-bar .info span i{color:#d4af37;width:16px;margin-right:4px;}
.top-bar .info .badge-online{display:inline-flex;align-items:center;gap:6px;background:rgba(34,197,94,.15);color:#22c55e;padding:4px 12px;border-radius:20px;font-size:.75rem;font-weight:600;border:1px solid rgba(34,197,94,.3);}
.top-bar .info .badge-online .pulse{width:8px;height:8px;background:#22c55e;border-radius:50%;animation:pulse 1.5s infinite;}
@keyframes pulse{0%{opacity:1;box-shadow:0 0 0 0 rgba(34,197,94,.7);}50%{opacity:.7;box-shadow:0 0 0 6px rgba(34,197,94,0);}100%{opacity:1;box-shadow:0 0 0 0 rgba(34,197,94,0);}}
nav{background:#11112a;border-bottom:1px solid #1e1e3e;display:flex;overflow-x:auto;padding:0 2rem;}
nav a{color:#64748b;text-decoration:none;padding:.85rem 1.5rem;font-size:.85rem;font-weight:500;border-bottom:2px solid transparent;transition:all .2s;white-space:nowrap;display:flex;align-items:center;gap:8px;}
nav a i{font-size:.9rem;}
nav a:hover{color:#d4af37;background:rgba(212,175,55,.05);}
nav a.active{color:#d4af37;border-bottom-color:#d4af37;background:rgba(212,175,55,.08);}
.container{max-width:1400px;margin:0 auto;padding:1.5rem 2rem;}
.hero{background:linear-gradient(135deg,#1a1a3e,#0d0d2b);border-radius:16px;padding:2rem;margin-bottom:2rem;border:1px solid #2a2a4a;position:relative;overflow:hidden;}
.hero::before{content:'';position:absolute;top:-50%;left:-50%;width:200%;height:200%;background:radial-gradient(circle,rgba(212,175,55,.03) 0%,transparent 60%);pointer-events:none;}
.hero h1{font-size:1.5rem;color:#d4af37;margin-bottom:.5rem;display:flex;align-items:center;gap:10px;}
.hero p{color:#94a3b8;font-size:.9rem;margin-bottom:1.5rem;}
.scan-form{display:flex;flex-wrap:wrap;gap:12px;align-items:flex-end;}
.scan-form .input-group{flex:1;min-width:250px;position:relative;}
.scan-form .input-group i{position:absolute;left:14px;top:50%;transform:translateY(-50%);color:#64748b;font-size:.9rem;}
.scan-form input[type="text"]{width:100%;background:#0a0a1a;border:1px solid #2a2a4a;border-radius:10px;padding:14px 14px 14px 42px;color:#e2e8f0;font-size:.95rem;outline:none;transition:border .2s;}
.scan-form input[type="text"]:focus{border-color:#d4af37;box-shadow:0 0 0 3px rgba(212,175,55,.15);}
.scan-form input[type="text"]::placeholder{color:#475569;}
.options-grid{display:flex;flex-wrap:wrap;gap:8px;margin-top:1rem;width:100%;}
.opt-btn{display:inline-flex;align-items:center;gap:6px;background:#1e1e3a;border:1px solid #2a2a4a;border-radius:8px;padding:8px 14px;color:#94a3b8;font-size:.8rem;cursor:pointer;transition:all .2s;user-select:none;}
.opt-btn:hover{border-color:#d4af37;color:#d4af37;background:rgba(212,175,55,.08);}
.opt-btn.active{background:rgba(212,175,55,.12);border-color:#d4af37;color:#d4af37;}
.opt-btn input[type="checkbox"]{display:none;}
.opt-btn i{font-size:.8rem;}
.btn-primary{background:linear-gradient(135deg,#d4af37,#b8962e);color:#0a0a1a;border:none;border-radius:10px;padding:14px 32px;font-size:.95rem;font-weight:700;cursor:pointer;transition:all .2s;display:inline-flex;align-items:center;gap:8px;white-space:nowrap;}
.btn-primary:hover{transform:translateY(-1px);box-shadow:0 8px 25px rgba(212,175,55,.3);}
.btn-primary:disabled{opacity:.5;cursor:not-allowed;transform:none;box-shadow:none;}
.btn-primary i{font-size:1rem;}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:1rem;margin-bottom:2rem;}
.card{background:#11112a;border-radius:12px;padding:1.25rem;border:1px solid #1e1e3e;transition:all .2s;}
.card:hover{border-color:#d4af37;transform:translateY(-2px);box-shadow:0 8px 30px rgba(212,175,55,.08);}
.card .card-icon{width:40px;height:40px;border-radius:10px;display:flex;align-items:center;justify-content:center;font-size:1.2rem;margin-bottom:.75rem;}
.card .card-icon.gold{background:rgba(212,175,55,.15);color:#d4af37;}
.card .card-icon.green{background:rgba(34,197,94,.15);color:#22c55e;}
.card .card-icon.blue{background:rgba(96,165,250,.15);color:#60a5fa;}
.card .card-icon.red{background:rgba(239,68,68,.15);color:#ef4444;}
.card .card-label{color:#64748b;font-size:.75rem;text-transform:uppercase;letter-spacing:1px;margin-bottom:4px;}
.card .card-value{font-size:1.6rem;font-weight:700;}
.card .card-value.gold{color:#d4af37;}
.card .card-value.green{color:#22c55e;}
.card .card-value.blue{color:#60a5fa;}
.card .card-value.red{color:#ef4444;}
.tab-content{display:none;}
.tab-content.active{display:block;animation:fadeIn .3s ease-out;}
@keyframes fadeIn{from{opacity:0;transform:translateY(10px);}to{opacity:1;transform:translateY(0);}}
.section{background:#11112a;border-radius:12px;border:1px solid #1e1e3e;margin-bottom:1.5rem;overflow:hidden;}
.section h2{background:#1a1a3e;padding:1rem 1.5rem;font-size:1rem;color:#d4af37;display:flex;align-items:center;gap:10px;border-bottom:1px solid #2a2a4a;}
.section h2 i{font-size:1rem;}
.section .body{padding:1.5rem;}
table{width:100%;border-collapse:collapse;}
th,td{text-align:left;padding:.6rem .8rem;border-bottom:1px solid #1e1e3e;font-size:.85rem;}
th{color:#64748b;font-size:.7rem;text-transform:uppercase;letter-spacing:1px;font-weight:600;}
td{color:#e2e8f0;}
tr:hover td{background:rgba(212,175,55,.04);}
.badge{display:inline-block;padding:2px 10px;border-radius:20px;font-size:.7rem;font-weight:600;letter-spacing:.5px;}
.badge.critical{background:rgba(239,68,68,.2);color:#ef4444;}
.badge.high{background:rgba(249,115,22,.2);color:#f97316;}
.badge.medium{background:rgba(234,179,8,.2);color:#eab308;}
.badge.low{background:rgba(34,197,94,.2);color:#22c55e;}
.badge.info{background:rgba(100,116,139,.2);color:#94a3b8;}
.badge.running{background:rgba(96,165,250,.2);color:#60a5fa;animation:pulse 1.5s infinite;}
.badge.done{background:rgba(34,197,94,.2);color:#22c55e;}
.status-bar{display:flex;align-items:center;gap:12px;padding:1rem 1.5rem;background:#0a0a1a;border-radius:8px;margin-bottom:1rem;}
.status-bar .spinner{width:20px;height:20px;border:2px solid #2a2a4a;border-top-color:#d4af37;border-radius:50%;animation:spin .8s linear infinite;}
@keyframes spin{to{transform:rotate(360deg);}}
.status-bar .status-text{color:#d4af37;font-weight:600;font-size:.9rem;}
.status-bar .status-detail{color:#64748b;font-size:.8rem;margin-left:auto;}
.progress-track{display:flex;gap:4px;width:100%;margin:.5rem 0;}
.progress-step{flex:1;height:4px;border-radius:2px;background:#2a2a4a;transition:background .3s;}
.progress-step.active{background:#d4af37;}
.progress-step.done{background:#22c55e;}
.progress-step.error{background:#ef4444;}
.quick-actions{display:flex;flex-wrap:wrap;gap:8px;margin-top:1rem;}
.quick-actions .qa-btn{background:#1e1e3a;border:1px solid #2a2a4a;border-radius:8px;padding:10px 16px;color:#e2e8f0;font-size:.8rem;cursor:pointer;transition:all .2s;display:flex;align-items:center;gap:8px;}
.quick-actions .qa-btn:hover{background:rgba(212,175,55,.1);border-color:#d4af37;color:#d4af37;transform:translateY(-1px);}
.quick-actions .qa-btn i{font-size:.9rem;}
.footer{text-align:center;padding:2rem;color:#475569;font-size:.8rem;border-top:1px solid #1e1e3e;margin-top:2rem;}
.footer span{color:#d4af37;}
@media(max-width:768px){
.top-bar{padding:.5rem 1rem;flex-direction:column;align-items:flex-start;}
.top-bar .info{width:100%;justify-content:flex-start;font-size:.75rem;}
.top-bar .info span{white-space:nowrap;}
nav{padding:0 1rem;gap:0;}
nav a{padding:.6rem 1rem;font-size:.8rem;}
.container{padding:1rem;}
.hero{padding:1.25rem;}
.hero h1{font-size:1.2rem;}
.scan-form .input-group{min-width:100%;}
.btn-primary{width:100%;justify-content:center;}
.options-grid{gap:6px;}
.opt-btn{font-size:.75rem;padding:6px 10px;}
.cards{grid-template-columns:1fr 1fr;}
}
@media(max-width:480px){
.cards{grid-template-columns:1fr;}
table{font-size:.75rem;}
th,td{padding:.4rem .5rem;}
}
.clock{font-family:monospace;font-size:1.1rem;color:#d4af37;letter-spacing:1px;}
.toast{position:fixed;bottom:20px;right:20px;background:#1a1a3e;border:1px solid #d4af37;border-radius:10px;padding:1rem 1.5rem;color:#e2e8f0;font-size:.85rem;z-index:9999;display:none;animation:slideIn .3s ease-out;box-shadow:0 10px 40px rgba(0,0,0,.5);}
@keyframes slideIn{from{transform:translateX(100%);opacity:0;}to{transform:translateX(0);opacity:1;}}
.toast.show{display:block;}
.toast i{margin-right:8px;color:#d4af37;}
</style>
</head>
<body>
<div class="top-bar">
<div class="logo"><i class="fas fa-shield-halved"></i>ALFANNAN</div>
<div class="info">
<span><i class="fas fa-tag"></i>v{{.Version}}</span>
{{if .ProfileLoaded}}
<span onclick="openProfile()" style="display:flex;align-items:center;gap:6px;cursor:pointer" title="{{if eq .Lang "ar"}}اضغط لتعديل الملف الشخصي{{else}}Click to edit profile{{end}}">{{.AvatarHTML}} <strong style="color:#d4af37">{{.UserName}}</strong></span>
<span onclick="openProfile()" style="cursor:pointer"><i class="fas fa-graduation-cap"></i><span class="skill-badge" style="padding:2px 8px;border-radius:10px;font-size:.7rem;font-weight:600;background:rgba(212,175,55,.15);color:#d4af37">{{.SkillLabel}}</span></span>
{{else}}
<span><i class="fas fa-user"></i>{{.Author}}</span>
{{end}}
<span><i class="fas fa-phone"></i>{{.Phone}}</span>
<span><i class="fas fa-flask"></i>{{.Team}}</span>
<span class="badge-online"><span class="pulse"></span><span data-i18n="badgeOnline">Web UI Active</span></span>
<button onclick="toggleLang()" style="background:#1e1e3a;border:1px solid #d4af37;border-radius:6px;padding:4px 12px;color:#d4af37;cursor:pointer;font-size:.75rem"><i class="fas fa-language"></i> <span id="langBtn">{{if eq .Lang "ar"}}English{{else}}العربية{{end}}</span></button>
</div>
</div>
<nav>
<a href="#" class="active" data-tab="dashboard"><i class="fas fa-gauge-high"></i> <span data-i18n="navDashboard">Dashboard</span></a>
<a href="#" data-tab="wizard"><i class="fas fa-wand-magic-sparkles"></i> <span data-i18n="navWizard">{{if eq .Lang "ar""> معالج سهل{{else}}Easy Wizard{{end}}</span></a>
<a href="#" data-tab="scanner"><i class="fas fa-radar"></i> <span data-i18n="navScanner">Scanner</span></a>
<a href="#" data-tab="exploit"><i class="fas fa-bug"></i> <span data-i18n="navExploit">Exploit</span></a>
<a href="#" data-tab="vulns"><i class="fas fa-bug-slash"></i> <span data-i18n="navVulns">{{if eq .Lang "ar"}}الثغرات{{else}}Vulns{{end}}</span></a>
<a href="#" data-tab="reports"><i class="fas fa-file-lines"></i> <span data-i18n="navReports">Reports</span></a>
<a href="#" data-tab="help"><i class="fas fa-circle-question"></i> <span data-i18n="navHelp">Help</span></a>
<a href="/terminal"><i class="fas fa-terminal"></i> <span data-i18n="navTerminal">Terminal</span></a>
</nav>
<div class="container">
<div id="tab-wizard" class="tab-content">
<div class="section">
<h2><i class="fas fa-wand-magic-sparkles"></i> <span data-i18n="wizardTitle">{{if eq .Lang "ar"}}المعالج السهل - فحص موقع في ٣ خطوات{{else}}Easy Wizard - Scan a Site in 3 Steps{{end}}</span></h2>
<div class="body">
<div style="display:flex;flex-wrap:wrap;gap:2rem;justify-content:center;margin:1.5rem 0">
<div style="flex:1;min-width:200px;background:#1e1e3a;border-radius:12px;padding:1.5rem;text-align:center;border:1px solid #2a2a4a">
<div style="font-size:2rem;color:#d4af37;margin-bottom:.5rem"><i class="fas fa-globe"></i></div>
<h3 style="color:#e2e8f0;margin-bottom:.5rem" data-i18n="wizardStep1">{{if eq .Lang "ar"}}الخطوة 1: أدخل الرابط{{else}}Step 1: Enter URL{{end}}</h3>
<p style="color:#94a3b8;font-size:.85rem" data-i18n="wizardStep1Desc">{{if eq .Lang "ar"}}اكتب عنوان الموقع الذي تريد فحصه{{else}}Type the website URL you want to test{{end}}</p>
</div>
<div style="flex:1;min-width:200px;background:#1e1e3a;border-radius:12px;padding:1.5rem;text-align:center;border:1px solid #2a2a4a">
<div style="font-size:2rem;color:#d4af37;margin-bottom:.5rem"><i class="fas fa-sliders"></i></div>
<h3 style="color:#e2e8f0;margin-bottom:.5rem" data-i18n="wizardStep2">{{if eq .Lang "ar"}}الخطوة 2: اختر نوع الفحص{{else}}Step 2: Choose Scan Type{{end}}</h3>
<p style="color:#94a3b8;font-size:.85rem" data-i18n="wizardStep2Desc">{{if eq .Lang "ar"}}اختر فحص سريع أو فحص عميق حسب احتياجك{{else}}Choose quick or deep scan based on your need{{end}}</p>
</div>
<div style="flex:1;min-width:200px;background:#1e1e3a;border-radius:12px;padding:1.5rem;text-align:center;border:1px solid #2a2a4a">
<div style="font-size:2rem;color:#d4af37;margin-bottom:.5rem"><i class="fas fa-file-shield"></i></div>
<h3 style="color:#e2e8f0;margin-bottom:.5rem" data-i18n="wizardStep3">{{if eq .Lang "ar"}}الخطوة 3: شاهد النتائج{{else}}Step 3: View Results{{end}}</h3>
<p style="color:#94a3b8;font-size:.85rem" data-i18n="wizardStep3Desc">{{if eq .Lang "ar"}}ستظهر الثغرات والحلول المقترحة بلغة بسيطة{{else}}Vulnerabilities and solutions appear in simple language{{end}}</p>
</div>
</div>
<div style="text-align:center;margin:1rem 0">
<input type="text" id="wizardTarget" placeholder="{{if eq .Lang "ar"}}https://example.com{{else}}https://example.com{{end}}" style="width:60%;max-width:400px;background:#0a0a1a;border:1px solid #2a2a4a;border-radius:10px;padding:14px;color:#e2e8f0;font-size:.95rem;outline:none;margin-bottom:1rem">
<div style="display:flex;gap:12px;justify-content:center;flex-wrap:wrap">
<button onclick="wizardScan('quick')" class="btn-primary" style="background:linear-gradient(135deg,#22c55e,#16a34a)"><i class="fas fa-bolt"></i> <span data-i18n="wizardQuick">{{if eq .Lang "ar"}}فحص سريع{{else}}Quick Scan{{end}}</span></button>
<button onclick="wizardScan('deep')" class="btn-primary" style="background:linear-gradient(135deg,#d4af37,#b8962e)"><i class="fas fa-microchip"></i> <span data-i18n="wizardDeep">{{if eq .Lang "ar"}}فحص عميق{{else}}Deep Scan{{end}}</span></button>
<button onclick="wizardScan('full')" class="btn-primary" style="background:linear-gradient(135deg,#ef4444,#dc2626)"><i class="fas fa-cubes"></i> <span data-i18n="wizardFull">{{if eq .Lang "ar"}}فحص كامل{{else}}Full Scan{{end}}</span></button>
</div>
</div>
</div>
</div>
</div>
<div class="hero">
<h1><i class="fas fa-crosshairs"></i> <span data-i18n="heroTitle">Security Scan Dashboard</span></h1>
<p data-i18n="heroDesc">Enterprise-grade vulnerability assessment & penetration testing framework.<br>Enter a target URL or IP address below to begin scanning.</p>
<form id="scanForm" class="scan-form" onsubmit="return startScan(event)">
<div class="input-group">
<i class="fas fa-globe"></i>
<input type="text" id="targetInput" placeholder="{{if eq .Lang "ar"}}https://example.com أو عنوان IP{{else}}https://example.com or IP address{{end}}" required>
</div>
<button type="submit" class="btn-primary" id="startBtn"><i class="fas fa-play"></i> <span data-i18n="startScan">Start Scan</span></button>
<div class="options-grid">
<label class="opt-btn"><input type="checkbox" id="optDeep"><i class="fas fa-microchip"></i> <span data-i18n="deepScan">Deep Scan</span></label>
<label class="opt-btn"><input type="checkbox" id="optAll"><i class="fas fa-cubes"></i> <span data-i18n="allModules">All Modules</span></label>
<label class="opt-btn"><input type="checkbox" id="optPwn"><i class="fas fa-skull"></i> AutoPwn</label>
<label class="opt-btn"><input type="checkbox" id="optCVSS"><i class="fas fa-chart-line"></i> CVSS Scoring</label>
<label class="opt-btn"><input type="checkbox" id="optAudit"><i class="fas fa-clipboard-list"></i> <span data-i18n="auditTrail">Audit Trail</span></label>
<label class="opt-btn"><input type="checkbox" id="optExploit" checked><i class="fas fa-bug"></i> <span data-i18n="exploitTest">Exploit Test</span></label>
</div>
</form>
<div class="quick-actions">
<button class="qa-btn" onclick="quickScan('deep')"><i class="fas fa-microchip"></i> <span data-i18n="quickDeep">Quick Deep Scan</span></button>
<button class="qa-btn" onclick="quickScan('full')"><i class="fas fa-cubes"></i> <span data-i18n="fullScan">Full Scan</span></button>
<button class="qa-btn" onclick="quickScan('stealth')"><i class="fas fa-mask"></i> <span data-i18n="stealthScan">Stealth Scan</span></button>
<button class="qa-btn" onclick="quickScan('pwn')"><i class="fas fa-skull"></i> AutoPwn</button>
</div>
</div>
<div class="cards">
<div class="card">
<div class="card-icon gold"><i class="fas fa-microchip"></i></div>
<div class="card-label">Go Version</div>
<div class="card-value gold" id="goVersion">{{.GoVersion}}</div>
</div>
<div class="card">
<div class="card-icon blue"><i class="fas fa-server"></i></div>
<div class="card-label">CPU Cores</div>
<div class="card-value blue" id="cpuCores">{{.CPUCores}}</div>
</div>
<div class="card">
<div class="card-icon green"><i class="fas fa-clock"></i></div>
<div class="card-label">Server Time</div>
<div class="card-value clock" id="clock">{{.ServerTime}}</div>
</div>
<div class="card">
<div class="card-icon red"><i class="fas fa-shield"></i></div>
<div class="card-label">Total Scans</div>
<div class="card-value" id="totalScans">{{.TotalScans}}</div>
</div>
</div>
<div id="scanStatus" style="display:none;">
<div class="section">
<h2><i class="fas fa-spinner"></i> <span id="scanTitle"><span data-i18n="scanInProgress">Scan In Progress</span></span></h2>
<div class="body">
<div class="status-bar">
<div class="spinner" id="scanSpinner"></div>
<div class="status-text" id="scanPhase"><span data-i18n="initializing">Initializing...</span></div>
<div class="status-detail" id="scanTarget"></div>
</div>
<div class="progress-track" id="progressTrack">
<div class="progress-step" data-step="0"></div>
<div class="progress-step" data-step="1"></div>
<div class="progress-step" data-step="2"></div>
<div class="progress-step" data-step="3"></div>
<div class="progress-step" data-step="4"></div>
</div>
</div>
</div>
</div>
<div id="resultsSection" style="display:none;">
<div class="section">
<h2><i class="fas fa-chart-bar"></i> <span data-i18n="scanResults">Scan Results</span></h2>
<div class="body">
<div id="resultsSummary"></div>
<div id="simpleResults" style="display:none;margin-bottom:1rem"></div>
<div style="overflow-x:auto;margin-top:1rem">
<table>
<thead><tr><th data-i18n="thType">Type</th><th data-i18n="thFinding">Finding</th><th data-i18n="thDetails">Details</th><th data-i18n="thSeverity">Severity</th></tr></thead>
<tbody id="resultsTable"></tbody>
</table>
</div>
</div>
</div>
</div>
</div>
<div id="tab-scanner" class="tab-content">
<div class="section">
<h2><i class="fas fa-radar"></i> <span data-i18n="scannerModules">Scanner Modules</span></h2>
<div class="body">
<p style="color:#94a3b8;margin-bottom:1rem" data-i18n="scannerDesc">110+ scanner modules available. Select modules to run against your target.</p>
<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:8px" id="moduleList">
</div>
</div>
</div>
</div>
<div id="tab-exploit" class="tab-content">
<div class="section">
<h2><i class="fas fa-bug"></i> <span data-i18n="exploitModules">Exploit Modules</span></h2>
<div class="body">
<p style="color:#94a3b8;margin-bottom:1rem" data-i18n="exploitDesc">42 exploit modules for vulnerability verification and exploitation.</p>
<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:8px">
<div class="opt-btn"><i class="fas fa-database"></i> SQLi</div>
<div class="opt-btn"><i class="fas fa-folder-open"></i> LFI</div>
<div class="opt-btn"><i class="fas fa-code"></i> XSS</div>
<div class="opt-btn"><i class="fas fa-terminal"></i> RCE</div>
<div class="opt-btn"><i class="fas fa-key"></i> IDOR</div>
<div class="opt-btn"><i class="fas fa-shuffle"></i> SSRF</div>
<div class="opt-btn"><i class="fas fa-window-restore"></i> Clickjack</div>
<div class="opt-btn"><i class="fas fa-arrow-right"></i> Open Redirect</div>
</div>
</div>
</div>
</div>
<div id="tab-vulns" class="tab-content">
<div class="section">
<h2><i class="fas fa-bug-slash"></i> <span data-i18n="vulnTitle">{{if eq .Lang "ar"}}اختيار الثغرات المستهدفة{{else}}Target Vulnerability Selection{{end}}</span></h2>
<div class="body">
<p style="color:#94a3b8;margin-bottom:1rem" data-i18n="vulnDesc">{{if eq .Lang "ar"}}اختر الثغرات التي تريد فحصها. يمكنك اختيار ثغرات محددة أو إضافة ثغرات مخصصة.{{else}}Select which vulnerabilities to scan for. You can pick specific ones or add custom vulnerability names.{{end}}</p>
<div style="display:flex;gap:12px;margin-bottom:1rem;flex-wrap:wrap">
<button onclick="selectAllVulns()" class="btn-primary" style="background:linear-gradient(135deg,#22c55e,#16a34a);font-size:.8rem;padding:8px 16px"><i class="fas fa-check-double"></i> <span data-i18n="selectAll">{{if eq .Lang "ar"}}اختر الكل{{else}}Select All{{end}}</span></button>
<button onclick="deselectAllVulns()" class="btn-primary" style="background:linear-gradient(135deg,#ef4444,#dc2626);font-size:.8rem;padding:8px 16px"><i class="fas fa-times"></i> <span data-i18n="deselectAll">{{if eq .Lang "ar"}}إلغاء الكل{{else}}Deselect All{{end}}</span></button>
<button onclick="saveVulnSelection()" class="btn-primary" style="background:linear-gradient(135deg,#d4af37,#b8962e);font-size:.8rem;padding:8px 16px"><i class="fas fa-floppy-disk"></i> <span data-i18n="saveVulns">{{if eq .Lang "ar"}}حفظ الاختيار{{else}}Save Selection{{end}}</span></button>
<button onclick="addCustomVulnWeb()" class="btn-primary" style="background:linear-gradient(135deg,#6366f1,#4f46e5);font-size:.8rem;padding:8px 16px"><i class="fas fa-plus"></i> <span data-i18n="addCustom">{{if eq .Lang "ar"}}إضافة ثغرة مخصصة{{else}}Add Custom Vuln{{end}}</span></button>
</div>
<div style="display:flex;gap:12px;margin-bottom:1rem">
<input type="text" id="customVulnInput" placeholder="{{if eq .Lang "ar"}}اكتب اسم ثغرة مخصصة{{else}}Type a custom vulnerability name{{end}}" style="flex:1;background:#0a0a1a;border:1px solid #2a2a4a;border-radius:8px;padding:10px;color:#e2e8f0;font-size:.85rem">
</div>
<div id="customVulnList" style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:1rem"></div>
<div id="vulnCatalogContainer" style="display:grid;grid-template-columns:repeat(auto-fill,minmax(280px,1fr));gap:12px"></div>
</div>
</div>
</div>
<div id="tab-reports" class="tab-content">
<div class="section">
<h2><i class="fas fa-file-lines"></i> Scan History</h2>
<div class="body">
<div style="overflow-x:auto">
<table>
<thead><tr><th>ID</th><th>Target</th><th>Date</th><th>Duration</th><th>Risk Score</th><th>Level</th><th>Actions</th></tr></thead>
<tbody id="historyTable">
<tr><td colspan="7" style="text-align:center;color:#64748b">Loading history...</td></tr>
</tbody>
</table>
</div>
</div>
</div>
</div>
<div id="tab-help" class="tab-content">
<div class="section">
<h2><i class="fas fa-circle-question"></i> <span data-i18n="helpTitle">Help & Documentation</span></h2>
<div class="body" style="line-height:1.8;color:#cbd5e1;font-size:.9rem">
<h3 style="color:#d4af37;margin-bottom:.5rem">Qaher (قاهر) / Alfannan Security Framework</h3>
<p data-i18n="helpVersion">Version {{.Version}} | Developed by {{.Author}} | {{.Team}}</p>
<br>
<h4 style="color:#d4af37" data-i18n="helpQuickStart">Quick Start</h4>
<ul style="padding-left:1.5rem;color:#94a3b8">
<li data-i18n="helpQS1">Enter a target URL/IP in the Dashboard and click "Start Scan"</li>
<li data-i18n="helpQS2">Enable "Deep Scan" for comprehensive testing (subdomain, port scan, etc.)</li>
<li data-i18n="helpQS3">Enable "All Modules" to run every available scanner module</li>
<li data-i18n="helpQS4">Use "AutoPwn" for automated scan &rarr; exploit &rarr; shell pipeline</li>
<li data-i18n="helpQS5">Check the Reports tab for scan history</li>
</ul>
<br>
<h4 style="color:#d4af37" data-i18n="helpModules">Modules</h4>
<ul style="padding-left:1.5rem;color:#94a3b8">
<li data-i18n="helpM1"><strong>Scanner:</strong> 110+ modules including DNS, WAF, CMS, API, JWT, OAuth, Cloud, AD, and more</li>
<li data-i18n="helpM2"><strong>Exploit:</strong> 42 modules: SQLi, LFI, XSS, RCE, SSRF, IDOR, Clickjacking, and more</li>
<li data-i18n="helpM3"><strong>CVSS:</strong> CVSS v3.1 scoring for all findings (Base + Temporal + Environmental)</li>
<li data-i18n="helpM4"><strong>Audit:</strong> Full request/response capture for forensic analysis</li>
</ul>
<br>
<h4 style="color:#d4af37" data-i18n="helpContact">Contact</h4>
<p style="color:#94a3b8">Author: {{.Author}} | Phone: {{.Phone}} | Team: {{.Team}}</p>
</div>
</div>
</div>
</div>
<div class="footer">
<i class="fas fa-shield-halved" style="color:#d4af37;margin-right:6px"></i>
ALFANNAN v{{.Version}} | <span>{{.Author}}</span> | {{.Team}} | <a href="?lang={{if eq .Lang "ar"}}en{{else}}ar{{end}}" style="color:#d4af37;text-decoration:none"><i class="fas fa-language"></i> {{if eq .Lang "ar"}}English{{else}}العربية{{end}}</a>
</div>
<div class="toast" id="toast"></div>

<div class="modal-overlay" id="profileSettingsModal" style="display:none;position:fixed;top:0;left:0;right:0;bottom:0;background:rgba(0,0,0,.7);z-index:9998;backdrop-filter:blur(4px);align-items:center;justify-content:center">
<div style="background:#15152e;border:1px solid #d4af37;border-radius:16px;padding:2rem;max-width:480px;width:90%;position:relative;box-shadow:0 20px 60px rgba(0,0,0,.6)">
<button onclick="closeProfileSettings()" style="position:absolute;top:12px;right:16px;background:none;border:none;color:#94a3b8;font-size:1.5rem;cursor:pointer">&times;</button>
<h2 style="color:#d4af37;margin-bottom:1.5rem"><i class="fas fa-user-gear"></i> <span data-i18n="profileSettings">Profile Settings</span></h2>
<div style="text-align:center;margin-bottom:1rem">
  <div id="avatarPreview2" style="width:80px;height:80px;border-radius:50%;margin:0 auto 8px;background:#1e1e3e;border:3px solid #d4af37;display:flex;align-items:center;justify-content:center;font-size:2.5rem;color:#d4af37;overflow:hidden">{{.AvatarHTML}}</div>
  <label for="avatarUpload2" style="color:#d4af37;font-size:.8rem;cursor:pointer;text-decoration:underline"><i class="fas fa-camera"></i> <span data-i18n="changeAvatar">Change Avatar</span></label>
  <input type="file" id="avatarUpload2" accept="image/*" style="display:none" onchange="uploadAvatar2(this)">
</div>
<div style="margin-bottom:1rem">
  <label style="color:#94a3b8;font-size:.8rem;display:block;margin-bottom:4px" data-i18n="profileName">Name</label>
  <input type="text" id="profileNameInput" value="{{.UserName}}" style="width:100%;background:#0a0a1a;border:1px solid #2a2a4a;border-radius:8px;padding:10px;color:#e2e8f0;font-size:.9rem">
</div>
<div style="margin-bottom:1rem">
  <label style="color:#94a3b8;font-size:.8rem;display:block;margin-bottom:4px" data-i18n="skillLevel">Skill Level</label>
  <select id="profileSkillSelect" style="width:100%;background:#0a0a1a;border:1px solid #2a2a4a;border-radius:8px;padding:10px;color:#e2e8f0;font-size:.9rem">
    <option value="beginner" {{if eq .SkillLevel "beginner"}}selected{{end}}>{{if eq .Lang "ar"}}مبتدئ{{else}}Beginner{{end}}</option>
    <option value="intermediate" {{if eq .SkillLevel "intermediate"}}selected{{end}}>{{if eq .Lang "ar"}}متوسط{{else}}Intermediate{{end}}</option>
    <option value="expert" {{if eq .SkillLevel "expert"}}selected{{end}}>{{if eq .Lang "ar"}}متقدم{{else}}Expert{{end}}</option>
  </select>
</div>
<button onclick="saveProfileSettings()" style="width:100%;background:linear-gradient(135deg,#d4af37,#b8962e);border:none;border-radius:10px;padding:12px;color:#0a0a1a;font-weight:600;font-size:.95rem;cursor:pointer"><i class="fas fa-floppy-disk"></i> <span data-i18n="saveProfile">Save Profile</span></button>
</div>
</div>

<script>
const i18n = {
  ar: {
    badgeOnline: "واجهة الويب نشطة",
    profileSettings: "إعدادات الملف الشخصي",
    changeAvatar: "تغيير الصورة",
    profileName: "الاسم",
    skillLevel: "مستوى الخبرة",
    saveProfile: "حفظ الملف الشخصي",
    profileSaved: "تم حفظ الملف الشخصي!",
    avatarSaved: "تم حفظ الصورة!",
    beginner: "مبتدئ",
    intermediate: "متوسط",
    expert: "متقدم",
    selectAll: "اختر الكل",
    deselectAll: "إلغاء الكل",
    saveVulns: "حفظ الاختيار",
    addCustom: "إضافة مخصصة",
    allVulnsSelected: "تم اختيار جميع الثغرات!",
    allVulnsDeselected: "تم إلغاء اختيار جميع الثغرات!",
    vulnSelectionSaved: "تم حفظ اختيار الثغرات!",
    navDashboard: "الرئيسية",
    navWizard: "المعالج السهل",
    navScanner: "الماسح",
    navExploit: "الاستغلال",
    navVulns: "الثغرات",
    navReports: "التقارير",
    navHelp: "المساعدة",
    navTerminal: "الطرفية",
    heroTitle: "لوحة فحص الأمان",
    heroDesc: 'إطار متقدم لتقييم الثغرات واختبار الاختراق.<br>أدخل رابط الموقع أو عنوان IP لبدء الفحص.',
    startScan: "ابدأ الفحص",
    deepScan: "فحص عميق",
    allModules: "كل الوحدات",
    auditTrail: "سجل التدقيق",
    exploitTest: "اختبار الاستغلال",
    quickDeep: "فحص عميق سريع",
    fullScan: "فحص كامل",
    stealthScan: "فحص متخفي",
    scanInProgress: "الفحص قيد التنفيذ",
    initializing: "جاهز...",
    scanResults: "نتائج الفحص",
    thType: "النوع",
    thFinding: "الاكتشاف",
    thDetails: "التفاصيل",
    thSeverity: "الخطورة",
    scannerModules: "وحدات الماسح",
    scannerDesc: "أكثر من 110 وحدة ماسحة متاحة. اختر الوحدات لتشغيلها على هدفك.",
    exploitModules: "وحدات الاستغلال",
    exploitDesc: "42 وحدة استغلال للتحقق من الثغرات واستغلالها.",
    helpTitle: "المساعدة والتوثيق",
    helpQuickStart: "بداية سريعة",
    helpQS1: "أدخل رابط الهدف في لوحة التحكم وانقر 'ابدأ الفحص'",
    helpQS2: "فعّل 'فحص عميق' للاختبار الشامل (النطاقات الفرعية، فحص المنافذ، إلخ)",
    helpQS3: "فعّل 'كل الوحدات' لتشغيل كل وحدات الماسح المتاحة",
    helpQS4: "استخدم 'AutoPwn' للفحص الآلي والاستغلال والتواصل",
    helpQS5: "تفقد التقارير لسجل الفحص",
    helpModules: "الوحدات",
    helpM1: "<strong>الماسح:</strong> أكثر من 110 وحدة تشمل DNS، WAF، CMS، API، JWT، OAuth، السحابة، AD، وغيرها",
    helpM2: "<strong>الاستغلال:</strong> 42 وحدة: SQLi، LFI، XSS، RCE، SSRF، IDOR، وغيرها",
    helpM3: "<strong>CVSS:</strong> تقييم CVSS v3.1 لجميع النتائج",
    helpM4: "<strong>التدقيق:</strong> تسجيل كامل للطلبات والاستجابات للتحليل الجنائي",
    helpContact: "اتصل بنا",
    riskScore: "درجة الخطورة",
    level: "المستوى",
    duration: "المدة",
    findings: "النتائج",
    noFindings: "لا توجد نتائج. قم بتشغيل فحص أولاً.",
    scanComplete: "اكتمل الفحص!",
    scanFailed: "فشل الفحص",
    pleaseEnterTarget: "من فضلك أدخل رابط الهدف أو IP",
    scanStarted: "بدأ الفحص لـ",
    scanId: "الفحص قيد التنفيذ - المعرف:",
  },
  en: {
    badgeOnline: "Web UI Active",
    profileSettings: "Profile Settings",
    changeAvatar: "Change Avatar",
    profileName: "Name",
    skillLevel: "Skill Level",
    saveProfile: "Save Profile",
    profileSaved: "Profile saved!",
    avatarSaved: "Avatar saved!",
    beginner: "Beginner",
    intermediate: "Intermediate",
    expert: "Expert",
    selectAll: "Select All",
    deselectAll: "Deselect All",
    saveVulns: "Save Selection",
    addCustom: "Add Custom",
    allVulnsSelected: "All vulnerabilities selected!",
    allVulnsDeselected: "All vulnerabilities deselected!",
    vulnSelectionSaved: "Vulnerability selection saved!",
    navDashboard: "Dashboard",
    navWizard: "Easy Wizard",
    navScanner: "Scanner",
    navExploit: "Exploit",
    navVulns: "Vulns",
    navReports: "Reports",
    navHelp: "Help",
    navTerminal: "Terminal",
    heroTitle: "Security Scan Dashboard",
    heroDesc: 'Enterprise-grade vulnerability assessment & penetration testing framework.<br>Enter a target URL or IP address below to begin scanning.',
    startScan: "Start Scan",
    deepScan: "Deep Scan",
    allModules: "All Modules",
    auditTrail: "Audit Trail",
    exploitTest: "Exploit Test",
    quickDeep: "Quick Deep Scan",
    fullScan: "Full Scan",
    stealthScan: "Stealth Scan",
    scanInProgress: "Scan In Progress",
    initializing: "Initializing...",
    scanResults: "Scan Results",
    thType: "Type",
    thFinding: "Finding",
    thDetails: "Details",
    thSeverity: "Severity",
    scannerModules: "Scanner Modules",
    scannerDesc: "110+ scanner modules available. Select modules to run against your target.",
    exploitModules: "Exploit Modules",
    exploitDesc: "42 exploit modules for vulnerability verification and exploitation.",
    helpTitle: "Help & Documentation",
    helpQuickStart: "Quick Start",
    helpQS1: 'Enter a target URL/IP in the Dashboard and click "Start Scan"',
    helpQS2: "Enable 'Deep Scan' for comprehensive testing (subdomain, port scan, etc.)",
    helpQS3: "Enable 'All Modules' to run every available scanner module",
    helpQS4: "Use 'AutoPwn' for automated scan → exploit → shell pipeline",
    helpQS5: "Check the Reports tab for scan history",
    helpModules: "Modules",
    helpM1: "<strong>Scanner:</strong> 110+ modules including DNS, WAF, CMS, API, JWT, OAuth, Cloud, AD, and more",
    helpM2: "<strong>Exploit:</strong> 42 modules: SQLi, LFI, XSS, RCE, SSRF, IDOR, Clickjacking, and more",
    helpM3: "<strong>CVSS:</strong> CVSS v3.1 scoring for all findings (Base + Temporal + Environmental)",
    helpM4: "<strong>Audit:</strong> Full request/response capture for forensic analysis",
    helpContact: "Contact",
    riskScore: "Risk Score",
    level: "Level",
    duration: "Duration",
    findings: "Findings",
    noFindings: "No findings recorded. Run a scan first.",
    scanComplete: "Scan Complete ✓",
    scanFailed: "Scan Failed ✗",
    pleaseEnterTarget: "Please enter a target URL or IP",
    scanStarted: "Scan started for ",
    scanId: "Scan In Progress - ID: ",
  }
};
let currentLang = "{{.Lang}}";
function t(key) { return (i18n[currentLang] && i18n[currentLang][key]) || i18n.en[key] || key; }
function applyLanguage() {
  document.querySelectorAll('[data-i18n]').forEach(el => {
    const key = el.dataset.i18n;
    const translation = t(key);
    if (translation) el.innerHTML = translation;
  });
  document.documentElement.lang = currentLang;
  document.documentElement.dir = currentLang === 'ar' ? 'rtl' : 'ltr';
}
function toggleLang() {
  currentLang = currentLang === 'ar' ? 'en' : 'ar';
  document.getElementById('langBtn').textContent = currentLang === 'ar' ? 'English' : 'العربية';
  applyLanguage();
function wizardScan(type) {
  const target = document.getElementById('wizardTarget').value.trim();
  if (!target) {
    showToast(t('pleaseEnterTarget'));
    return;
  }
  document.getElementById('targetInput').value = target;
  document.getElementById('optDeep').checked = type !== 'quick';
  document.getElementById('optAll').checked = type === 'full';
  document.getElementById('optPwn').checked = false;
  document.getElementById('optExploit').checked = type !== 'quick';
  document.getElementById('optCVSS').checked = true;
  document.getElementById('optAudit').checked = type === 'full';
  document.querySelector('nav a[data-tab="dashboard"]').click();
  document.getElementById('scanForm').dispatchEvent(new Event('submit'));
}
applyLanguage();
loadVulnCatalog();
const scannerModules = [
"DNS Enumeration","Subdomain Scanner","Port Scanner","WAF Detection","Tech Detection",
"CMS Fingerprint","Security Headers","CSP Evaluation","API Discovery","CORS Testing",
"JWT Analysis","Cookie Analysis","OAuth Audit","GraphQL Scan","Rate Limit Test",
"S3 Buckets","Cloud Metadata","Active Directory","Database Discovery","WebSocket Discovery",
"Open Redirect","XXE Injection","SSRF Test","SSTI Test","Command Injection",
"NoSQL Injection","LDAP Injection","CRLF Injection","IDOR Detection","Race Condition",
"File Upload","Proto Pollution","HPP","Deserialize","OGNL Injection",
"Cache Deception","WebDAV","XPath Injection","SSI Injection","HTTPoxy",
"Clickjacking","DNS Rebinding","JSONP Abuse","SAML Audit","Zone Transfer",
"WHOIS Lookup","CDN Origin","Email Security","Host Header","Backup Files",
"Git Leak","Cache Poison","Directory Fuzzing","Log4j","ATO","HTTP/2",
"WAF Bypass","Auth Login","gRPC","Nuclei","Mobile Scan","CSPM"
];
const moduleList = document.getElementById('moduleList');
scannerModules.forEach(m => {
const btn = document.createElement('div');
btn.className = 'opt-btn';
btn.innerHTML = '<i class="fas fa-cog"></i> ' + m;
moduleList.appendChild(btn);
});
const tabs = document.querySelectorAll('nav a');
const contents = document.querySelectorAll('.tab-content');
tabs.forEach(tab => {
tab.addEventListener('click', e => {
e.preventDefault();
tabs.forEach(t => t.classList.remove('active'));
contents.forEach(c => c.classList.remove('active'));
tab.classList.add('active');
document.getElementById('tab-' + tab.dataset.tab).classList.add('active');
});
});
function updateClock() {
const d = new Date();
document.getElementById('clock').textContent = d.toLocaleString('en-US', {hour12:false});
}
setInterval(updateClock, 1000);
let currentScanId = null;
let scanPollInterval = null;
function openProfile() {
document.getElementById('profileSettingsModal').style.display = 'flex';
}
function closeProfileSettings() {
document.getElementById('profileSettingsModal').style.display = 'none';
}
function saveProfileSettings() {
const name = document.getElementById('profileNameInput').value;
const skill = document.getElementById('profileSkillSelect').value;
fetch('/api/v1/profile', {
method: 'POST',
headers: {'Content-Type':'application/json'},
body: JSON.stringify({name:name, skill_level:skill, language:'{{.Lang}}'})
}).then(r=>r.json()).then(d=>{
if(d.status==='ok'){
showToast(t('profileSaved'));
closeProfileSettings();
setTimeout(()=>location.reload(),800);
}else{
showToast('Error saving profile');
}
}).catch(()=>showToast('Error saving profile'));
}
function uploadAvatar2(input) {
const file = input.files[0];
if(!file) return;
const form = new FormData();
form.append('avatar', file);
fetch('/api/v1/profile/avatar', {
method: 'POST',
body: form
}).then(r=>r.json()).then(d=>{
if(d.status==='ok'){
showToast(t('avatarSaved'));
location.reload();
}else{
showToast('Error uploading');
}
}).catch(()=>showToast('Error uploading'));
}
var selectedVulns = {};
var customVulnNames = [];
var scanAllVulns = {{if .ProfileLoaded}}{{.ScanAllVulns}}{{else}}true{{end}};

function loadVulnCatalog() {
fetch('/api/v1/vulns?lang='+curLang)
.then(r=>r.json()).then(d=>{
scanAllVulns = d.scan_all || false;
customVulnNames = d.custom_vulns || [];
d.selected_ids.forEach(id => selectedVulns[id]=true);
d.custom_vulns.forEach(n => selectedVulns[n]=true);
renderVulns(d);
renderCustomVulns();
}).catch(()=>{});
}

function renderVulns(data) {
const c = document.getElementById('vulnCatalogContainer');
if(!c) return;
c.innerHTML = '';
(data.categories||[]).forEach(cat => {
const box = document.createElement('div');
box.style.cssText = 'background:#1e1e3a;border-radius:12px;padding:1rem;border:1px solid #2a2a4a';
let html = '<h4 style="color:#d4af37;margin-bottom:8px;font-size:.85rem">'+cat.name+'</h4>';
(cat.vulns||[]).forEach(v => {
const checked = selectedVulns[v.id]||false;
const sevColor = v.severity==='critical'?'#ef4444':v.severity==='high'?'#f59e0b':'#22c55e';
html += '<label style="display:flex;align-items:center;gap:8px;padding:4px 0;cursor:pointer;font-size:.8rem">'+
'<input type="checkbox" value="'+v.id+'" '+(checked?'checked':'')+' onchange="toggleVuln(this)" '+(scanAllVulns?'disabled':'')+'>'+
'<span style="width:8px;height:8px;border-radius:50%;background:'+sevColor+';display:inline-block"></span>'+
'<span style="color:#e2e8f0">'+v.name+'</span>'+
'<span style="color:'+sevColor+';font-size:.65rem;margin-left:auto">'+v.severity+'</span>'+
'</label>';
});
box.innerHTML = html;
c.appendChild(box);
});
}

function renderCustomVulns() {
const c = document.getElementById('customVulnList');
if(!c) return;
c.innerHTML = '';
customVulnNames.forEach(n => {
const tag = document.createElement('span');
tag.style.cssText = 'display:inline-flex;align-items:center;gap:4px;background:#2a2a4a;border-radius:16px;padding:4px 12px;font-size:.75rem;color:#e2e8f0';
tag.innerHTML = '<i class="fas fa-bug"></i> '+n+' <i class="fas fa-times" style="cursor:pointer;color:#ef4444" onclick="removeCustomVuln(\''+n+'\')"></i>';
c.appendChild(tag);
});
}

function toggleVuln(el) {
if(scanAllVulns) return;
if(el.checked) selectedVulns[el.value] = true;
else delete selectedVulns[el.value];
}

function selectAllVulns() {
scanAllVulns = true;
document.querySelectorAll('#vulnCatalogContainer input[type=checkbox]').forEach(cb => cb.disabled=true);
document.getElementById('customVulnList').innerHTML = '';
customVulnNames = [];
showToast(t('allVulnsSelected'));
}

function deselectAllVulns() {
scanAllVulns = false;
selectedVulns = {};
document.querySelectorAll('#vulnCatalogContainer input[type=checkbox]').forEach(cb => {cb.checked=false;cb.disabled=false;});
document.getElementById('customVulnList').innerHTML = '';
customVulnNames = [];
showToast(t('allVulnsDeselected'));
}

function addCustomVulnWeb() {
const input = document.getElementById('customVulnInput');
const name = input.value.trim();
if(!name) return;
customVulnNames.push(name);
selectedVulns[name] = true;
renderCustomVulns();
input.value = '';
}

function removeCustomVuln(name) {
customVulnNames = customVulnNames.filter(n=>n!==name);
delete selectedVulns[name];
renderCustomVulns();
}

function saveVulnSelection() {
const ids = scanAllVulns ? [] : Object.keys(selectedVulns);
const data = {vuln_ids: ids, custom_vulns: customVulnNames, scan_all: scanAllVulns};
fetch('/api/v1/vulns/select', {
method:'POST',
headers:{'Content-Type':'application/json'},
body:JSON.stringify(data)
}).then(r=>r.json()).then(d=>{
if(d.status==='ok'){
showToast(t('vulnSelectionSaved'));
}else{
showToast('Error: '+JSON.stringify(d));
}
}).catch(e=>showToast('Error: '+e));
}

function showToast(msg) {
const t = document.getElementById('toast');
t.innerHTML = '<i class="fas fa-info-circle"></i> ' + msg;
t.classList.add('show');
setTimeout(() => t.classList.remove('show'), 4000);
}
function quickScan(type) {
let target = document.getElementById('targetInput').value.trim();
if (!target) {
document.getElementById('targetInput').value = type === 'pwn' ? 'http://testphp.vulnweb.com' : 'https://example.com';
target = document.getElementById('targetInput').value;
}
document.getElementById('optDeep').checked = type === 'deep' || type === 'full' || type === 'stealth';
document.getElementById('optAll').checked = type === 'full';
document.getElementById('optPwn').checked = type === 'pwn';
document.getElementById('optExploit').checked = type === 'deep' || type === 'full' || type === 'pwn';
document.getElementById('optCVSS').checked = true;
document.getElementById('optAudit').checked = type === 'full';
document.getElementById('scanForm').dispatchEvent(new Event('submit'));
}
async function startScan(e) {
e.preventDefault();
const target = document.getElementById('targetInput').value.trim();
if (!target) { showToast(t('pleaseEnterTarget')); return false; }
const options = {
deep: document.getElementById('optDeep').checked,
all: document.getElementById('optAll').checked,
pwn: document.getElementById('optPwn').checked,
cvss: document.getElementById('optCVSS').checked,
audit: document.getElementById('optAudit').checked,
exploit: document.getElementById('optExploit').checked
};
document.getElementById('startBtn').disabled = true;
document.getElementById('startBtn').innerHTML = '<i class="fas fa-spinner fa-spin"></i> ' + (currentLang === 'ar' ? 'جارٍ الفحص...' : 'Scanning...');
document.getElementById('scanStatus').style.display = 'block';
document.getElementById('resultsSection').style.display = 'none';
document.getElementById('scanTarget').textContent = (currentLang === 'ar' ? 'الهدف: ' : 'Target: ') + target;
setProgress(0);
try {
const resp = await fetch('/scan', {
method: 'POST',
headers: {'Content-Type':'application/json'},
body: JSON.stringify({target,options})
});
const data = await resp.json();
if (data.error) { showToast((currentLang === 'ar' ? 'خطأ: ' : 'Error: ') + data.error); resetBtn(); return false; }
currentScanId = data.id;
document.getElementById('scanTitle').textContent = t('scanId') + currentScanId;
if (scanPollInterval) clearInterval(scanPollInterval);
scanPollInterval = setInterval(() => pollStatus(currentScanId), 1000);
showToast(t('scanStarted') + target);
return false;
} catch(err) {
showToast((currentLang === 'ar' ? 'فشل بدء الفحص: ' : 'Failed to start scan: ') + err);
resetBtn();
return false;
}
}
async function pollStatus(id) {
try {
const resp = await fetch('/status/' + id);
const data = await resp.json();
if (data.error) { clearInterval(scanPollInterval); resetBtn(); return; }
document.getElementById('scanPhase').textContent = data.phase || 'Running...';
if (data.progress !== undefined) setProgress(data.progress);
if (data.logs && data.logs.length > 0) {
document.getElementById('scanPhase').textContent = data.logs[data.logs.length - 1];
if (data.logs.length > 1) document.getElementById('scanTarget').textContent = 'Target: ' + targetFromLog(data.logs);
}
if (data.status === 'done' || data.status === 'complete') {
clearInterval(scanPollInterval);
scanPollInterval = null;
document.getElementById('scanTitle').textContent = t('scanComplete');
document.getElementById('scanSpinner').style.display = 'none';
setProgress(5);
resetBtn();
if (data.results) renderResults(data.results);
loadHistory();
showToast(t('scanComplete'));
} else if (data.status === 'error') {
clearInterval(scanPollInterval);
scanPollInterval = null;
document.getElementById('scanTitle').textContent = t('scanFailed');
document.getElementById('scanSpinner').style.display = 'none';
document.getElementById('scanPhase').textContent = data.error || (currentLang === 'ar' ? 'خطأ' : 'Error');
resetBtn();
showToast((currentLang === 'ar' ? 'فشل الفحص: ' : 'Scan failed: ') + (data.error || (currentLang === 'ar' ? 'خطأ غير معروف' : 'Unknown error')));
}
} catch(e) {}
}
function targetFromLog(logs) {
for (const l of logs) {
if (l.startsWith('Target:')) return l.replace('Target:','').trim();
}
return '';
}
function setProgress(step) {
const steps = document.querySelectorAll('.progress-step');
steps.forEach((s,i) => {
s.className = 'progress-step' + (i < step ? ' done' : i === step ? ' active' : '');
});
}
function renderResults(results) {
document.getElementById('resultsSection').style.display = 'block';
const summaryDiv = document.getElementById('resultsSummary');
const simpleDiv = document.getElementById('simpleResults');
let html = '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:1rem;margin-bottom:1rem">';
if (results.risk_score !== undefined) {
const level = String(results.risk_level || 'Unknown').toLowerCase();
html += '<div style="background:#1e1e3a;border-radius:10px;padding:1rem;text-align:center"><div style="color:#64748b;font-size:.7rem;text-transform:uppercase">' + t('riskScore') + '</div><div style="font-size:1.8rem;font-weight:700;color:' +
(level === 'critical' ? '#ef4444' : level === 'high' ? '#f97316' : level === 'medium' ? '#eab308' : '#22c55e') + '">' + results.risk_score + '/100</div></div>';
}
if (results.risk_level) {
html += '<div style="background:#1e1e3a;border-radius:10px;padding:1rem;text-align:center"><div style="color:#64748b;font-size:.7rem;text-transform:uppercase">' + t('level') + '</div><div style="font-size:1.3rem;font-weight:700"><span class="badge ' + level + '">' + results.risk_level + '</span></div></div>';
}
if (results.duration) {
html += '<div style="background:#1e1e3a;border-radius:10px;padding:1rem;text-align:center"><div style="color:#64748b;font-size:.7rem;text-transform:uppercase">' + t('duration') + '</div><div style="font-size:1.3rem;font-weight:700;color:#60a5fa">' + results.duration + '</div></div>';
}
if (results.findings !== undefined) {
const f = results.findings;
const count = Array.isArray(f) ? f.length : (typeof f === 'object' ? Object.keys(f).length : f);
html += '<div style="background:#1e1e3a;border-radius:10px;padding:1rem;text-align:center"><div style="color:#64748b;font-size:.7rem;text-transform:uppercase">' + t('findings') + '</div><div style="font-size:1.3rem;font-weight:700;color:#ef4444">' + count + '</div></div>';
}
html += '</div>';
summaryDiv.innerHTML = html;
const tbody = document.getElementById('resultsTable');
tbody.innerHTML = '';
const simpleHtml = [];
let findings = [];
if (results.findings && Array.isArray(results.findings)) findings = results.findings;
else if (results.vulns && Array.isArray(results.vulns)) findings = results.vulns;

// Severity explanations in simple language
const severityExplanations = {
  critical: { ar: '⚠️ خطر شديد - ثغرة يمكن استغلالها بسهولة وتؤدي لاختراق كامل', en: '⚠️ Critical - Can be easily exploited for full compromise' },
  high: { ar: '🔴 خطر عالي - ثغرة خطيرة تحتاج إصلاح فوري', en: '🔴 High - Serious vulnerability, fix immediately' },
  medium: { ar: '🟡 خطر متوسط - قد تؤدي لاختراق بظروف معينة', en: '🟡 Medium - May be exploitable under certain conditions' },
  low: { ar: '🟢 خطر منخفض - معلومات مفيدة لكنها ليست خطيرة', en: '🟢 Low - Useful information but not dangerous' },
};

if (findings.length === 0) {
  if (results.ports && results.ports.length > 0) {
    results.ports.forEach(p => {
      const tr = document.createElement('tr');
      const port = typeof p === 'object' ? (p.port || p.Port || '') : p;
      tr.innerHTML = '<td><span class="badge info">Port</span></td><td>Port ' + port + '</td><td>Open</td><td><span class="badge info">info</span></td>';
      tbody.appendChild(tr);
    });
  }
  if (results.subdomains && results.subdomains.length > 0) {
    results.subdomains.slice(0,10).forEach(s => {
      const tr = document.createElement('tr');
      const name = typeof s === 'object' ? (s.domain || s.Domain || '') : s;
      tr.innerHTML = '<td><span class="badge info">Subdomain</span></td><td>' + name + '</td><td>Discovered</td><td><span class="badge info">info</span></td>';
      tbody.appendChild(tr);
    });
  }
  if (results.techs && results.techs.length > 0) {
    results.techs.slice(0,5).forEach(t => {
      const tr = document.createElement('tr');
      const name = typeof t === 'object' ? (t.name || t.Name || '') : t;
      tr.innerHTML = '<td><span class="badge info">Tech</span></td><td>' + name + '</td><td>Detected</td><td><span class="badge info">info</span></td>';
      tbody.appendChild(tr);
    });
  }
  if (tbody.children.length === 0) {
    tbody.innerHTML = '<tr><td colspan="4" style="text-align:center;color:#64748b">' + t('noFindings') + '</td></tr>';
  }
  if (simpleHtml.length === 0 && tbody.children.length > 0) {
    simpleHtml.push('<div style="background:#1e1e3a;border-radius:10px;padding:1rem;margin-bottom:1rem">');
    simpleHtml.push('<p style="color:#94a3b8;font-size:.9rem">' + (currentLang === 'ar' ? 'تم العثور على معلومات عامة عن الموقع (منافذ مفتوحة، نطاقات فرعية، تقنيات مستخدمة). هذه معلومات استكشافية وليست ثغرات أمنية بالضرورة.' : 'General site information found (open ports, subdomains, technologies). This is reconnaissance data, not necessarily vulnerabilities.') + '</p>');
    simpleHtml.push('</div>');
  }
} else {
  findings.forEach(f => {
    const tr = document.createElement('tr');
    const type = f.type || f.Type || '';
    const name = f.name || f.Name || f.param || f.Param || f.finding || '';
    const detail = f.detail || f.Detail || f.evidence || f.Evidence || f.url || f.URL || '';
    const sev = (f.severity || f.Severity || 'info').toLowerCase();
    tr.innerHTML = '<td><span class="badge ' + sev + '">' + type + '</span></td><td>' + name + '</td><td>' + detail + '</td><td><span class="badge ' + sev + '">' + sev + '</span></td>';
    tbody.appendChild(tr);

    const exp = severityExplanations[sev];
    if (exp) {
      simpleHtml.push('<div style="background:#1e1e3a;border-radius:10px;padding:1rem;margin-bottom:.5rem;border-left:4px solid ' +
        (sev === 'critical' ? '#ef4444' : sev === 'high' ? '#f97316' : sev === 'medium' ? '#eab308' : '#22c55e') + '">');
      simpleHtml.push('<div style="display:flex;align-items:center;gap:8px;margin-bottom:4px">');
      simpleHtml.push('<span class="badge ' + sev + '">' + sev.toUpperCase() + '</span>');
      simpleHtml.push('<strong style="color:#e2e8f0">' + (type || name) + '</strong>');
      simpleHtml.push('</div>');
      simpleHtml.push('<p style="color:#94a3b8;font-size:.85rem;margin:0">' + (currentLang === 'ar' ? exp.ar : exp.en) + '</p>');
      if (detail) simpleHtml.push('<p style="color:#64748b;font-size:.8rem;margin:4px 0 0 0">📍 ' + detail + '</p>');
      simpleHtml.push('</div>');
    }
  });
}
if (simpleHtml.length > 0) {
  simpleDiv.style.display = 'block';
  simpleDiv.innerHTML = simpleHtml.join('');
} else {
  simpleDiv.style.display = 'none';
}
}
function resetBtn() {
document.getElementById('startBtn').disabled = false;
document.getElementById('startBtn').innerHTML = '<i class="fas fa-play"></i> Start Scan';
}
async function loadHistory() {
try {
const resp = await fetch('/history');
const data = await resp.json();
const tbody = document.getElementById('historyTable');
if (!data || data.length === 0) {
tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;color:#64748b">No scan history found.</td></tr>';
return;
}
tbody.innerHTML = '';
data.forEach(h => {
const tr = document.createElement('tr');
const level = (h.risk_level || 'unknown').toLowerCase();
const d = new Date(h.scan_date || h.ScanDate);
const dateStr = d.toLocaleString();
tr.innerHTML = '<td>' + (h.id || h.ID) + '</td><td>' + (h.target || h.Target) + '</td><td>' + dateStr + '</td><td>' + (h.duration_sec || h.Duration || 0) + 's</td><td>' + (h.risk_score || h.RiskScore || 0) + '/100</td><td><span class="badge ' + level + '">' + (h.risk_level || h.RiskLevel || 'N/A') + '</span></td><td><button class="qa-btn" style="padding:4px 10px;font-size:.75rem" onclick="showToast(\'View details: ' + (h.target || h.Target) + '\')"><i class="fas fa-eye"></i></button></td>';
tbody.appendChild(tr);
});
} catch(e) {
document.getElementById('historyTable').innerHTML = '<tr><td colspan="7" style="text-align:center;color:#64748b">Failed to load history.</td></tr>';
}
}
loadHistory();
document.querySelectorAll('.opt-btn input[type="checkbox"]').forEach(cb => {
cb.addEventListener('change', function() {
this.parentElement.classList.toggle('active', this.checked);
});
});
</script>
</body>
</html>`

type scanOptions struct {
	Deep    bool `json:"deep"`
	All     bool `json:"all"`
	Pwn     bool `json:"pwn"`
	CVSS    bool `json:"cvss"`
	Audit   bool `json:"audit"`
	Exploit bool `json:"exploit"`
}

type scanRequestBody struct {
	Target  string      `json:"target"`
	Options scanOptions `json:"options"`
}

type ScanTask struct {
	ID        string          `json:"id"`
	Target    string          `json:"target"`
	Status    string          `json:"status"`
	Phase     string          `json:"phase"`
	Progress  int             `json:"progress"`
	StartTime time.Time       `json:"start_time"`
	Logs      []string        `json:"logs"`
	Error     string          `json:"error,omitempty"`
	Results   json.RawMessage `json:"results,omitempty"`
}

type WebUI struct {
	port      int
	server    *http.Server
	db        *database.DB
	mu        sync.RWMutex
	scans     map[string]*ScanTask
	taskIDSeq int
	dbConn    *sql.DB
	terminal  *TerminalServer
}

func NewWebUI(port int) *WebUI {
	return &WebUI{
		port:     port,
		scans:    make(map[string]*ScanTask),
		terminal: NewTerminalServer(),
	}
}

func (w *WebUI) Start() error {
	outputDir := CFG.OutputDir
	if outputDir == "" {
		outputDir = "Alfannan_Reports"
	}
	db, err := database.New(outputDir)
	if err != nil {
		return fmt.Errorf("database: %v", err)
	}
	w.db = db

	dbPath := filepath.Join(outputDir, "tammam_history.db")
	conn, err := sql.Open("sqlite3", dbPath+"?_journal_mode=WAL&_busy_timeout=5000")
	if err == nil {
		w.dbConn = conn
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", w.handleDashboard)
	mux.HandleFunc("/scan", w.handleStartScan)
	mux.HandleFunc("/status/", w.handleScanStatus)
	mux.Handle("/ws", websocket.Handler(w.terminal.HandleWS))
	mux.HandleFunc("/history", w.handleHistory)
	mux.HandleFunc("/reports", w.handleReports)
	mux.HandleFunc("/terminal", w.handleTerminal)
	mux.HandleFunc("/terminal-exec", w.handleTerminalExec)
	mux.HandleFunc("/api/v1/profile", w.handleProfileAPI)
	mux.HandleFunc("/api/v1/profile/avatar", w.handleAvatarUpload)
	mux.HandleFunc("/api/v1/vulns", w.handleVulnCatalogAPI)
	mux.HandleFunc("/api/v1/vulns/select", w.handleVulnSelectAPI)

	w.server = &http.Server{
		Addr:    fmt.Sprintf(":%d", w.port),
		Handler: mux,
	}

	log.Printf("[WebUI] Qaher/Alfannan dashboard starting on http://0.0.0.0:%d", w.port)
	return w.server.ListenAndServe()
}

func (w *WebUI) Stop() {
	if w.server != nil {
		w.server.Close()
	}
	if w.db != nil {
		w.db.Close()
	}
	if w.dbConn != nil {
		w.dbConn.Close()
	}
}

func (w *WebUI) nextID() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.taskIDSeq++
	return fmt.Sprintf("%d", w.taskIDSeq)
}

func (w *WebUI) addLog(id, msg string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if t, ok := w.scans[id]; ok {
		t.Logs = append(t.Logs, msg)
	}
}

func (w *WebUI) updatePhase(id, phase string, progress int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if t, ok := w.scans[id]; ok {
		t.Phase = phase
		t.Progress = progress
		t.Logs = append(t.Logs, phase)
	}
}

func (w *WebUI) handleDashboard(rw http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(rw, r)
		return
	}
	lang := r.URL.Query().Get("lang")
	if lang != "ar" {
		lang = "en"
	}
	totalScans := 0
	if w.dbConn != nil {
		row := w.dbConn.QueryRow("SELECT COUNT(*) FROM scans")
		row.Scan(&totalScans)
	}
	profile := LoadOrInitProfile()
	skillCfg := ScanProfileForLevel(profile.GetSkillLevel())

	avatarData := profile.GetAvatarData()
	avatarHTML := ""
	if avatarData != "" {
		avatarHTML = fmt.Sprintf(`<img src="data:image/png;base64,%s" style="width:40px;height:40px;border-radius:50%%;border:2px solid #d4af37;object-fit:cover">`, avatarData)
	} else {
		avatarHTML = fmt.Sprintf(`<div style="width:40px;height:40px;border-radius:50%%;background:#1e1e3e;border:2px solid #d4af37;display:flex;align-items:center;justify-content:center;font-size:1.2rem;color:#d4af37">%s</div>`, string([]rune(profile.GetName())[:1]))
	}

	data := struct {
		Version       string
		Author        string
		Phone         string
		Team          string
		GoVersion     string
		CPUCores      int
		ServerTime    string
		TotalScans    int
		Lang          string
		UserName      string
		SkillLevel    string
		SkillLabel    string
		AvatarHTML    template.HTML
		ProfileLoaded bool
		ScanAllVulns  bool
	}{
		Version:       Version,
		Author:        Author,
		Phone:         profile.Phone,
		Team:          profile.Team,
		GoVersion:     runtime.Version(),
		CPUCores:      runtime.NumCPU(),
		ServerTime:    time.Now().Format("2006-01-02 15:04:05"),
		TotalScans:    totalScans,
		Lang:          lang,
		UserName:      profile.GetName(),
		SkillLevel:    profile.GetSkillLevel().String(),
		SkillLabel:    profile.GetSkillLevel().Label(lang),
		AvatarHTML:    template.HTML(avatarHTML),
		ProfileLoaded: true,
		ScanAllVulns:  profile.ScanAllVulns,
	}
	_ = skillCfg
	tmpl, err := template.New("dashboard").Parse(dashboardHTML)
	if err != nil {
		http.Error(rw, err.Error(), http.StatusInternalServerError)
		return
	}
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	tmpl.Execute(rw, data)
}

func (w *WebUI) handleStartScan(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(rw, `{"error":"Method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	var body scanRequestBody
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(rw, `{"error":"Invalid request body"}`, http.StatusBadRequest)
		return
	}
	if body.Target == "" {
		http.Error(rw, `{"error":"Target is required"}`, http.StatusBadRequest)
		return
	}
	id := w.nextID()

	optsJSON, _ := json.Marshal(body.Options)

	task := &ScanTask{
		ID:        id,
		Target:    body.Target,
		Status:    "running",
		Phase:     "Initializing...",
		Progress:  0,
		StartTime: time.Now(),
		Logs:      []string{fmt.Sprintf("Target: %s", body.Target), "Initializing scanner..."},
	}
	w.mu.Lock()
	w.scans[id] = task
	w.mu.Unlock()

	go func() {
		if WebUIScanFn == nil {
			w.mu.Lock()
			if t, ok := w.scans[id]; ok {
				t.Status = "error"
				t.Error = "Scan function not configured"
			}
			w.mu.Unlock()
			return
		}
		riskScore, riskLevel, result := WebUIScanFn(body.Target, optsJSON, func(msg string) {
			w.addLog(id, msg)
		})
		w.mu.Lock()
		if t, ok := w.scans[id]; ok {
			t.Status = "done"
			t.Phase = "Complete"
			t.Progress = 5
			t.Logs = append(t.Logs, "Scan complete")
			if result != nil {
				if riskScore > 0 {
					m := map[string]interface{}{
						"risk_score": riskScore,
						"risk_level": riskLevel,
						"findings":   result,
					}
					if b, err := json.Marshal(m); err == nil {
						t.Results = b
					}
				} else if b, err := json.Marshal(result); err == nil {
					t.Results = b
				}
			}
		}
		w.mu.Unlock()
	}()

	rw.Header().Set("Content-Type", "application/json")
	json.NewEncoder(rw).Encode(map[string]interface{}{"id": id, "status": "started"})
}

func (w *WebUI) handleScanStatus(rw http.ResponseWriter, r *http.Request) {
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/status/"), "/")
	id := parts[0]
	if id == "" {
		http.Error(rw, `{"error":"Missing scan ID"}`, http.StatusBadRequest)
		return
	}
	w.mu.RLock()
	task, ok := w.scans[id]
	w.mu.RUnlock()
	if !ok {
		http.Error(rw, `{"error":"Scan not found"}`, http.StatusNotFound)
		return
	}
	resp := map[string]interface{}{
		"id":       task.ID,
		"target":   task.Target,
		"status":   task.Status,
		"phase":    task.Phase,
		"progress": task.Progress,
		"logs":     task.Logs,
	}
	if task.Error != "" {
		resp["error"] = task.Error
	}
	if task.Results != nil {
		resp["results"] = json.RawMessage(task.Results)
	}
	rw.Header().Set("Content-Type", "application/json")
	json.NewEncoder(rw).Encode(resp)
}

func (w *WebUI) handleHistory(rw http.ResponseWriter, r *http.Request) {
	if w.dbConn == nil {
		rw.Header().Set("Content-Type", "application/json")
		rw.Write([]byte("[]"))
		return
	}
	rows, err := w.dbConn.Query(
		"SELECT id, target, scan_date, duration_sec, risk_score, risk_level FROM scans ORDER BY scan_date DESC LIMIT 100",
	)
	if err != nil {
		rw.Header().Set("Content-Type", "application/json")
		rw.Write([]byte("[]"))
		return
	}
	defer rows.Close()
	type historyEntry struct {
		ID        int    `json:"id"`
		Target    string `json:"target"`
		ScanDate  string `json:"scan_date"`
		Duration  int    `json:"duration_sec"`
		RiskScore int    `json:"risk_score"`
		RiskLevel string `json:"risk_level"`
	}
	var history []historyEntry
	for rows.Next() {
		var h historyEntry
		if err := rows.Scan(&h.ID, &h.Target, &h.ScanDate, &h.Duration, &h.RiskScore, &h.RiskLevel); err != nil {
			continue
		}
		history = append(history, h)
	}
	rw.Header().Set("Content-Type", "application/json")
	if history == nil {
		rw.Write([]byte("[]"))
		return
	}
	json.NewEncoder(rw).Encode(history)
}

func (w *WebUI) handleReports(rw http.ResponseWriter, r *http.Request) {
	outputDir := CFG.OutputDir
	if outputDir == "" {
		outputDir = "Alfannan_Reports"
	}
	reports := []map[string]string{}
	entries, err := os.ReadDir(outputDir)
	if err == nil {
		for _, e := range entries {
			if !e.IsDir() && (strings.HasSuffix(e.Name(), ".json") || strings.HasSuffix(e.Name(), ".html")) {
				info, _ := e.Info()
				size := ""
				if info != nil {
					size = fmt.Sprintf("%d bytes", info.Size())
				}
				reports = append(reports, map[string]string{
					"name": e.Name(),
					"size": size,
					"path": filepath.Join(outputDir, e.Name()),
				})
			}
		}
	}
	rw.Header().Set("Content-Type", "application/json")
	json.NewEncoder(rw).Encode(reports)
}

const terminalHTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ALFANNAN Terminal</title>
<style>
*{margin:0;padding:0;box-sizing:border-box;}
body{background:#0a0a0a;display:flex;justify-content:center;align-items:center;min-height:100vh;font-family:'Courier New',monospace;overflow:hidden;}
.monitor{background:#111;border-radius:20px;padding:25px;box-shadow:0 0 60px rgba(0,255,65,.05),inset 0 0 60px rgba(0,0,0,.8),0 20px 60px rgba(0,0,0,.8);border:2px solid #333;position:relative;width:95vw;max-width:1100px;height:90vh;max-height:750px;}
.monitor::before{content:'';position:absolute;top:0;left:0;right:0;bottom:0;border-radius:18px;box-shadow:inset 0 0 30px rgba(0,255,65,.03);pointer-events:none;z-index:10;}
.screen{background:#0c0c0c;border-radius:10px;padding:25px;height:100%;position:relative;overflow:hidden;border:1px solid #1a1a1a;box-shadow:inset 0 0 100px rgba(0,0,0,.9);}
.scanlines{position:absolute;top:0;left:0;right:0;bottom:0;background:repeating-linear-gradient(0deg,transparent,transparent 2px,rgba(0,0,0,.3) 2px,rgba(0,0,0,.3) 4px);pointer-events:none;z-index:5;animation:scan 8s linear infinite;}
@keyframes scan{0%{transform:translateY(0);}100%{transform:translateY(4px);}}
.term-content{position:relative;z-index:1;height:100%;display:flex;flex-direction:column;color:#00ff41;text-shadow:0 0 5px rgba(0,255,65,.5),0 0 15px rgba(0,255,65,.2);font-size:15px;line-height:1.5;}
.output{flex:1;overflow-y:auto;white-space:pre-wrap;word-break:break-all;scrollbar-width:thin;scrollbar-color:#00ff41 transparent;padding-bottom:10px;}
.output::-webkit-scrollbar{width:4px;}
.output::-webkit-scrollbar-track{background:transparent;}
.output::-webkit-scrollbar-thumb{background:#00ff41;border-radius:2px;}
.output .l{margin:0;}
.output .l.e{color:#ff3355;text-shadow:0 0 5px rgba(255,51,85,.5);}
.output .l.c{color:#00ffff;text-shadow:0 0 5px rgba(0,255,255,.5);}
.output .l.y{color:#ffff00;text-shadow:0 0 5px rgba(255,255,0,.3);}
.output .l.d{color:#006600;}
.input-line{display:flex;align-items:center;border-top:1px solid #00ff41;padding-top:10px;margin-top:5px;}
.prompt{color:#00ff41;text-shadow:0 0 5px rgba(0,255,65,.5);white-space:nowrap;margin-right:8px;font-size:15px;}
#cmdInput{flex:1;background:transparent;border:none;outline:none;color:#00ff41;font-family:'Courier New',monospace;font-size:15px;text-shadow:0 0 5px rgba(0,255,65,.5);caret-color:#00ff41;}
#cmdInput::placeholder{color:#004400;}
.monitor-label{position:absolute;bottom:-30px;left:50%;transform:translateX(-50%);color:#333;font-size:11px;letter-spacing:3px;text-transform:uppercase;font-family:sans-serif;}
.blink{animation:blink 1s step-end infinite;}
@keyframes blink{0%,100%{opacity:1;}50%{opacity:0;}}
.power-led{position:absolute;top:15px;right:20px;width:10px;height:10px;border-radius:50%;background:#00ff41;box-shadow:0 0 10px #00ff41;animation:pulse-led 2s infinite;}
@keyframes pulse-led{0%,100%{opacity:1;}50%{opacity:.4;}}
@media(max-width:768px){
.monitor{padding:10px;height:95vh;max-height:none;border-radius:10px;}
.screen{padding:12px;}
.term-content{font-size:13px;}
.prompt,#cmdInput{font-size:13px;}
.monitor-label{display:none;}
}
</style>
</head>
<body>
<div class="monitor">
<div class="power-led"></div>
<div class="screen">
<div class="scanlines"></div>
<div class="term-content">
<div class="output" id="output"></div>
<div class="input-line">
<span class="prompt" id="prompt">root@alfannan:~# </span>
<input type="text" id="cmdInput" placeholder="type command..." autofocus spellcheck="false" autocomplete="off">
</div>
</div>
</div>
<div class="monitor-label">ALFANNAN TERMINAL v1.0 // SECURE CONNECTION</div>
</div>
<script>
(function(){
var out=document.getElementById('output');
var inp=document.getElementById('cmdInput');
var pr=document.getElementById('prompt');
var hist=[];
var histIdx=-1;
var savedVal='';
var bootOk=false;
var ws=null;
var wsReady=false;
function wl(text,cls){
var d=document.createElement('div');
d.className='l'+(cls?' '+cls:'');
var t=text.replace(/</g,'&lt;').replace(/>/g,'&gt;');
t=t.replace(/\[OK\]/g,'<span style="color:#00ff41">[OK]</span>');
t=t.replace(/\[FAIL\]/g,'<span style="color:#ff3355">[FAIL]</span>');
t=t.replace(/\[WARN\]/g,'<span style="color:#ffff00">[WARN]</span>');
t=t.replace(/\[INFO\]/g,'<span style="color:#00ffff">[INFO]</span>');
d.innerHTML=t;
out.appendChild(d);
out.scrollTop=out.scrollHeight;
}
function wb(msg,cls,delay){
return new Promise(function(r){
setTimeout(function(){wl(msg,cls||'d');r();},delay||100);
});
}
function connectWS(){
var proto=window.location.protocol==='https:'?'wss:':'ws:';
var url=proto+'//'+window.location.host+'/ws';
ws=new WebSocket(url);
ws.onopen=function(){wsReady=true;wl('[OK] WebSocket connected','');};
ws.onmessage=function(e){
try{
var data=JSON.parse(e.data);
if(data.type==='output'){
var lines=data.data.split('\n');
for(var i=0;i<lines.length;i++)wl(lines[i],'');
wl('','');setPrompt();
}else if(data.type==='error'){
wl('[FAIL] '+data.data,'e');
wl('','');setPrompt();
}else if(data.type==='sessions'){
wl('Active sessions:','c');
if(data.data.length===0)wl('  None','');
else for(var i=0;i<data.data.length;i++)wl('  '+data.data[i],'');
wl('','');setPrompt();
}
}catch(err){}
};
ws.onclose=function(){
wsReady=false;
wl('[WARN] WebSocket disconnected. Reconnecting...','y');
setTimeout(connectWS,2000);
};
ws.onerror=function(){wl('[FAIL] WebSocket error','e');};
}
async function boot(){
var host=window.location.hostname||'alfannan';
var msgs=[
['[INFO] ALFANNAN Terminal v1.0','c'],
['[OK] Initializing kernel modules...',''],
['[OK] Loading security protocols...',''],
['[OK] Establishing encrypted channel...',''],
['[OK] Mounting virtual filesystem...',''],
['[OK] Loading shell environment...',''],
['[WARN] 2 deprecated modules loaded','y'],
['[OK] System ready.',''],
['',''],
['Welcome to ALFANNAN Terminal, '+host,'c'],
['Type "help" for commands, "exit" to return.','d'],
['','']
];
for(var i=0;i<msgs.length;i++){
await wb(msgs[i][0],msgs[i][1],80+Math.random()*60);
}
bootOk=true;
inp.disabled=false;
inp.focus();
connectWS();
}
function setPrompt(){
pr.innerHTML='root@'+(window.location.hostname||'alfannan')+':~# ';
}
function execCmd(cmd){
if(!cmd.trim()){wl('','');setPrompt();return;}
hist.unshift(cmd);
if(hist.length>500)hist.pop();
histIdx=-1;
savedVal='';
wl(pr.textContent+cmd,'');
if(cmd==='exit'||cmd==='quit'){
wl('Disconnecting...','y');
setTimeout(function(){window.location.href='/';},500);
return;
}
if(cmd==='clear'||cmd==='cls'){
out.innerHTML='';
setPrompt();
return;
}
if(cmd==='history'){
for(var i=0;i<hist.length;i++)wl('  '+(i+1)+'  '+hist[i],'');
wl('','');
setPrompt();
return;
}
if(cmd==='help'){
wl('Built-in commands:','c');
wl('  help       Show this help','');
wl('  clear/cls  Clear terminal','');
wl('  exit/quit  Return to dashboard','');
wl('  history    Show command history','');
wl('  sessions   List active WS sessions','');
wl('  Any other command runs on server via WebSocket','d');
wl('','');
setPrompt();
return;
}
if(cmd==='sessions'){
if(wsReady&&ws){ws.send(JSON.stringify({cmd:'sessions'}));}
else{wl('[FAIL] Not connected','e');wl('','');setPrompt();}
return;
}
if(wsReady&&ws){
ws.send(JSON.stringify({cmd:'exec',args:cmd}));
}else{
wl('[FAIL] Terminal not connected','e');
wl('','');
setPrompt();
}
}
inp.addEventListener('keydown',function(e){
if(!bootOk)return;
if(e.key==='Enter'){
var cmd=inp.value;
inp.value='';
execCmd(cmd);
}else if(e.key==='ArrowUp'){
e.preventDefault();
if(hist.length===0)return;
if(histIdx===-1){savedVal=inp.value;histIdx=0;}
else if(histIdx<hist.length-1)histIdx++;
inp.value=hist[histIdx]||'';
}else if(e.key==='ArrowDown'){
e.preventDefault();
if(histIdx>0){histIdx--;inp.value=hist[histIdx]||'';}
else if(histIdx===0){histIdx=-1;inp.value=savedVal||'';}
else inp.value='';
}
});
out.addEventListener('click',function(){inp.focus();});
boot();
})();
</script>
</body>
</html>`

func (w *WebUI) handleTerminal(rw http.ResponseWriter, r *http.Request) {
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	rw.Write([]byte(terminalHTML))
}

func (w *WebUI) handleProfileAPI(rw http.ResponseWriter, r *http.Request) {
	rw.Header().Set("Content-Type", "application/json")
	profile := LoadOrInitProfile()
	lang := r.URL.Query().Get("lang")
	if lang != "ar" {
		lang = "en"
	}

	switch r.Method {
	case http.MethodGet:
		json.NewEncoder(rw).Encode(profile.ToMap(lang))

	case http.MethodPost:
		var req struct {
			Name       string `json:"name"`
			SkillLevel string `json:"skill_level"`
			Language   string `json:"language"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(rw, `{"error":"invalid json"}`, http.StatusBadRequest)
			return
		}
		if req.Name != "" {
			profile.Name = req.Name
		}
		if req.SkillLevel != "" {
			profile.SkillLevel = ParseSkillLevel(req.SkillLevel)
		}
		if req.Language != "" {
			profile.Language = req.Language
		}
		profile.Save(ProfileConfigPath())
		json.NewEncoder(rw).Encode(map[string]interface{}{"status": "ok", "profile": profile.ToMap(lang)})

	default:
		http.Error(rw, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
	}
}

func (w *WebUI) handleVulnCatalogAPI(rw http.ResponseWriter, r *http.Request) {
	rw.Header().Set("Content-Type", "application/json")
	profile := LoadOrInitProfile()
	level := profile.GetSkillLevel()

	lang := r.URL.Query().Get("lang")
	if lang != "ar" {
		lang = "en"
	}

	type vulnJSON struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		Severity string `json:"severity"`
		Selected bool   `json:"selected"`
	}

	selectedSet := make(map[string]bool)
	for _, v := range profile.GetSelectedVulns() {
		selectedSet[v] = true
	}
	for _, v := range profile.GetCustomVulns() {
		selectedSet[v] = true
	}

	type catJSON struct {
		Name   string     `json:"name"`
		Vulns  []vulnJSON `json:"vulns"`
	}

	var cats []catJSON
	for _, cat := range VulnCatalog {
		vulns := VulnsForLevel(level)
		var items []vulnJSON
		for _, v := range cat.Vulnerabilities {
			found := false
			for _, lv := range vulns {
				if lv.ID == v.ID {
					found = true
					break
				}
			}
			if !found && level < SkillExpert {
				continue
			}
			vname := v.Name
			if lang == "ar" && v.NameAr != "" {
				vname = v.NameAr
			}
			items = append(items, vulnJSON{
				ID:       v.ID,
				Name:     vname,
				Severity: v.Severity,
				Selected: selectedSet[v.ID],
			})
		}
		if len(items) > 0 {
			catName := cat.Name
			if lang == "ar" && cat.NameAr != "" {
				catName = cat.NameAr
			}
			cats = append(cats, catJSON{Name: catName, Vulns: items})
		}
	}

	json.NewEncoder(rw).Encode(map[string]interface{}{
		"categories":    cats,
		"scan_all":      profile.ScanAllVulns,
		"custom_vulns":  profile.GetCustomVulns(),
		"selected_ids":  profile.GetSelectedVulns(),
	})
}

func (w *WebUI) handleVulnSelectAPI(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(rw, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	var req struct {
		VulnIDs     []string `json:"vuln_ids"`
		CustomVulns []string `json:"custom_vulns"`
		ScanAll     bool     `json:"scan_all"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(rw, `{"error":"invalid json"}`, http.StatusBadRequest)
		return
	}

	profile := LoadOrInitProfile()
	if req.ScanAll {
		profile.ScanAllVulns = true
		profile.SelectedVulns = nil
		profile.CustomVulns = nil
	} else {
		valid, _ := ValidateVulnIDs(req.VulnIDs)
		profile.SetSelectedVulns(valid)
		profile.CustomVulns = req.CustomVulns
		profile.ScanAllVulns = false
	}
	profile.Save(ProfileConfigPath())

	rw.Header().Set("Content-Type", "application/json")
	json.NewEncoder(rw).Encode(map[string]interface{}{
		"status":        "ok",
		"selected_vulns": profile.SelectedVulns,
		"custom_vulns":  profile.CustomVulns,
		"scan_all":      profile.ScanAllVulns,
	})
}

func (w *WebUI) handleAvatarUpload(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(rw, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	r.ParseMultipartForm(10 << 20)
	file, _, err := r.FormFile("avatar")
	if err != nil {
		http.Error(rw, `{"error":"no file uploaded"}`, http.StatusBadRequest)
		return
	}
	defer file.Close()

	data := make([]byte, 5<<20)
	n, _ := file.Read(data)
	data = data[:n]

	profile := LoadOrInitProfile()
	profile.AvatarData = base64.StdEncoding.EncodeToString(data)
	profile.Save(ProfileConfigPath())

	rw.Header().Set("Content-Type", "application/json")
	json.NewEncoder(rw).Encode(map[string]interface{}{
		"status": "ok",
		"avatar": profile.AvatarData,
	})
}

func (w *WebUI) handleTerminalExec(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(rw, `{"status":"error","output":"Method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Target string `json:"target"`
		Cmd    string `json:"cmd"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(rw, `{"status":"error","output":"Invalid JSON"}`, http.StatusBadRequest)
		return
	}
	if req.Cmd == "" {
		http.Error(rw, `{"status":"error","output":"Command is required"}`, http.StatusBadRequest)
		return
	}

	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.Command("cmd", "/c", req.Cmd)
	} else {
		cmd = exec.Command("sh", "-c", req.Cmd)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()

	output := stdout.String()
	if stderr.Len() > 0 {
		if output != "" {
			output += "\n"
		}
		output += stderr.String()
	}

	status := "ok"
	if err != nil {
		status = "error"
		if output == "" {
			output = err.Error()
		}
	}

	rw.Header().Set("Content-Type", "application/json")
	json.NewEncoder(rw).Encode(map[string]string{
		"status": status,
		"output": output,
	})
}
