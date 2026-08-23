# ⚔️ Qaher (قاهر) — The Ultimate Pentesting Framework
# إطار اختبار الاختراق الأقوى في العالم

> **Version:** v1.0 | **Author:** Ahmed Ayman Fikry | **Team:** Al-Wahsh-Lab | Palestine
> **Contact:** +20 10 36795229
> **License:** UNLICENSE (Public Domain)

---

# 📚 ENGLISH DOCUMENTATION

---

## 1. INTRODUCTION

**Qaher (قاهر)** — meaning "The Dominator/Conqueror" — is a comprehensive, enterprise-grade security assessment framework designed for banking red team operations, penetration testing, compliance auditing, and advanced adversarial simulation.

Built with **~100,000 lines of Go** across **10 programming languages**, Qaher integrates:
- Deep protocol-level testing (SWIFT, ISO 8583, ATM, SAP, Oracle, HSM, LDAP)
- Advanced exploitation pipelines (AutoPwn)
- AI-powered vulnerability analysis (Ollama LLM)
- YAML-based template engine (Nuclei-compatible)
- SIEM integration (Splunk, QRadar, Sentinel, CEF)
- Board-level PDF reporting (bilingual AR/EN)
- Desktop & Web UI
- Distributed cloud scanning
- C2 agent infrastructure

---

## 2. SYSTEM REQUIREMENTS

| Requirement | Minimum | Recommended |
|-------------|---------|-------------|
| OS | Linux (primary) | Kali Linux / Ubuntu 22.04+ |
| Go | 1.26+ | 1.26+ |
| RAM | 1 GB | 4 GB+ |
| Disk | 500 MB | 2 GB |
| Network | Outbound access | High-speed internet |
| Optional | Ollama (for AI) | GPU (for AI) |

---

## 3. INSTALLATION

### 3.1 Quick Install (Binary)
```bash
# The binary is already built as ./alfannan
# To install system-wide:
sudo cp alfannan /usr/local/bin/qaher
sudo chmod +x /usr/local/bin/qaher
qaher --version
```

### 3.2 Build from Source
```bash
git clone <repo> && cd Alfannan
go build -o qaher .
./qaher --help
```

### 3.3 Desktop Application
```bash
./alfannan --desktop      # Launches Chromium app mode
./qaher --desktop         # Same via new name
```

### 3.4 First Run
```bash
# On first run, you'll be prompted to set a password:
./qaher
# Or set it manually:
./qaher --setup-password
```

---

## 4. QUICK START

### 4.1 Basic Web Scan
```bash
qaher -t https://example.com
```

### 4.2 Full Deep Scan
```bash
qaher -t https://example.com --deep --all
```

### 4.3 Banking Protocol Scan
```bash
qaher -t https://example.com --banking
```

### 4.4 Auto Exploitation (AutoPwn)
```bash
qaher -t http://target.com --pwn --lhost 10.0.0.1 --lport 4444
```

### 4.5 Web UI
```bash
qaher --web
# Opens browser at http://localhost:8080
```

### 4.6 Desktop App
```bash
qaher --desktop
```

### 4.7 AI-Powered Analysis
```bash
# First ensure Ollama is running:
ollama serve

# Then run with AI:
qaher -t https://example.com --ai
```

### 4.8 Template Engine Scan
```bash
qaher -t https://example.com --templates
```

---

## 5. COMMAND REFERENCE

### 5.1 Core Options

| Flag | Description |
|------|-------------|
| `-t, --target <URL>` | Target domain / URL / IP |
| `-f, --file <file>` | Read targets from file |
| `--deep` | Deep scan (subdomain + port) |
| `--threads <n>` | Thread count (default 200) |
| `--timeout <s>` | Timeout per request (default 10s) |
| `-o, --output <dir>` | Output directory |
| `--proxy <URL>` | Proxy (http/socks5) |
| `--stealth` | Route through Tor |
| `--verbose, -v` | Verbose output |
| `--silent` | Suppress progress |

### 5.2 Special Modes

| Flag | Description |
|------|-------------|
| `--web` | Web UI (browser) |
| `--desktop` | Desktop app mode |
| `--tui` | Terminal UI |
| `--ai` | AI engine (Ollama) |
| `--templates` | YAML template engine |
| `--pwn` | Auto exploitation pipeline |
| `--gui` | Fyne desktop GUI |

### 5.3 Module Flags

| Flag | Module |
|------|--------|
| `--all` | All modules |
| `--api` | API security |
| `--jwt` | JWT attacks |
| `--graphql` | GraphQL testing |
| `--banking` | Banking protocols |
| `--ad` | Active Directory |
| `--cloud` | Cloud testing |
| `--log4j` | Log4Shell detection |
| `--waf-bypass` | WAF bypass |
| `--grpc` | gRPC fuzzing |
| `--memory` | Memory corruption |
| `--mobile` | Mobile security |
| `--iot` | IoT protocols |
| `--osint` | OSINT gathering |

### 5.4 Advanced Flags

| Flag | Description |
|------|-------------|
| `-e, --exploit <type>` | Exploit type (sqli,lfi,xss) |
| `--lhost <IP>` | Reverse shell listener IP |
| `--lport <port>` | Reverse shell port |
| `--brute` | Login brute forcing |
| `--c2` | C2 implant server |
| `--evasion` | Evasion engine |
| `--ml` | ML analysis |
| `--plugin` | Plugin system |
| `--audit` | Forensic audit |
| `--enterprise` | Enterprise mode |

---

## 6. MODULES

### 6.1 Web Application Security
- **OWASP Top 10** — Full coverage
- **API Testing** — REST, GraphQL, gRPC
- **JWT Attacks** — Algorithm confusion, kid injection
- **OAuth 2.0 / OIDC** — Full assessment
- **WAF Bypass** — 30+ techniques
- **Business Logic** — Mass assignment, price manipulation
- **Cache Poisoning** — Web cache deception
- **SSRF** — Server-side request forgery

### 6.2 Banking & Financial (🏦)
| Module | Coverage |
|--------|----------|
| **ISO 8583** | 128 fields, 30+ MTIs, Visa/Mastercard extensions |
| **ISO 20022** | pacs, camt, pain, reda message types |
| **ATM (NDC/DDC)** | 12 models, 21 commands, 12 jackpotting vectors |
| **SWIFT** | SAG/SIB/GPI, 25 CSCF controls |
| **SAP** | DIAG/RFC, 20+ vulnerabilities (RECON, etc.) |
| **Oracle TNS** | SID enumeration, SQL execution |
| **HSM** | Thales, Utimaco, Futurex, IBM (50+ commands) |
| **PIN Block** | ISO 9564-1 formats 01-05 |
| **EMV** | ARQC, ARPC, SDA, DDA, AC generation |
| **DUKPT** | Key derivation, encrypt/decrypt |

### 6.3 Active Directory (👥)
- User/computer/group enumeration
- Kerberoasting, AS-REP Roasting
- DCSync, Golden/Silver Ticket
- Shadow Credentials, ACL abuse
- SMB relay, Unconstrained Delegation
- LAPS reading, Trust relationship attacks

### 6.4 Infrastructure
- **Port Scanning** — TCP SYN (C), concurrent
- **Service Enumeration** — Banner grabbing
- **Cloud** — AWS/GCP/Azure metadata, IAM
- **Container** — Docker/K8s security audit
- **IoT** — MQTT, CoAP, AMQP, Modbus

### 6.5 Exploitation Engine
- SQL Injection (error-based, blind, time-based)
- XSS (reflected, stored, DOM-based)
- LFI/RFI with wrappers
- Command Injection
- SSRF tunneling
- AutoPwn pipeline (recon → exploit → shell)

---

## 7. TEMPLATE ENGINE (Nuclei-Compatible)

Qaher includes a powerful YAML-based template engine for vulnerability detection.

### 7.1 Template Structure
```yaml
id: template-id
name: Template Name
description: What it detects
author: Your Name
severity: critical|high|medium|low|info
category: web|banking|network|cloud
tags: [tag1, tag2]
requests:
  - method: GET
    path:
      - "{{BaseURL}}/path"
    headers:
      Header-Name: value
    matchers:
      - type: word|regex|status
        words:
          - "match-word"
```

### 7.2 Usage
```bash
# Load and run templates during scan
qaher -t https://example.com --templates

# Templates are stored in ./templates/
ls templates/
#   critical/    high/    medium/    low/
```

### 7.3 Create a Custom Template
```bash
# Create a new template file:
cat > templates/critical/my-check.yaml << 'EOF'
id: my-custom-check
name: My Custom Vulnerability
severity: high
requests:
  - method: GET
    path:
      - "{{BaseURL}}/admin"
    matchers:
      - type: word
        words: ["Admin", "Login"]
EOF
```

---

## 8. AI ENGINE (Ollama Integration)

Qaher integrates with **Ollama** for local AI-powered analysis.

### 8.1 Setup
```bash
# Install Ollama
curl -fsSL https://ollama.com/install.sh | sh

# Start Ollama
ollama serve

# Pull a model (optional, Qaher auto-pulls)
ollama pull llama3

# Run Qaher with AI
qaher -t https://example.com --ai
```

### 8.2 AI Capabilities
- **Vulnerability Analysis** — Prioritized attack plans
- **Exploit Generation** — Auto-generates PoC code
- **Smart Fuzzing** — AI-generated test cases
- **Report Summarization** — Executive summaries

### 8.3 Configuration
```json
{
  "ai": {
    "endpoint": "http://localhost:11434",
    "model": "llama3",
    "enabled": true
  }
}
```

---

## 9. DESKTOP & WEB INTERFACES

### 9.1 Desktop App
```bash
qaher --desktop
# Opens Chromium in --app mode (frameless window)
```

### 9.2 Web UI
```bash
qaher --web
# Open http://localhost:8080 in browser
```

### 9.3 Terminal UI
```bash
qaher --tui
# Interactive terminal menu
```

### 9.4 Fyne GUI
```bash
qaher --gui
# Native Go GUI (requires Fyne dependencies)
```

---

## 10. REPORTING

### 10.1 Report Types
| Type | Format | Description |
|------|--------|-------------|
| Executive Board | PDF | C-level summary (bilingual AR/EN) |
| Technical | PDF | Full technical details |
| Diff Report | JSON+HTML | Compare two scans |
| Console | stdout | Terminal summary |
| SIEM Export | JSON/LEEF/CEF | Splunk/QRadar/Sentinel |

### 10.2 SIEM Integration
```bash
qaher --siem splunk scan_result.json ./output/
qaher --siem qradar scan_result.json ./output/
qaher --siem sentinel scan_result.json ./output/
```

---

## 11. DISTRIBUTED SCANNING

Qaher supports distributed scanning across multiple nodes:

| Role | Description |
|------|-------------|
| **Controller** | Central command, task distribution |
| **Scanner** | Executes scan tasks |
| **Edge** | External network presence |
| **Recon** | Passive intelligence gathering |

---

## 12. ADVANCED EXAMPLES

### 12.1 Full Enterprise Scan
```bash
qaher -t bank.example.com --deep --all --banking --ad --cloud --ai --audit
```

### 12.2 Multi-Target Banking Assessment
```bash
qaher -f targets.txt --deep --banking --templates
```

### 12.3 Active Directory Attack
```bash
qaher -t dc.bank.local --ad --deep --pwn --lhost 10.0.0.1
```

### 12.4 Continuous Monitoring
```bash
# Using enterprise mode
qaher --enterprise
# Dashboard at http://localhost:8080
```

### 12.5 Generate Report Only
```bash
qaher --siem json scan_result.json ./reports/
qaher --diff old_scan.json new_scan.json
qaher --sign report.json
```

---

## 13. BEST PRACTICES

1. **Always get written authorization** before testing
2. **Start with stealth mode** (`--stealth`) for initial recon
3. **Use templates** for custom vulnerability checks
4. **Enable AI** for intelligent analysis on complex targets
5. **Generate reports** for compliance documentation
6. **Use distributed scanning** for large-scale assessments
7. **Set rate limits** to avoid DoSing targets
8. **Save scan results** with `-o` flag

---

## 14. LEGAL NOTICE

**Qaher (قاهر) is designed for authorized security testing only.**
Users are responsible for complying with all applicable laws.
Unauthorized use against systems you do not own or have explicit
written permission to test is illegal.

---

# 🌙 الوثائق العربية

---

## ١. المقدمة

**قاهر (Qaher)** — إطار عمل متكامل لاختبار الاختراق البنكي والمؤسسي، صمم ليكون الأقوى في العالم.

### ما الذي يميز قاهر؟
- **98,000+ سطر كود** بلغة Go
- **10 لغات برمجة** (Go, Python, Rust, C, Shell, YAML, وغيرها)
- **75+ وحدة** (بروتوكولات بنكية، ويب، AD، سحابة، IoT)
- **ذكاء اصطناعي** مدمج (Ollama) لتحليل الثغرات وتوليد الـ exploits
- **محرك قوالب YAML** (متوافق مع Nuclei)
- **تقارير PDF** بالعربية والإنجليزية
- **تطبيق سطح مكتب** وواجهة ويب
- **فحص موزع** على عقد متعددة

---

## ٢. متطلبات النظام

| المتطلب | الأدنى | الموصى به |
|---------|--------|-----------|
| النظام | Linux | Kali Linux |
| Go | 1.26+ | 1.26+ |
| الرام | 1 GB | 4 GB+ |
| المساحة | 500 MB | 2 GB |
| الذكاء الاصطناعي | Ollama | GPU |

---

## ٣. التثبيت

### ٣.١ تثبيت سريع
```bash
# الأداة جاهزة كـ binary:
sudo cp alfannan /usr/local/bin/qaher
qaher --version

# أو شغلها مباشرة:
./alfannan
```

### ٣.٢ تشغيل سطح المكتب
```bash
./alfannan --desktop
# أو
qaher --desktop
```
يفتح نافذة تطبيق (Chromium app mode) بدون إطار متصفح.

### ٣.٣ كلمة المرور
```bash
# أول تشغيل يطلب تعيين كلمة مرور:
qaher
# أو يدوياً:
qaher --setup-password
# كلمة المرور الحالية: .......................

```

---

## ٤. البداية السريعة

### فحص ويب أساسي
```bash
qaher -t https://example.com
```

### فحص بنكي كامل
```bash
qaher -t https://example.com --banking --all --deep
```

### هجوم آلي (AutoPwn)
```bash
qaher -t http://target.com --pwn --lhost IP --lport 4444
```

### مع AI
```bash
qaher -t https://example.com --ai
```

### مع القوالب
```bash
qaher -t https://example.com --templates
```

### تطبيق سطح المكتب
```bash
qaher --desktop
```

---

## ٥. دليل الأوامر الكامل

### الأوامر الأساسية

| الأمر | الوظيفة |
|-------|---------|
| `qaher` | القائمة التفاعلية |
| `qaher -t <URL>` | فحص موقع |
| `qaher --web` | واجهة ويب |
| `qaher --desktop` | تطبيق سطح مكتب |
| `qaher --tui` | واجهة طرفية |
| `qaher --ai` | تفعيل الذكاء الاصطناعي |
| `qaher --templates` | تفعيل محرك القوالب |
| `qaher -t <URL> --deep --all` | فحص كامل |
| `qaher -f targets.txt` | أهداف متعددة |

### أعلام الوحدات

| العلم | الوحدة |
|-------|--------|
| `--all` | جميع الوحدات |
| `--api` | فحص API |
| `--jwt` | هجمات JWT |
| `--banking` | بروتوكولات بنكية |
| `--ad` | Active Directory |
| `--cloud` | فحص سحابي |
| `--pwn` | هجوم آلي كامل |
| `--waf-bypass` | تجاوز WAF |
| `--mobile` | فحص تطبيقات الموبايل |
| `--iot` | بروتوكولات IoT |

---

## ٦. الوحدات بالتفصيل

### ٦.١ البروتوكولات البنكية (🏦)

| الوحدة | التغطية |
|--------|---------|
| **ISO 8583** | 128 حقل، 30+ MTI، دعم VISA/Mastercard |
| **ISO 20022** | pacs, camt, pain, reda |
| **الصراف الآلي** | 12 موديل، 21 أمر NDC، 12 هجوم Jackpotting |
| **SWIFT** | SAG/SIB، 25 ضابط CSCF |
| **SAP** | DIAG/RFC، 20+ ثغرة |
| **Oracle TNS** | تعداد SID، استعلامات SQL |
| **HSM** | Thales, Utimaco, Futurex, IBM (50+ أمر) |
| **EMV** | ARQC, ARPC، توليد AC |

### ٦.٢ Active Directory (👥)
- تعداد المستخدمين والحواسيب
- Kerberoasting و AS-REP Roasting
- DCSync و Golden/Silver Ticket
- هجمات الثقة بين الـ domains

### ٦.٣ أمن التطبيقات (🌐)
- OWASP Top 10 كامل
- API (REST, GraphQL, gRPC)
- JWT (تضليل الخوارزميات)
- OAuth 2.0 / OIDC
- WAF Bypass (30+ تقنية)
- Log4Shell (CVE-2021-44228)

---

## ٧. محرك القوالب (YAML)

محرك قوالب متوافق مع Nuclei يكتشف الثغرات عبر ملفات YAML.

### مثال لقالب:
```yaml
id: sqli-check
name: SQL Injection Check
severity: critical
requests:
  - method: GET
    path:
      - "{{BaseURL}}?id=1'"
    matchers:
      - type: regex
        regex: ["SQL syntax.*MySQL", "ORA-[0-9]{5}"]
```

### التشغيل:
```bash
qaher -t https://example.com --templates
# القوالب في مجلد templates/
ls templates/
```

---

## ٨. محرك الذكاء الاصطناعي

قاهر يدمج مع **Ollama** للتحليل الذكي.

### التشغيل:
```bash
# شغل Ollama أولاً:
ollama serve

# ثم شغل قاهر مع AI:
qaher -t https://example.com --ai
```

### القدرات:
- تحليل ذكي للثغرات مع خطة هجوم
- توليد exploits تلقائياً
- Fuzzing ذكي يولد حالات اختبار
- تقارير تنفيذية بالعربية

---

## ٩. التقارير

| النوع | الصيغة | الوصف |
|-------|--------|-------|
| تقرير تنفيذي | PDF | ملخص للإدارة بالعربي/الإنجليزي |
| تقرير فني | PDF | تفاصيل كاملة بالثغرات |
| تقرير الفرق | JSON+HTML | مقارنة فحصين |
| تصدير SIEM | JSON/LEEF/CEF | Splunk, QRadar, Sentinel |

---

## ١٠. أمثلة متقدمة

### فحص بنكي كامل مع AI
```bash
qaher -t bank.example.com --deep --all --banking --ai --audit
```

### هجوم شامل على Active Directory
```bash
qaher -t dc.bank.local --ad --pwn --lhost 10.0.0.1
```

### فحص أهداف متعددة
```bash
qaher -f targets.txt --banking --templates --deep
```

### وضع المؤسسات (Enterprise)
```bash
qaher --enterprise
# لوحة التحكم: http://localhost:8080
```

---

## ١١. أفضل الممارسات

1. **احصل على إذن كتابي** قبل الاختبار
2. **ابدأ بالوضع الخفي** (`--stealth`) للتجسس الأولى
3. **استخدم القوالب** للفحوصات المخصصة
4. **فعّل الذكاء الاصطناعي** للتحليل المتقدم
5. **احفظ النتائج** بـ `-o` للمراجعة
6. **استخدم الفحص الموزع** للمشاريع الكبيرة
7. **اضبط الحدود** لتجنب تعطيل الأنظمة

---

## ١٢. المسؤولية القانونية ⚠️

**قاهر (Qaher) مصمم لاختبار الاختراق المصرح به فقط.**
المستخدم مسؤول عن الامتثال لجميع القوانين.
الاستخدام غير المصرح به ضد أنظمة لا تملكها أو ليس لديك
إذن كتابي صريح لاختبارها غير قانوني.

---

<div align="center">
  <b>Al-Wahsh-Lab | Palestine</b><br/>
  <i>Secure Today, Stronger Tomorrow</i><br/>
  <i>آمن اليوم، أقوى غداً</i><br/><br/>
  <b>Qaher (قاهر) — The Dominator</b>
</div>
