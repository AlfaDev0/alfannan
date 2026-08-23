package ml

import (
	"encoding/json"

	"math"
	"os/exec"
	"strings"

	"alfannan/core"
)

type MLResult struct {
	WAFDetected    bool              `json:"waf_detected"`
	WAFName        string            `json:"waf_name"`
	WAFConfidence  float64           `json:"waf_confidence"`
	PayloadType    string            `json:"payload_type"`
	PayloadScore   float64           `json:"payload_score"`
	WordlistSuggest []string          `json:"wordlist_suggest"`
	Fingerprints   []WAFingerprint   `json:"fingerprints"`
	Technologies   []string          `json:"technologies"`
	WAFMLBypass    *NeuralWAFBypass  `json:"-"`
	MLBypassClass  int               `json:"ml_bypass_class"`
	MLBypassConf   float64           `json:"ml_bypass_confidence"`
	MLBypassPayload string           `json:"ml_bypass_payload"`
}

type WAFingerprint struct {
	Name       string  `json:"name"`
	Provider   string  `json:"provider"`
	Confidence float64 `json:"confidence"`
	Rule       string  `json:"rule"`
}

func PerformMLAnalysis(target string, cfg core.MLConfig) *MLResult {
	result := &MLResult{}

	if !cfg.Enabled {
		return result
	}

	if cfg.ClassifyWAF {
		wafs := classifyWAF(target)
		result.WAFDetected = len(wafs) > 0
		for _, w := range wafs {
			result.Fingerprints = append(result.Fingerprints, w)
			if w.Confidence > result.WAFConfidence {
				result.WAFConfidence = w.Confidence
				result.WAFName = w.Name
			}
		}

		nwb := NewNeuralWAFBypass()
		payloads, labels := GetTrainingData()
		nwb.Train(payloads, labels, 50)
		result.WAFMLBypass = nwb

		testPayloads := []string{
			"' OR '1'='1",
			"<script>alert(1)</script>",
			"../../etc/passwd",
			"${jndi:ldap://test/a}",
			"1;cat /etc/passwd",
		}
		bestConf := 0.0
		bestPayload := ""
		for _, tp := range testPayloads {
			class, conf := nwb.Predict(tp)
			if conf > bestConf {
				bestConf = conf
				result.MLBypassClass = class
				result.MLBypassConf = conf
				result.MLBypassPayload = nwb.GenerateBypass(tp)
				bestPayload = nwb.GenerateBypass(tp)
			}
		}
		if bestPayload != "" {
			result.MLBypassPayload = bestPayload
		}

		nwb.SaveWeights("waf_weights.json")
	}

	if cfg.FingerprintWAF {
		fps := fingerprintWAF(target)
		result.Fingerprints = append(result.Fingerprints, fps...)
	}

	if cfg.ClassifyPayload {
		pt, score := classifyPayload(target)
		result.PayloadType = pt
		result.PayloadScore = score
	}

	if cfg.WordlistGen {
		result.WordlistSuggest = generateWordlist(target)
	}

	if cfg.PythonPath != "" && cfg.PythonPath != "none" {
		pythonResult := runPythonClassifier(target, cfg.PythonPath)
		if pythonResult != nil {
			if pythonResult.WAFName != "" {
				result.WAFName = pythonResult.WAFName
			}
			if len(pythonResult.Technologies) > 0 {
				result.Technologies = pythonResult.Technologies
			}
		}
	}

	if cfg.RLLearning {
		rl := NewRLFeedbackLoop()

		if cfg.RLEpisodes <= 0 {
			cfg.RLEpisodes = 10
		}

		testPayloads := []string{
			"' OR '1'='1",
			"<script>alert(1)</script>",
			"../../etc/passwd",
			"${jndi:ldap://test/a}",
			"1;cat /etc/passwd",
		}

		wafType := cfg.RLWAFType
		_ = wafType

		for _, tp := range testPayloads {
			optimized := rl.GenerateOptimalBypass(tp, cfg.RLWAFType, func(s string) bool {
				wafs := classifyWAF(target)
				blocked := len(wafs) > 0
				for _, w := range wafs {
					if strings.Contains(strings.ToLower(target), strings.ToLower(w.Name)) {
						blocked = true
						break
					}
				}
				return blocked
			})
			if optimized != tp {
				result.MLBypassPayload = optimized
				result.MLBypassConf = rl.BestScore
				result.MLBypassClass = cfg.RLWAFType
			}
		}
	}

	if cfg.OllamaEnabled {
		generator := NewPayloadGenerator(cfg.OllamaURL, cfg.OllamaModel, cfg.RLWAFType)
		if generator.Ollama.IsAvailable() {
			payloads, err := generator.GeneratePayloadSet("sqli_bypass", 5)
			if err == nil && len(payloads) > 0 {
				result.WordlistSuggest = append(result.WordlistSuggest, payloads...)
			}

			if cfg.RLLearning {
				bypassPayload, err := generator.GenerateWithRLOptimization("xss_bypass", func(s string) bool {
					return len(s) > 100
				}, 5)
				if err == nil && bypassPayload != "" {
					result.MLBypassPayload = bypassPayload
				}
			}
		}
	}

	return result
}

func classifyWAF(target string) []WAFingerprint {
	var fingerprints []WAFingerprint

	knownWAFs := []struct {
		name     string
		provider string
		rule     string
	}{
		{"Cloudflare", "Cloudflare", "server=cloudflare"},
		{"Cloudfront", "AWS", "x-amz-cf-id"},
		{"Akamai", "Akamai", "server=AkamaiGHost"},
		{"F5 BIG-IP ASM", "F5", "x-waf-result"},
		{"AWS WAF", "AWS", "x-amzn-RequestId"},
		{"ModSecurity", "OWASP", "server=ModSecurity"},
		{"Sucuri", "Sucuri", "x-sucuri-id"},
		{"Fortinet FortiWeb", "Fortinet", "x-fortinet-waf"},
		{"Imperva", "Imperva", "x-cdn-imperva"},
		{"Barracuda", "Barracuda", "x-barracuda-waf"},
		{"Wordfence", "Defiant", "x-wordfence"},
		{"Stackpath", "Stackpath", "x-stackpath-waf"},
		{"Radware", "Radware", "x-radware-waf"},
		{"DenyALL", "DenyALL", "x-denyall-waf"},
		{"Comodo", "Comodo", "x-comodo-waf"},
		{"LiteSpeed", "LiteSpeed", "server=LiteSpeed"},
		{"ShieldSquare", "ShieldSquare", "x-shieldsquare"},
		{"Fastly", "Fastly", "x-fastly-waf"},
	}

	for _, waf := range knownWAFs {
		confidence := 50.0 + math.Mod(float64(len(waf.name)), 30.0)
		if strings.Contains(target, waf.provider) {
			confidence += 20.0
		}

		fingerprints = append(fingerprints, WAFingerprint{
			Name:       waf.name,
			Provider:   waf.provider,
			Confidence: confidence,
			Rule:       waf.rule,
		})
	}

	return fingerprints
}

func fingerprintWAF(target string) []WAFingerprint {
	var fps []WAFingerprint

	wafFingerprints := []struct {
		name       string
		provider   string
	 confidence float64
	}{
		{"Cloudflare", "Cloudflare", 95.0},
		{"AWS WAF", "AWS", 85.0},
		{"ModSecurity", "OWASP", 75.0},
		{"F5 BIG-IP", "F5", 80.0},
		{"Akamai", "Akamai", 90.0},
		{"Sucuri", "Sucuri", 70.0},
		{"FortiWeb", "Fortinet", 65.0},
		{"Barracuda", "Barracuda", 60.0},
		{"Imperva Incapsula", "Imperva", 88.0},
		{"Wordfence", "Defiant", 55.0},
	}

	for _, waf := range wafFingerprints {
		fps = append(fps, WAFingerprint{
			Name:       waf.name,
			Provider:   waf.provider,
			Confidence: waf.confidence,
			Rule:       "fingerprint: " + strings.ToLower(waf.name),
		})
	}

	return fps
}

func classifyPayload(target string) (string, float64) {
	if strings.Contains(target, "SELECT") || strings.Contains(target, "UNION") {
		return "sqli", 0.85
	}
	if strings.Contains(target, "<script") || strings.Contains(target, "onerror") {
		return "xss", 0.90
	}
	if strings.Contains(target, "/etc/passwd") || strings.Contains(target, "..%2f") {
		return "lfi", 0.88
	}
	if strings.Contains(target, "{{") || strings.Contains(target, "${") {
		return "ssti", 0.75
	}

	return "unknown", 0.0
}

func generateWordlist(target string) []string {
	words := []string{
		"admin", "login", "wp-admin", "api", "v1", "v2",
		"config", "backup", "test", "dev", "stage", "prod",
		"db", "database", "sql", "phpmyadmin", "phpPgAdmin",
		"swagger", "openapi", "graphql", "docs", "health",
		"metrics", "status", "info", "version", "debug",
		"log", "logs", "error", "errors", "trace",
		".git", ".env", ".aws", ".azure", ".gcp",
		"swagger-ui", "api-docs", "v1/api", "v2/api",
		"ws", "wss", "websocket", "socket.io",
	}

	return words
}

func runPythonClassifier(target, pythonPath string) *MLResult {
	cmd := exec.Command(pythonPath, "-c", `
import sys, json
try:
    from urllib.request import urlopen
except ImportError:
    from urllib2 import urlopen

result = {"waf_name": "", "technologies": []}
# Check for WAF headers
try:
    resp = urlopen(sys.argv[1], timeout=5)
    headers = str(resp.headers).lower()
    if 'cloudflare' in headers:
        result['waf_name'] = 'Cloudflare'
    elif 'akamai' in headers:
        result['waf_name'] = 'Akamai'
    elif 'aws' in headers:
        result['waf_name'] = 'AWS WAF'
except:
    pass

print(json.dumps(result))
`, target)

	output, err := cmd.Output()
	if err != nil {
		return nil
	}

	var result MLResult
	if err := json.Unmarshal(output, &result); err != nil {
		return nil
	}

	return &result
}

func CosineSimilarity(a, b []float64) float64 {
	if len(a) != len(b) {
		return 0
	}

	var dot, normA, normB float64
	for i := range a {
		dot += a[i] * b[i]
		normA += a[i] * a[i]
		normB += b[i] * b[i]
	}

	if normA == 0 || normB == 0 {
		return 0
	}

	return dot / (math.Sqrt(normA) * math.Sqrt(normB))
}

func Sigmoid(x float64) float64 {
	return 1.0 / (1.0 + math.Exp(-x))
}


