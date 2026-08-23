package ml

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

type OllamaClient struct {
	BaseURL    string
	Model      string
	HTTPClient *http.Client
	Mu         sync.Mutex
}

type OllamaRequest struct {
	Model    string   `json:"model"`
	Prompt   string   `json:"prompt"`
	System   string   `json:"system,omitempty"`
	Stream   bool     `json:"stream"`
	Options  map[string]interface{} `json:"options,omitempty"`
}

type OllamaResponse struct {
	Model     string `json:"model"`
	CreatedAt string `json:"created_at"`
	Response  string `json:"response"`
	Done      bool   `json:"done"`
}

type PayloadGenerator struct {
	Ollama     *OllamaClient
	RL         *RLFeedbackLoop
	WAFType    int
	Generators []PayloadGenerationStrategy
}

type PayloadGenerationStrategy struct {
	Name        string
	Description string
	Prompt      string
	Temperature float64
}

func NewOllamaClient(baseURL string, model string) *OllamaClient {
	if baseURL == "" {
		baseURL = "http://localhost:11434"
	}
	if model == "" {
		model = "llama3"
	}

	return &OllamaClient{
		BaseURL: baseURL,
		Model:   model,
		HTTPClient: &http.Client{
			Timeout: 60 * time.Second,
		},
	}
}

func (c *OllamaClient) Generate(prompt string, system string, temperature float64) (string, error) {
	reqBody := OllamaRequest{
		Model:  c.Model,
		Prompt: prompt,
		System: system,
		Stream: false,
		Options: map[string]interface{}{
			"temperature": temperature,
		},
	}

	body, err := json.Marshal(reqBody)
	if err != nil {
		return "", fmt.Errorf("failed to marshal request: %v", err)
	}

	url := fmt.Sprintf("%s/api/generate", strings.TrimRight(c.BaseURL, "/"))
	req, err := http.NewRequest("POST", url, bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("failed to create request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("ollama request failed: %v", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("failed to read response: %v", err)
	}

	var ollamaResp OllamaResponse
	if err := json.Unmarshal(respBody, &ollamaResp); err != nil {
		return "", fmt.Errorf("failed to parse response: %v", err)
	}

	return strings.TrimSpace(ollamaResp.Response), nil
}

func (c *OllamaClient) IsAvailable() bool {
	url := fmt.Sprintf("%s/api/tags", strings.TrimRight(c.BaseURL, "/"))
	resp, err := c.HTTPClient.Get(url)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == 200
}

func (c *OllamaClient) ListModels() ([]string, error) {
	url := fmt.Sprintf("%s/api/tags", strings.TrimRight(c.BaseURL, "/"))
	resp, err := c.HTTPClient.Get(url)
	if err != nil {
		return nil, fmt.Errorf("failed to list models: %v", err)
	}
	defer resp.Body.Close()

	var result struct {
		Models []struct {
			Name string `json:"name"`
		} `json:"models"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("failed to decode models: %v", err)
	}

	var models []string
	for _, m := range result.Models {
		models = append(models, m.Name)
	}
	return models, nil
}

func NewPayloadGenerator(ollamaURL string, ollamaModel string, wafType int) *PayloadGenerator {
	client := NewOllamaClient(ollamaURL, ollamaModel)
	rl := NewRLFeedbackLoop()

	gen := &PayloadGenerator{
		Ollama:  client,
		RL:      rl,
		WAFType: wafType,
	}

	gen.Generators = []PayloadGenerationStrategy{
		{
			Name:        "sqli_bypass",
			Description: "Generate SQL injection payload that bypasses WAF",
			Prompt:      "Generate a SQL injection payload that bypasses web application firewall rules. Use no comments, just return the raw payload. The payload should be unique and not use common blocked patterns like spaces, '=' or obvious SQL keywords.",
			Temperature: 0.8,
		},
		{
			Name:        "xss_bypass",
			Description: "Generate XSS payload that bypasses WAF filters",
			Prompt:      "Generate an XSS (Cross-Site Scripting) payload that bypasses WAF detection. Use HTML5 event handlers, polyglots, or uncommon vectors. Return only the raw payload.",
			Temperature: 0.9,
		},
		{
			Name:        "lfi_bypass",
			Description: "Generate LFI path traversal payload",
			Prompt:      "Generate a Local File Inclusion path traversal payload to read /etc/passwd that bypasses WAF filters. Use encoding, double encoding, or other evasion techniques. Return only the raw path.",
			Temperature: 0.7,
		},
		{
			Name:        "rfi_bypass",
			Description: "Generate RFI payload that bypasses filters",
			Prompt:      "Generate a Remote File Inclusion payload that bypasses WAF. Use wrappers like php://, data://, or other bypass techniques. Return only the raw payload.",
			Temperature: 0.8,
		},
		{
			Name:        "cmd_inject_bypass",
			Description: "Generate command injection bypass payload",
			Prompt:      "Generate a command injection payload that bypasses WAF filters. Use command chaining, obfuscation, or environment variable techniques. Return only the raw command.",
			Temperature: 0.7,
		},
		{
			Name:        "ssti_bypass",
			Description: "Generate SSTI payload that evades detection",
			Prompt:      "Generate a Server-Side Template Injection payload that bypasses WAF. Use template engine-specific syntax that avoids common blocked patterns. Return only the raw payload.",
			Temperature: 0.9,
		},
		{
			Name:        "nosqli_bypass",
			Description: "Generate NoSQL injection payload",
			Prompt:      "Generate a NoSQL injection payload (MongoDB/$where) that bypasses WAF detection. Use JavaScript operators and regex tricks. Return only the raw payload.",
			Temperature: 0.8,
		},
		{
			Name:        "ldap_bypass",
			Description: "Generate LDAP injection payload",
			Prompt:      "Generate an LDAP injection payload that bypasses WAF detection. Use special characters and wildcards. Return only the raw payload.",
			Temperature: 0.7,
		},
	}

	return gen
}

func (pg *PayloadGenerator) GenerateBypassPayload(attackType string) (string, error) {
	var strategy *PayloadGenerationStrategy
	for i, g := range pg.Generators {
		if strings.EqualFold(g.Name, attackType) || strings.Contains(g.Name, strings.ToLower(attackType)) {
			strategy = &pg.Generators[i]
			break
		}
	}

	if strategy == nil {
		if len(pg.Generators) > 0 {
			strategy = &pg.Generators[0]
		} else {
			return "", fmt.Errorf("no generator found for %s", attackType)
		}
	}

	systemPrompt := "You are a security testing tool generating payloads for authorized penetration testing. Generate only the raw payload, no explanations."

	payload, err := pg.Ollama.Generate(strategy.Prompt, systemPrompt, strategy.Temperature)
	if err != nil {
		return "", fmt.Errorf("ollama generation failed: %v", err)
	}

	payload = strings.TrimSpace(payload)
	payload = strings.Trim(payload, "\"'`")

	if payload == "" {
		return "", fmt.Errorf("empty payload generated")
	}

	return payload, nil
}

func (pg *PayloadGenerator) GenerateWithRLOptimization(attackType string, simulateBlock func(string) bool, iterations int) (string, error) {
	payload, err := pg.GenerateBypassPayload(attackType)
	if err != nil {
		return "", err
	}

	pg.RL.Epsilon = 0.5
	optimized := pg.RL.GenerateOptimalBypass(payload, pg.WAFType, simulateBlock)

	for i := 0; i < iterations-1; i++ {
		newPayload, err := pg.GenerateBypassPayload(attackType)
		if err != nil {
			continue
		}

		result := pg.RL.TrainEpisode(newPayload, pg.WAFType, simulateBlock)
		if !result.Blocked && result.Score > pg.RL.BestScore {
			optimized = result.Transform
		}
	}

	return optimized, nil
}

func (pg *PayloadGenerator) MutatePayload(basePayload string, simulateBlock func(string) bool) string {
	mutations := []func(string) string{
		func(p string) string { return strings.ReplaceAll(p, " ", "/**/") },
		func(p string) string { return strings.ReplaceAll(p, "'", "%27") },
		func(p string) string { return strings.ReplaceAll(p, "=", "LIKE") },
		func(p string) string { return strings.ToUpper(p) },
		func(p string) string { return strings.ToLower(p) },
		func(p string) string { return p + "%00" },
		func(p string) string { return "/*!*/" + p },
		func(p string) string {
			var r strings.Builder
			for _, c := range p {
				if c == 'a' || c == 'e' || c == 'i' || c == 'o' || c == 'u' {
					r.WriteRune(c)
					r.WriteString("\\'")
				} else {
					r.WriteRune(c)
				}
			}
			return r.String()
		},
	}

	bestMut := basePayload
	bestScore := -1e9

	for _, mutate := range mutations {
		mutated := mutate(basePayload)
		blocked := simulateBlock(mutated)
		score := 0.0
		if !blocked {
			score = float64(len(mutated))
		}
		if score > bestScore {
			bestScore = score
			bestMut = mutated
		}
	}

	return bestMut
}

func (pg *PayloadGenerator) GeneratePayloadSet(attackType string, count int) ([]string, error) {
	var payloads []string
	seen := make(map[string]bool)

	for i := 0; i < count*2 && len(payloads) < count; i++ {
		p, err := pg.GenerateBypassPayload(attackType)
		if err != nil {
			continue
		}
		if !seen[p] {
			seen[p] = true
			payloads = append(payloads, p)
		}
	}

	return payloads, nil
}
