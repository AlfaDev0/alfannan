package core

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"time"
)

type AIEngine struct {
	Endpoint string
	Model    string
	Enabled  bool
	client   *http.Client
}

type OllamaRequest struct {
	Model    string    `json:"model"`
	Messages []Message `json:"messages"`
	Stream   bool      `json:"stream"`
}

type Message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type OllamaResponse struct {
	Message Message `json:"message"`
	Done    bool    `json:"done"`
}

var GlobalAI *AIEngine

func init() {
	GlobalAI = &AIEngine{
		Endpoint: "http://localhost:11434",
		Model:    "llama3",
		Enabled:  false,
		client: &http.Client{
			Timeout: 120 * time.Second,
		},
	}
}

func (ai *AIEngine) CheckOllama() bool {
	resp, err := ai.client.Get(ai.Endpoint + "/api/tags")
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == 200
}

func (ai *AIEngine) PullModel(model string) error {
	fmt.Printf("  [Qaher AI] Pulling model %s... (this may take a while)\n", model)
	body := map[string]string{"name": model}
	data, _ := json.Marshal(body)
	resp, err := ai.client.Post(ai.Endpoint+"/api/pull", "application/json", bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("cannot pull model: %v", err)
	}
	defer resp.Body.Close()

	decoder := json.NewDecoder(resp.Body)
	for {
		var status map[string]interface{}
		if err := decoder.Decode(&status); err != nil {
			break
		}
		if s, ok := status["status"]; ok {
			fmt.Printf("\r  [Qaher AI] %s", s)
		}
		if done, ok := status["completed"]; ok && done.(bool) {
			break
		}
	}
	fmt.Println()
	return nil
}

func (ai *AIEngine) Analyze(target string, findings []string) (string, error) {
	if !ai.Enabled {
		return "", fmt.Errorf("AI engine not enabled")
	}

	prompt := fmt.Sprintf(`You are Qaher AI, an elite penetration testing AI assistant. 
Analyze the following scan results for target %s and provide:
1. A prioritized attack plan (most critical first)
2. Recommended exploit techniques
3. Potential business impact
4. Specific CVEs or attack vectors to try

Findings:
%s

Provide your analysis in a clear, structured format.`, target, strings.Join(findings, "\n"))

	reqBody := OllamaRequest{
		Model: ai.Model,
		Messages: []Message{
			{Role: "system", Content: "You are Qaher (قاهر), an elite cybersecurity AI assistant. Respond in a mix of English and Arabic."},
			{Role: "user", Content: prompt},
		},
		Stream: false,
	}

	data, _ := json.Marshal(reqBody)
	resp, err := ai.client.Post(ai.Endpoint+"/api/chat", "application/json", bytes.NewReader(data))
	if err != nil {
		return "", fmt.Errorf("AI request failed: %v", err)
	}
	defer resp.Body.Close()

	var result OllamaResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return "", fmt.Errorf("AI response parse failed: %v", err)
	}

	return result.Message.Content, nil
}

func (ai *AIEngine) GenerateExploit(target string, vulnType string, details string) (string, error) {
	if !ai.Enabled {
		return "", fmt.Errorf("AI engine not enabled")
	}

	prompt := fmt.Sprintf(`Generate a working exploit for the following:
Target: %s
Vulnerability Type: %s
Details: %s

Provide the exploit code (Python/Go/Bash) with explanation.`, target, vulnType, details)

	reqBody := OllamaRequest{
		Model: ai.Model,
		Messages: []Message{
			{Role: "system", Content: "You are Qaher exploit generator AI. Provide working exploit code only."},
			{Role: "user", Content: prompt},
		},
		Stream: false,
	}

	data, _ := json.Marshal(reqBody)
	resp, err := ai.client.Post(ai.Endpoint+"/api/chat", "application/json", bytes.NewReader(data))
	if err != nil {
		return "", fmt.Errorf("exploit generation failed: %v", err)
	}
	defer resp.Body.Close()

	var result OllamaResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return "", fmt.Errorf("AI response parse failed: %v", err)
	}

	return result.Message.Content, nil
}

func (ai *AIEngine) SmartFuzz(target string, endpoints []string) ([]string, error) {
	if !ai.Enabled {
		return nil, fmt.Errorf("AI engine not enabled")
	}

	prompt := fmt.Sprintf(`Based on these endpoints from %s:
%s

Generate the most promising fuzzing payloads and attack vectors. Focus on:
1. API parameter fuzzing
2. Authentication bypass attempts
3. Injection points
4. Business logic flaws

Return only the top 10 most promising test cases.`, target, strings.Join(endpoints, "\n"))

	reqBody := OllamaRequest{
		Model: ai.Model,
		Messages: []Message{
			{Role: "system", Content: "You are Qaher fuzzing AI. Generate precise, high-impact test cases."},
			{Role: "user", Content: prompt},
		},
		Stream: false,
	}

	data, _ := json.Marshal(reqBody)
	resp, err := ai.client.Post(ai.Endpoint+"/api/chat", "application/json", bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("AI fuzz generation failed: %v", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(resp.Body)
	return strings.Split(string(body), "\n"), nil
}

func (ai *AIEngine) Enable() {
	ai.Enabled = true
	if !ai.CheckOllama() {
		fmt.Printf("  %s[Qaher AI] Ollama not running. Start with: ollama serve%s\n", Yellow, Reset)
		ai.Enabled = false
		return
	}
	fmt.Printf("  %s[Qaher AI] Connected to Ollama at %s%s\n", Green, ai.Endpoint, Reset)

	model := "llama3"
	cmd := exec.Command("ollama", "list")
	out, _ := cmd.Output()
	if !strings.Contains(string(out), model) {
		ai.PullModel(model)
	}
	ai.Model = model
	fmt.Printf("  %s[Qaher AI] Using model: %s%s\n", Cyan, ai.Model, Reset)
}

func PrintAIStatus() {
	fmt.Printf("\n  %sQaher AI Engine%s\n", Bold+Cyan, Reset)
	fmt.Printf("  %s\n", strings.Repeat("═", 50))
	if GlobalAI.Enabled {
		fmt.Printf("  Status:  %sACTIVE%s\n", Green, Reset)
		fmt.Printf("  Model:   %s%s%s\n", Cyan, GlobalAI.Model, Reset)
	} else {
		fmt.Printf("  Status:  %sDISABLED%s\n", Yellow, Reset)
		fmt.Printf("  %sEnable with: --ai or set AI.Enabled=true%s\n", BrightBlack, Reset)
	}
	fmt.Println()
}
