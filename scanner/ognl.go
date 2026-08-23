package scanner

import (
	"fmt"
	"net/http"
	"strings"
	"time"
)

type OGNLResult struct {
	URL      string `json:"url"`
	Param    string `json:"param"`
	Payload  string `json:"payload"`
	Detected bool   `json:"detected"`
	Evidence string `json:"evidence,omitempty"`
	Engine   string `json:"engine"`
}

var ognlParams = []string{
	"name", "user", "username", "input", "data", "field",
	"value", "param", "class", "action", "form", "page",
	"template", "view", "lang", "language", "locale",
	"message", "error", "message", "title",
}

var ognlPayloads = []struct {
	engine   string
	payload  string
	search   string
}{
	{"OGNL", "${100*100}", "10000"},
	{"OGNL", "%{100*100}", "10000"},
	{"OGNL", "${#foo=100*100}", "10000"},
	{"OGNL", "${\"foo\"}", "foo"},
	{"OGNL", "%{\"foo\"}", "foo"},
	{"Struts2/OGNL", "%{2*2}", "4"},
	{"Struts2/OGNL", "${2*2}", "4"},
	{"Struts2/OGNL", "%{#a=100*100,#a}", "10000"},
	{"Spring EL", "${7*7}", "49"},
	{"Spring EL", "#{7*7}", "49"},
	{"Spring EL", "${T(java.lang.Math).abs(-42)}", "42"},
	{"Spring EL", "#{T(java.lang.Math).abs(-42)}", "42"},
	{"Spring EL", "${@java.lang.Runtime@getRuntime()}", "Runtime"},
	{"Expression Language", "${request}", "request"},
	{"Expression Language", "${session}", "session"},
	{"Expression Language", "${application}", "application"},
}

func DetectOGNL(target string, timeout int) []OGNLResult {
	var results []OGNLResult
	client := &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	seen := make(map[string]bool)

	for _, param := range ognlParams {
		for _, test := range ognlPayloads {
			key := param + "|" + test.payload
			if seen[key] {
				continue
			}
			seen[key] = true

			testURL := fmt.Sprintf("%s?%s=%s", target, param, test.payload)
			req, err := http.NewRequest("GET", testURL, nil)
			if err != nil {
				continue
			}
			req.Header.Set("User-Agent", "Mozilla/5.0")

			resp, err := client.Do(req)
			if err != nil {
				continue
			}

			body := make([]byte, 4096)
			n, _ := resp.Body.Read(body)
			resp.Body.Close()
			bodyStr := string(body[:n])

			detected := false

			if test.search != "" && strings.Contains(bodyStr, test.search) {
				detected = true
			}

			errorIndicators := []string{
				"java.lang.", "ognl.", "OgnlException",
				"MethodFailedException", "ExpressionParser",
				"SpelEvaluationException", "ELException",
				"javax.el.", "org.apache.el",
				"TemplateSyntaxException", "freemarker",
				"velocity", "TemplateException",
			}
			for _, ind := range errorIndicators {
				if strings.Contains(bodyStr, ind) {
					detected = true
					break
				}
			}

			if detected {
				results = append(results, OGNLResult{
					URL:      target,
					Param:    param,
					Payload:  test.payload,
					Detected: true,
					Evidence: fmt.Sprintf("Engine: %s | Expression evaluated in response", test.engine),
					Engine:   test.engine,
				})
				break
			}
		}
		if len(results) > 0 {
			break
		}
	}

	return results
}
