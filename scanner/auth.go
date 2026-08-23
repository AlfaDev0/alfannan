package scanner

import (
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"sync"
	"time"

	"alfannan/core"
)

type AuthScanResult struct {
	LoginURL     string            `json:"login_url"`
	LogoutURL    string            `json:"logout_url,omitempty"`
	FormsFound   int               `json:"forms_found"`
	SessionCookie string           `json:"session_cookie,omitempty"`
	LoggedIn     bool              `json:"logged_in"`
	UsernameField string           `json:"username_field,omitempty"`
	PasswordField string           `json:"password_field,omitempty"`
	CSRFField    string            `json:"csrf_field,omitempty"`
	CSRFToken    string            `json:"csrf_token,omitempty"`
	Method       string            `json:"method,omitempty"`
	Action       string            `json:"action,omitempty"`
}

type AuthSession struct {
	Client    *http.Client
	Cookies   []*http.Cookie
	Token     string
	CSRFField string
	mu        sync.Mutex
}

func NewAuthSession() *AuthSession {
	jar, _ := cookiejar.New(nil)
	return &AuthSession{
		Client: &http.Client{
			Jar:     jar,
			Timeout: 15 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 10 {
					return fmt.Errorf("too many redirects")
				}
				return nil
			},
		},
	}
}

func (s *AuthSession) SetCookie(u *url.URL, cookies []*http.Cookie) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Client.Jar.SetCookies(u, cookies)
	s.Cookies = s.Client.Jar.Cookies(u)
}

func DetectLoginForms(target string) []AuthScanResult {
	var results []AuthScanResult
	client := core.NewHTTPClient(10)

	loginPaths := []string{
		"/login", "/signin", "/auth", "/account/login", "/user/login",
		"/admin/login", "/wp-login.php", "/administrator/index.php",
		"/user/signin", "/member/login", "/portal/login",
		"/login.jsp", "/login.aspx", "/login.php",
		"/api/auth/login", "/api/v1/login", "/oauth/authorize",
		"/sso/login", "/Shibboleth.sso/Login",
	}

	for _, path := range loginPaths {
		u := target + path
		req, _ := http.NewRequest("GET", u, nil)
		resp, body, err := client.Do(req)
		if err != nil {
			continue
		}
		resp.Body.Close()
		bodyStr := string(body)

		if resp.StatusCode == 200 || resp.StatusCode == 401 || resp.StatusCode == 403 {
			fields := extractFormFields(bodyStr)
			hasPassword := false
			var userField, passField, csrfField string
			var csrfToken string
			formAction := ""
			formMethod := "POST"

			for _, f := range fields {
				if f.Type == "password" {
					hasPassword = true
					passField = f.Name
				} else if strings.Contains(strings.ToLower(f.Name), "user") ||
					strings.Contains(strings.ToLower(f.Name), "email") ||
					strings.Contains(strings.ToLower(f.Name), "login") {
					userField = f.Name
				} else if strings.Contains(strings.ToLower(f.Name), "csrf") ||
					strings.Contains(strings.ToLower(f.Name), "token") ||
					strings.Contains(strings.ToLower(f.Name), "_token") {
					csrfField = f.Name
					csrfToken = f.Value
				}
				if f.Type == "hidden" && csrfField == "" &&
					(strings.Contains(strings.ToLower(f.Name), "csrf") ||
						strings.Contains(strings.ToLower(f.Name), "token")) {
					csrfField = f.Name
					csrfToken = f.Value
				}
			}

			// Extract form action and method
			formAction = extractFormAction(bodyStr)
			formMethod = extractFormMethod(bodyStr)

			if hasPassword && userField != "" {
				result := AuthScanResult{
					LoginURL:      u,
					FormsFound:    len(fields),
					UsernameField: userField,
					PasswordField: passField,
					CSRFField:     csrfField,
					CSRFToken:     csrfToken,
					Method:        formMethod,
					Action:        formAction,
				}

				// Try login with common creds
				creds := []struct{ u, p string }{
					{"admin", "admin"}, {"admin", "password"}, {"admin", "admin123"},
					{"administrator", "administrator"}, {"user", "user"},
					{"guest", "guest"}, {"root", "root"}, {"test", "test"},
					{"admin", "123456"}, {"admin", "Password1"},
					{"admin", "Passw0rd!"}, {"admin", "letmein"},
				}

				for _, c := range creds {
					session, loggedIn, err := TryLogin(u, userField, passField, c.u, c.p, csrfField, csrfToken, formMethod, formAction)
					if err == nil && loggedIn {
						result.LoggedIn = true
						result.SessionCookie = extractSessionID(session)
						if result.LoggedIn {
							fmt.Printf("  [\033[32m✓\033[0m] LOGIN SUCCESS: %s with %s:%s\n", u, c.u, c.p)
						}
						break
					}
				}

				results = append(results, result)
			}
		}
	}

	return results
}

func TryLogin(loginURL, userField, passField, username, password, csrfField, csrfToken, method, action string) (string, bool, error) {
	client := core.NewHTTPClient(10)

	form := url.Values{}
	form.Set(userField, username)
	form.Set(passField, password)
	if csrfField != "" && csrfToken != "" {
		form.Set(csrfField, csrfToken)
	}

	targetURL := loginURL
	if action != "" && strings.HasPrefix(action, "/") {
		parsed, _ := url.Parse(loginURL)
		targetURL = parsed.Scheme + "://" + parsed.Host + action
	} else if action != "" && strings.HasPrefix(action, "http") {
		targetURL = action
	}

	req, err := http.NewRequest(method, targetURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", false, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, _, err := client.Do(req)
	if err != nil {
		return "", false, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == 302 || resp.StatusCode == 200 {
		// Check for session cookies
		for _, c := range resp.Cookies() {
			if strings.Contains(strings.ToLower(c.Name), "session") ||
				strings.Contains(strings.ToLower(c.Name), "token") ||
				strings.Contains(strings.ToLower(c.Name), "auth") ||
				strings.Contains(strings.ToLower(c.Name), "sid") {
				return fmt.Sprintf("%s=%s", c.Name, c.Value), true, nil
			}
		}
		// If we got a redirect and cookies, consider it a success
		if resp.StatusCode == 302 && len(resp.Cookies()) > 0 {
			c := resp.Cookies()[0]
			return fmt.Sprintf("%s=%s", c.Name, c.Value), true, nil
		}
	}

	return "", false, nil
}

func extractFormFields(html string) []FormField {
	var fields []FormField
	markers := []string{"<input", "<INPUT"}
	for _, marker := range markers {
		idx := 0
		for {
			start := strings.Index(html[idx:], marker)
			if start == -1 {
				break
			}
			start += idx
			end := strings.Index(html[start:], ">")
			if end == -1 {
				break
			}
			tag := html[start : start+end+1]

			f := FormField{}
			f.Name = extractAttr(tag, "name")
			f.Type = extractAttr(tag, "type")
			f.Value = extractAttr(tag, "value")
			if f.Type == "" {
				f.Type = "text"
			}
			if f.Name != "" {
				fields = append(fields, f)
			}

			idx = start + end + 1
		}
	}

	// Also detect textarea
	taMarkers := []string{"<textarea", "<TEXTAREA"}
	for _, marker := range taMarkers {
		idx := 0
		for {
			start := strings.Index(html[idx:], marker)
			if start == -1 {
				break
			}
			start += idx
			end := strings.Index(html[start:], ">")
			if end == -1 {
				break
			}
			tag := html[start : start+end+1]
			f := FormField{Name: extractAttr(tag, "name"), Type: "textarea"}
			if f.Name != "" {
				fields = append(fields, f)
			}
			idx = start + end + 1
		}
	}

	return fields
}

func extractFormAction(html string) string {
	markers := []string{"<form", "<FORM"}
	for _, marker := range markers {
		idx := strings.Index(html, marker)
		if idx != -1 {
			end := strings.Index(html[idx:], ">")
			if end != -1 {
				tag := html[idx : idx+end+1]
				action := extractAttr(tag, "action")
				if action != "" {
					return action
				}
			}
		}
	}
	return ""
}

func extractFormMethod(html string) string {
	markers := []string{"<form", "<FORM"}
	for _, marker := range markers {
		idx := strings.Index(html, marker)
		if idx != -1 {
			end := strings.Index(html[idx:], ">")
			if end != -1 {
				tag := html[idx : idx+end+1]
				method := extractAttr(tag, "method")
				if method != "" {
					return strings.ToUpper(method)
				}
			}
		}
	}
	return "POST"
}

func extractAttr(tag, attr string) string {
	attrLower := strings.ToLower(attr)
	tagLower := strings.ToLower(tag)

	// Find attribute in tag
	patterns := []string{
		fmt.Sprintf(`%s="`, attrLower),
		fmt.Sprintf(`%s='`, attrLower),
		fmt.Sprintf(`%s = "`, attrLower),
		fmt.Sprintf(`%s = '`, attrLower),
	}

	for _, pat := range patterns {
		idx := strings.Index(tagLower, pat)
		if idx != -1 {
			start := idx + len(pat)
			quote := tag[start-1]
			end := strings.Index(tag[start:], string(quote))
			if end != -1 {
				return tag[start : start+end]
			}
		}
	}

	// Unquoted attribute
	pat := fmt.Sprintf(`%s=`, attrLower)
	idx := strings.Index(tagLower, pat)
	if idx != -1 {
		start := idx + len(pat)
		end := strings.Index(tag[start:], " ")
		if end == -1 {
			end = strings.Index(tag[start:], ">")
		}
		if end != -1 {
			return strings.TrimSpace(tag[start : start+end])
		}
	}

	return ""
}

func extractSessionID(sessionStr string) string {
	parts := strings.SplitN(sessionStr, "=", 2)
	if len(parts) == 2 {
		return parts[1][:min(len(parts[1]), 32)]
	}
	return sessionStr[:min(len(sessionStr), 32)]
}
