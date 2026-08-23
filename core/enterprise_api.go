package core

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type EnterpriseAPI struct {
	mux *http.ServeMux
}

var EnterpriseAPIMux *http.ServeMux

func NewEnterpriseAPI() *EnterpriseAPI {
	api := &EnterpriseAPI{mux: http.NewServeMux()}
	EnterpriseAPIMux = api.mux
	api.registerRoutes()
	api.registerEnterpriseProjectRoutes()
	RegisterBankingAPIRoutes()
	RegisterEnterpriseAPIRoutes()
	InitProjectManager()
	InitScheduler()
	InitWebhookManager()
	InitJiraIntegration()
	InitServiceNowIntegration()
	InitK8sAdmissionController()
	InitIaCScanner()
	InitVulnManager()
	api.registerEnterpriseCloudRoutes()
	api.registerEnterpriseVulnRoutes()
	return api
}

func (ea *EnterpriseAPI) registerRoutes() {
	// Auth
	ea.mux.HandleFunc("/api/v1/auth/login", ea.handleLogin)
	ea.mux.HandleFunc("/api/v1/auth/logout", ea.handleLogout)
	ea.mux.HandleFunc("/api/v1/auth/verify", ea.handleVerify)
	ea.mux.HandleFunc("/api/v1/auth/status", ea.handleAuthStatus)

	// Users
	ea.mux.HandleFunc("/api/v1/users", ea.handleUsers)
	ea.mux.HandleFunc("/api/v1/users/", ea.handleUserByID)
	ea.mux.HandleFunc("/api/v1/users/me", ea.handleMe)

	// Teams
	ea.mux.HandleFunc("/api/v1/teams", ea.handleTeams)
	ea.mux.HandleFunc("/api/v1/teams/", ea.handleTeamByID)

	// Clients
	ea.mux.HandleFunc("/api/v1/clients", ea.handleClients)
	ea.mux.HandleFunc("/api/v1/clients/", ea.handleClientByID)

	// Audit
	ea.mux.HandleFunc("/api/v1/audit", ea.handleAudit)
	ea.mux.HandleFunc("/api/v1/audit/search", ea.handleAuditSearch)
	ea.mux.HandleFunc("/api/v1/audit/stats", ea.handleAuditStats)
	ea.mux.HandleFunc("/api/v1/audit/export", ea.handleAuditExport)

	// Policies
	ea.mux.HandleFunc("/api/v1/policies", ea.handlePolicies)
	ea.mux.HandleFunc("/api/v1/policies/", ea.handlePolicyByID)
	ea.mux.HandleFunc("/api/v1/policies/templates", ea.handlePolicyTemplates)

	// Compliance
	ea.mux.HandleFunc("/api/v1/compliance", ea.handleCompliance)
	ea.mux.HandleFunc("/api/v1/compliance/", ea.handleComplianceByStandard)
	ea.mux.HandleFunc("/api/v1/compliance/report", ea.handleComplianceReport)

	// Sessions
	ea.mux.HandleFunc("/api/v1/sessions", ea.handleSessions)
	ea.mux.HandleFunc("/api/v1/sessions/", ea.handleSessionByID)

	// Dashboard
	ea.mux.HandleFunc("/api/v1/dashboard", ea.handleDashboard)
	ea.mux.HandleFunc("/api/v1/health", ea.handleHealth)
}

func (ea *EnterpriseAPI) Handler() http.Handler {
	return ea.mux
}

func (ea *EnterpriseAPI) writeJSON(w http.ResponseWriter, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(data)
}

func (ea *EnterpriseAPI) writeError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func (ea *EnterpriseAPI) authenticate(r *http.Request) (*User, error) {
	token := r.Header.Get("Authorization")
	if strings.HasPrefix(token, "Bearer ") {
		token = token[7:]
	}
	return AuthMiddleware(token)
}

func (ea *EnterpriseAPI) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		ea.writeError(w, 405, "method not allowed")
		return
	}

	var creds struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&creds); err != nil {
		ea.writeError(w, 400, "invalid request")
		return
	}

	user, token, err := GlobalAuth.Authenticate(creds.Username, creds.Password)
	if err != nil {
		ea.writeError(w, 401, "invalid credentials")
		return
	}

	GlobalAuditLog.Log(EventLogin, user.ID, user.Username, "", "Login successful", "info")

	ea.writeJSON(w, map[string]interface{}{
		"token":   token,
		"user":    user,
		"message": "authenticated",
	})
}

func (ea *EnterpriseAPI) handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		ea.writeError(w, 405, "method not allowed")
		return
	}

	token := r.Header.Get("Authorization")
	if strings.HasPrefix(token, "Bearer ") {
		token = token[7:]
	}
	GlobalAuth.RevokeJWT(token)

	ea.writeJSON(w, map[string]string{"message": "logged out"})
}

func (ea *EnterpriseAPI) handleVerify(w http.ResponseWriter, r *http.Request) {
	user, err := ea.authenticate(r)
	if err != nil {
		ea.writeError(w, 401, "unauthorized")
		return
	}
	ea.writeJSON(w, map[string]interface{}{"valid": true, "user": user})
}

func (ea *EnterpriseAPI) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	userCount := len(GlobalAuth.ListUsers())
	teamCount := len(GlobalAuth.ListTeams())
	clientCount := len(GlobalAuth.ListClients())

	ea.writeJSON(w, map[string]interface{}{
		"users":  userCount,
		"teams":  teamCount,
		"clients": clientCount,
		"version": Version,
	})
}

func (ea *EnterpriseAPI) handleMe(w http.ResponseWriter, r *http.Request) {
	user, err := ea.authenticate(r)
	if err != nil {
		ea.writeError(w, 401, "unauthorized")
		return
	}

	if r.Method == "GET" {
		ea.writeJSON(w, user)
		return
	}

	if r.Method == "PUT" {
		var updates map[string]string
		json.NewDecoder(r.Body).Decode(&updates)
		_ = updates
		ea.writeJSON(w, map[string]string{"message": "user updated"})
		return
	}

	ea.writeError(w, 405, "method not allowed")
}

func (ea *EnterpriseAPI) handleUsers(w http.ResponseWriter, r *http.Request) {
	_, err := ea.authenticate(r)
	if err != nil {
		ea.writeError(w, 401, "unauthorized")
		return
	}

	if r.Method == "GET" {
		users := GlobalAuth.ListUsers()
		ea.writeJSON(w, users)
		return
	}

	if r.Method == "POST" {
		var input struct {
			Username string `json:"username"`
			Email    string `json:"email"`
			Password string `json:"password"`
			Role     string `json:"role"`
		}
		if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
			ea.writeError(w, 400, "invalid request")
			return
		}
		roleMap := map[string]UserRole{"viewer": RoleViewer, "analyst": RoleAnalyst, "operator": RoleOperator, "admin": RoleAdmin, "superadmin": RoleSuperAdmin}
		role := roleMap[strings.ToLower(input.Role)]
		user, err := GlobalAuth.CreateUser(input.Username, input.Email, input.Password, role, "")
		if err != nil {
			ea.writeError(w, 400, err.Error())
			return
		}
		GlobalAuditLog.Log(EventUserCreate, user.ID, user.Username, "", "User created: "+user.Username, "medium")
		ea.writeJSON(w, user)
		return
	}

	ea.writeError(w, 405, "method not allowed")
}

func (ea *EnterpriseAPI) handleUserByID(w http.ResponseWriter, r *http.Request) {
	_, err := ea.authenticate(r)
	if err != nil {
		ea.writeError(w, 401, "unauthorized")
		return
	}

	id := strings.TrimPrefix(r.URL.Path, "/api/v1/users/")
	user := GlobalAuth.GetUser(id)
	if user == nil {
		ea.writeError(w, 404, "user not found")
		return
	}

	if r.Method == "GET" {
		ea.writeJSON(w, user)
		return
	}

	if r.Method == "DELETE" {
		GlobalAuth.DeleteUser(id)
		ea.writeJSON(w, map[string]string{"message": "user deleted"})
		return
	}

	ea.writeError(w, 405, "method not allowed")
}

func (ea *EnterpriseAPI) handleTeams(w http.ResponseWriter, r *http.Request) {
	_, err := ea.authenticate(r)
	if err != nil {
		ea.writeError(w, 401, "unauthorized")
		return
	}

	if r.Method == "GET" {
		teams := GlobalAuth.ListTeams()
		ea.writeJSON(w, teams)
		return
	}

	if r.Method == "POST" {
		var input struct {
			Name string `json:"name"`
			Description string `json:"description"`
		}
		if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
			ea.writeError(w, 400, "invalid request")
			return
		}
		team, err := GlobalAuth.CreateTeam(input.Name, input.Description, "")
		if err != nil {
			ea.writeError(w, 400, err.Error())
			return
		}
		ea.writeJSON(w, team)
		return
	}

	ea.writeError(w, 405, "method not allowed")
}

func (ea *EnterpriseAPI) handleTeamByID(w http.ResponseWriter, r *http.Request) {
	_, err := ea.authenticate(r)
	if err != nil {
		ea.writeError(w, 401, "unauthorized")
		return
	}

	id := strings.TrimPrefix(r.URL.Path, "/api/v1/teams/")
	team := GlobalAuth.GetTeam(id)
	if team == nil {
		ea.writeError(w, 404, "team not found")
		return
	}

	if r.Method == "GET" {
		ea.writeJSON(w, team)
		return
	}

	if r.Method == "POST" && strings.Contains(r.URL.Path, "/members") {
		var input struct {
			UserID string `json:"user_id"`
		}
		json.NewDecoder(r.Body).Decode(&input)
		GlobalAuth.AddUserToTeam(input.UserID, id)
		ea.writeJSON(w, map[string]string{"message": "user added to team"})
		return
	}

	ea.writeError(w, 405, "method not allowed")
}

func (ea *EnterpriseAPI) handleClients(w http.ResponseWriter, r *http.Request) {
	_, err := ea.authenticate(r)
	if err != nil {
		ea.writeError(w, 401, "unauthorized")
		return
	}

	if r.Method == "GET" {
		clients := GlobalAuth.ListClients()
		ea.writeJSON(w, clients)
		return
	}

	if r.Method == "POST" {
		var input struct {
			Name         string   `json:"name"`
			Industry     string   `json:"industry"`
			ContactEmail string   `json:"contact_email"`
			ComplianceReqs []string `json:"compliance_reqs"`
		}
		if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
			ea.writeError(w, 400, "invalid request")
			return
		}
		client, err := GlobalAuth.CreateClient(input.Name, input.Industry, input.ContactEmail, "", input.ComplianceReqs)
		if err != nil {
			ea.writeError(w, 400, err.Error())
			return
		}
		ea.writeJSON(w, client)
		return
	}

	ea.writeError(w, 405, "method not allowed")
}

func (ea *EnterpriseAPI) handleClientByID(w http.ResponseWriter, r *http.Request) {
	_, err := ea.authenticate(r)
	if err != nil {
		ea.writeError(w, 401, "unauthorized")
		return
	}

	id := strings.TrimPrefix(r.URL.Path, "/api/v1/clients/")
	client := GlobalAuth.GetClient(id)
	if client == nil {
		ea.writeError(w, 404, "client not found")
		return
	}

	if r.Method == "GET" {
		ea.writeJSON(w, client)
		return
	}

	ea.writeError(w, 405, "method not allowed")
}

func (ea *EnterpriseAPI) handleAudit(w http.ResponseWriter, r *http.Request) {
	_, err := ea.authenticate(r)
	if err != nil {
		ea.writeError(w, 401, "unauthorized")
		return
	}

	countStr := r.URL.Query().Get("count")
	count := 50
	if c, err := strconv.Atoi(countStr); err == nil && c > 0 {
		count = c
	}

	events := GlobalAuditLog.Recent(count)
	ea.writeJSON(w, events)
}

func (ea *EnterpriseAPI) handleAuditSearch(w http.ResponseWriter, r *http.Request) {
	_, err := ea.authenticate(r)
	if err != nil {
		ea.writeError(w, 401, "unauthorized")
		return
	}
	q := r.URL.Query().Get("q")
	results := GlobalAuditLog.Search(q)
	ea.writeJSON(w, results)
}

func (ea *EnterpriseAPI) handleAuditStats(w http.ResponseWriter, r *http.Request) {
	_, err := ea.authenticate(r)
	if err != nil {
		ea.writeError(w, 401, "unauthorized")
		return
	}
	stats := GlobalAuditLog.Stats()
	ea.writeJSON(w, stats)
}

func (ea *EnterpriseAPI) handleAuditExport(w http.ResponseWriter, r *http.Request) {
	_, err := ea.authenticate(r)
	if err != nil {
		ea.writeError(w, 401, "unauthorized")
		return
	}

	path := "/tmp/alfannan_audit_export.json"
	GlobalAuditLog.Export(path)
	ea.writeJSON(w, map[string]string{"exported": path})
}

func (ea *EnterpriseAPI) handlePolicies(w http.ResponseWriter, r *http.Request) {
	_, err := ea.authenticate(r)
	if err != nil {
		ea.writeError(w, 401, "unauthorized")
		return
	}

	if r.Method == "GET" {
		policies := GlobalPolicies.List()
		ea.writeJSON(w, policies)
		return
	}

	if r.Method == "POST" {
		var input struct {
			Name        string `json:"name"`
			Description string `json:"description"`
			ClientID    string `json:"client_id"`
			TemplateID  string `json:"template_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
			ea.writeError(w, 400, "invalid request")
			return
		}

		var policy *ScanPolicy
		if input.TemplateID != "" {
			policy = GlobalPolicies.CreateFromTemplate(input.Name, input.TemplateID)
		} else {
			policy = GlobalPolicies.Create(input.Name, input.Description, input.ClientID, "api")
		}
		ea.writeJSON(w, policy)
		return
	}

	ea.writeError(w, 405, "method not allowed")
}

func (ea *EnterpriseAPI) handlePolicyByID(w http.ResponseWriter, r *http.Request) {
	_, err := ea.authenticate(r)
	if err != nil {
		ea.writeError(w, 401, "unauthorized")
		return
	}

	id := strings.TrimPrefix(r.URL.Path, "/api/v1/policies/")
	policy := GlobalPolicies.Get(id)
	if policy == nil {
		ea.writeError(w, 404, "policy not found")
		return
	}

	if r.Method == "GET" {
		ea.writeJSON(w, policy)
		return
	}

	if r.Method == "DELETE" {
		GlobalPolicies.Delete(id)
		ea.writeJSON(w, map[string]string{"message": "policy deleted"})
		return
	}

	ea.writeError(w, 405, "method not allowed")
}

func (ea *EnterpriseAPI) handlePolicyTemplates(w http.ResponseWriter, r *http.Request) {
	_, err := ea.authenticate(r)
	if err != nil {
		ea.writeError(w, 401, "unauthorized")
		return
	}

	policies := GlobalPolicies.List()
	templates := make([]*ScanPolicy, 0)
	for _, p := range policies {
		if strings.Contains(p.Name, "Template") || strings.Contains(p.Description, "Template") {
			templates = append(templates, p)
		}
	}
	if len(templates) == 0 && len(policies) > 0 {
		templates = policies[:minPolicy(len(policies), 3)]
	}
	ea.writeJSON(w, templates)
}

func (ea *EnterpriseAPI) handleCompliance(w http.ResponseWriter, r *http.Request) {
	_, err := ea.authenticate(r)
	if err != nil {
		ea.writeError(w, 401, "unauthorized")
		return
	}

	report := GenerateComplianceReport("Enterprise", nil)
	ea.writeJSON(w, report)
}

func (ea *EnterpriseAPI) handleComplianceByStandard(w http.ResponseWriter, r *http.Request) {
	_, err := ea.authenticate(r)
	if err != nil {
		ea.writeError(w, 401, "unauthorized")
		return
	}

	std := strings.TrimPrefix(r.URL.Path, "/api/v1/compliance/")
	cr := NewComplianceReport("Enterprise", "enterprise")
	fw := cr.AddFramework(ComplianceStandard(std))
	cr.Calculate()
	ea.writeJSON(w, fw)
}

func (ea *EnterpriseAPI) handleComplianceReport(w http.ResponseWriter, r *http.Request) {
	_, err := ea.authenticate(r)
	if err != nil {
		ea.writeError(w, 401, "unauthorized")
		return
	}

	var req struct {
		Client string `json:"client"`
	}
	if r.Method == "POST" {
		json.NewDecoder(r.Body).Decode(&req)
	}

	client := req.Client
	if client == "" {
		client = "Enterprise Client"
	}

	cr := GenerateComplianceReport(client, nil)
	w.Header().Set("Content-Type", "text/markdown")
	w.Write([]byte(cr.Markdown()))
}

func (ea *EnterpriseAPI) handleSessions(w http.ResponseWriter, r *http.Request) {
	_, err := ea.authenticate(r)
	if err != nil {
		ea.writeError(w, 401, "unauthorized")
		return
	}

	sessions := GlobalSessions.List()
	ea.writeJSON(w, sessions)
}

func (ea *EnterpriseAPI) handleSessionByID(w http.ResponseWriter, r *http.Request) {
	_, err := ea.authenticate(r)
	if err != nil {
		ea.writeError(w, 401, "unauthorized")
		return
	}

	idStr := strings.TrimPrefix(r.URL.Path, "/api/v1/sessions/")
	id, err2 := strconv.Atoi(idStr)
	if err2 != nil {
		ea.writeError(w, 400, "invalid session ID")
		return
	}
	session := GlobalSessions.Get(id)
	if session == nil {
		ea.writeError(w, 404, "session not found")
		return
	}

	if r.Method == "GET" {
		ea.writeJSON(w, session)
		return
	}

	if r.Method == "DELETE" {
		GlobalSessions.Close(id)
		ea.writeJSON(w, map[string]string{"message": "session closed"})
		return
	}

	ea.writeError(w, 405, "method not allowed")
}

func (ea *EnterpriseAPI) handleDashboard(w http.ResponseWriter, r *http.Request) {
	_, err := ea.authenticate(r)
	if err != nil {
		ea.writeError(w, 401, "unauthorized")
		return
	}

	sessions := GlobalSessions.List()
	auditStats := GlobalAuditLog.Stats()

	typeStats := map[string]int{}
	for _, s := range sessions {
		typeStats[s.Type]++
	}

	policies := GlobalPolicies.List()
	policyCount := len(policies)

	userCount := len(GlobalAuth.ListUsers())
	teamCount := len(GlobalAuth.ListTeams())
	clientCount := len(GlobalAuth.ListClients())

	dashboard := map[string]interface{}{
		"sessions": map[string]interface{}{
			"total":  len(sessions),
			"active": GlobalSessions.ActiveCount(),
			"by_type": typeStats,
		},
		"audit": map[string]interface{}{
			"total": auditStats["total"],
		},
		"enterprise": map[string]interface{}{
			"users":   userCount,
			"teams":   teamCount,
			"clients": clientCount,
			"policies": policyCount,
		},
		"timestamp": time.Now().Unix(),
	}

	ea.writeJSON(w, dashboard)
}

func (ea *EnterpriseAPI) handleHealth(w http.ResponseWriter, r *http.Request) {
	ea.writeJSON(w, map[string]interface{}{
		"status":    "healthy",
		"version":   Version,
		"timestamp": time.Now().Unix(),
		"modules":   GlobalModules.Count(),
		"sessions":  GlobalSessions.Count(),
	})
}

func minPolicy(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func StartEnterpriseAPI(addr string) error {
	api := NewEnterpriseAPI()
	fmt.Printf("  %sEnterprise API starting on %s%s\n", Green+"✓"+Reset, Cyan+addr+Reset, Reset)
	return http.ListenAndServe(addr, api.Handler())
}

func StartEnterpriseAPITLS(addr, certFile, keyFile string) error {
	api := NewEnterpriseAPI()
	fmt.Printf("  %sEnterprise API (TLS) starting on %s%s\n", Green+"✓"+Reset, Cyan+addr+Reset, Reset)
	return http.ListenAndServeTLS(addr, certFile, keyFile, api.Handler())
}
