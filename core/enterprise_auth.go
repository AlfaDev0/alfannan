package core

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type UserRole int

const (
	RoleViewer UserRole = iota
	RoleAnalyst
	RoleOperator
	RoleAdmin
	RoleSuperAdmin
)

func (r UserRole) String() string {
	switch r {
	case RoleViewer:
		return "viewer"
	case RoleAnalyst:
		return "analyst"
	case RoleOperator:
		return "operator"
	case RoleAdmin:
		return "admin"
	case RoleSuperAdmin:
		return "superadmin"
	default:
		return "unknown"
	}
}

type User struct {
	ID           string    `json:"id"`
	Username     string    `json:"username"`
	Email        string    `json:"email"`
	PasswordHash string    `json:"password_hash"`
	Role         UserRole  `json:"role"`
	TeamID       string    `json:"team_id"`
	CreatedAt    time.Time `json:"created_at"`
	LastLogin    time.Time `json:"last_login"`
	Enabled      bool      `json:"enabled"`
	MFAEnabled   bool      `json:"mfa_enabled"`
	MFASecret    string    `json:"mfa_secret,omitempty"`
	APIKey       string    `json:"api_key,omitempty"`
	Permissions  []string  `json:"permissions"`
}

type EnterpriseTeam struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	CreatedAt   time.Time `json:"created_at"`
	OwnerID     string    `json:"owner_id"`
	MemberIDs   []string  `json:"member_ids"`
	MaxScans    int       `json:"max_scans"`
	ScansUsed   int       `json:"scans_used"`
	Plan        string    `json:"plan"`
}

type Client struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	Industry       string    `json:"industry"`
	ContactEmail   string    `json:"contact_email"`
	ContactPhone   string    `json:"contact_phone"`
	ContractStart  time.Time `json:"contract_start"`
	ContractEnd    time.Time `json:"contract_end"`
	Plan           string    `json:"plan"`
	MaxTargets     int       `json:"max_targets"`
	Active         bool      `json:"active"`
	TeamID         string    `json:"team_id"`
	ComplianceReqs []string  `json:"compliance_reqs"`
	Notes          string    `json:"notes"`
}

type JWTToken struct {
	UserID    string    `json:"user_id"`
	Username  string    `json:"username"`
	Role      UserRole  `json:"role"`
	TeamID    string    `json:"team_id"`
	ExpiresAt time.Time `json:"expires_at"`
	IssuedAt  time.Time `json:"issued_at"`
}

type EnterpriseAuth struct {
	mu        sync.RWMutex
	users     map[string]*User
	teams     map[string]*EnterpriseTeam
	clients   map[string]*Client
	jwtSecret []byte
	tokens    map[string]*JWTToken
	dataDir   string
}

var (
	GlobalAuth  *EnterpriseAuth
	authInitOnce sync.Once
)

func InitAuth() {
	authInitOnce.Do(func() {
		homeDir, _ := os.UserHomeDir()
		dataDir := filepath.Join(homeDir, ".alfannan", "enterprise")
		os.MkdirAll(dataDir, 0700)

		jwtSecret := loadOrGenerateJWTSecret(dataDir)
		GlobalAuth = NewEnterpriseAuth(dataDir, jwtSecret)
		GlobalAuth.Load()
	})
}

func loadOrGenerateJWTSecret(dataDir string) []byte {
	secretFile := filepath.Join(dataDir, "jwt_secret")
	if data, err := os.ReadFile(secretFile); err == nil && len(data) == 64 {
		return data
	}
	secret := make([]byte, 64)
	rand.Read(secret)
	os.WriteFile(secretFile, secret, 0600)
	return secret
}

func NewEnterpriseAuth(dataDir string, jwtSecret []byte) *EnterpriseAuth {
	return &EnterpriseAuth{
		users:     make(map[string]*User),
		teams:     make(map[string]*EnterpriseTeam),
		clients:   make(map[string]*Client),
		jwtSecret: jwtSecret,
		tokens:    make(map[string]*JWTToken),
		dataDir:   dataDir,
	}
}

func (ea *EnterpriseAuth) CreateUser(username, email, password string, role UserRole, teamID string) (*User, error) {
	ea.mu.Lock()
	defer ea.mu.Unlock()

	for _, u := range ea.users {
		if u.Username == username {
			return nil, fmt.Errorf("username already exists")
		}
		if u.Email == email {
			return nil, fmt.Errorf("email already exists")
		}
	}

	id := generateID()
	hash, err := ea.hashPassword([]byte(password))
	if err != nil {
		return nil, err
	}

	user := &User{
		ID:           id,
		Username:     username,
		Email:        email,
		PasswordHash: hash,
		Role:         role,
		TeamID:       teamID,
		CreatedAt:    time.Now(),
		Enabled:      true,
		Permissions:  ea.defaultPermissions(role),
		APIKey:       generateAPIKey(),
	}
	ea.users[id] = user
	ea.Save()
	return user, nil
}

func (ea *EnterpriseAuth) Authenticate(username, password string) (*User, string, error) {
	ea.mu.RLock()
	var user *User
	for _, u := range ea.users {
		if u.Username == username && u.Enabled {
			user = u
			break
		}
	}
	ea.mu.RUnlock()

	if user == nil {
		return nil, "", fmt.Errorf("invalid credentials")
	}

	if err := VerifyPassword(user.PasswordHash, []byte(password)); err != nil {
		return nil, "", fmt.Errorf("invalid credentials")
	}

	token := ea.generateJWT(user)
	user.LastLogin = time.Now()
	ea.Save()

	return user, token, nil
}

func (ea *EnterpriseAuth) AuthenticateAPIKey(apiKey string) (*User, error) {
	ea.mu.RLock()
	defer ea.mu.RUnlock()

	for _, u := range ea.users {
		if u.APIKey == apiKey && u.Enabled {
			return u, nil
		}
	}
	return nil, fmt.Errorf("invalid API key")
}

func (ea *EnterpriseAuth) ValidateJWT(token string) (*JWTToken, error) {
	ea.mu.RLock()
	jwt, ok := ea.tokens[token]
	ea.mu.RUnlock()

	if !ok {
		return nil, fmt.Errorf("invalid token")
	}
	if time.Now().After(jwt.ExpiresAt) {
		ea.mu.Lock()
		delete(ea.tokens, token)
		ea.mu.Unlock()
		return nil, fmt.Errorf("token expired")
	}
	return jwt, nil
}

func (ea *EnterpriseAuth) RevokeJWT(token string) {
	ea.mu.Lock()
	delete(ea.tokens, token)
	ea.mu.Unlock()
}

func (ea *EnterpriseAuth) CreateTeam(name, description, ownerID string) (*EnterpriseTeam, error) {
	ea.mu.Lock()
	defer ea.mu.Unlock()

	team := &EnterpriseTeam{
		ID:          generateID(),
		Name:        name,
		Description: description,
		CreatedAt:   time.Now(),
		OwnerID:     ownerID,
		MemberIDs:   []string{ownerID},
		MaxScans:    1000,
		Plan:        "enterprise",
	}
	ea.teams[team.ID] = team
	ea.Save()
	return team, nil
}

func (ea *EnterpriseAuth) CreateClient(name, industry, contactEmail, teamID string, complianceReqs []string) (*Client, error) {
	ea.mu.Lock()
	defer ea.mu.Unlock()

	client := &Client{
		ID:             generateID(),
		Name:           name,
		Industry:       industry,
		ContactEmail:   contactEmail,
		ContractStart:  time.Now(),
		ContractEnd:    time.Now().AddDate(1, 0, 0),
		Plan:           "enterprise",
		MaxTargets:     100,
		Active:         true,
		TeamID:         teamID,
		ComplianceReqs: complianceReqs,
	}
	ea.clients[client.ID] = client
	ea.Save()
	return client, nil
}

func (ea *EnterpriseAuth) GetUser(id string) *User {
	ea.mu.RLock()
	defer ea.mu.RUnlock()
	return ea.users[id]
}

func (ea *EnterpriseAuth) GetTeam(id string) *EnterpriseTeam {
	ea.mu.RLock()
	defer ea.mu.RUnlock()
	return ea.teams[id]
}

func (ea *EnterpriseAuth) GetClient(id string) *Client {
	ea.mu.RLock()
	defer ea.mu.RUnlock()
	return ea.clients[id]
}

func (ea *EnterpriseAuth) ListUsers() []*User {
	ea.mu.RLock()
	defer ea.mu.RUnlock()
	var list []*User
	for _, u := range ea.users {
		list = append(list, u)
	}
	return list
}

func (ea *EnterpriseAuth) ListTeams() []*EnterpriseTeam {
	ea.mu.RLock()
	defer ea.mu.RUnlock()
	var list []*EnterpriseTeam
	for _, t := range ea.teams {
		list = append(list, t)
	}
	return list
}

func (ea *EnterpriseAuth) ListClients() []*Client {
	ea.mu.RLock()
	defer ea.mu.RUnlock()
	var list []*Client
	for _, c := range ea.clients {
		list = append(list, c)
	}
	return list
}

func (ea *EnterpriseAuth) AddUserToTeam(userID, teamID string) error {
	ea.mu.Lock()
	defer ea.mu.Unlock()

	team, ok := ea.teams[teamID]
	if !ok {
		return fmt.Errorf("team not found")
	}
	for _, mid := range team.MemberIDs {
		if mid == userID {
			return fmt.Errorf("user already in team")
		}
	}
	team.MemberIDs = append(team.MemberIDs, userID)
	ea.Save()
	return nil
}

func (ea *EnterpriseAuth) RemoveUserFromTeam(userID, teamID string) error {
	ea.mu.Lock()
	defer ea.mu.Unlock()

	team, ok := ea.teams[teamID]
	if !ok {
		return fmt.Errorf("team not found")
	}
	for i, mid := range team.MemberIDs {
		if mid == userID {
			team.MemberIDs = append(team.MemberIDs[:i], team.MemberIDs[i+1:]...)
			ea.Save()
			return nil
		}
	}
	return fmt.Errorf("user not in team")
}

func (ea *EnterpriseAuth) DeleteUser(id string) error {
	ea.mu.Lock()
	defer ea.mu.Unlock()
	if _, ok := ea.users[id]; !ok {
		return fmt.Errorf("user not found")
	}
	delete(ea.users, id)
	ea.Save()
	return nil
}

func (ea *EnterpriseAuth) hashPassword(password []byte) (string, error) {
	return HashPassword(password)
}

func (ea *EnterpriseAuth) generateJWT(user *User) string {
	token := &JWTToken{
		UserID:    user.ID,
		Username:  user.Username,
		Role:      user.Role,
		TeamID:    user.TeamID,
		ExpiresAt: time.Now().Add(24 * time.Hour),
		IssuedAt:  time.Now(),
	}

	tokenID := generateID()
	ea.mu.Lock()
	ea.tokens[tokenID] = token
	ea.mu.Unlock()

	data, _ := json.Marshal(token)
	h := hmac.New(sha256.New, ea.jwtSecret)
	h.Write(data)
	sig := hex.EncodeToString(h.Sum(nil))

	return base64.RawURLEncoding.EncodeToString(data) + "." + sig
}

func (ea *EnterpriseAuth) defaultPermissions(role UserRole) []string {
	switch role {
	case RoleSuperAdmin:
		return []string{"*"}
	case RoleAdmin:
		return []string{"scan.run", "scan.view", "report.view", "report.generate", "user.view", "config.view", "config.edit"}
	case RoleOperator:
		return []string{"scan.run", "scan.view", "report.view", "report.generate"}
	case RoleAnalyst:
		return []string{"scan.view", "report.view", "report.generate"}
	default:
		return []string{"report.view"}
	}
}

func (ea *EnterpriseAuth) Save() {
	usersFile := filepath.Join(ea.dataDir, "users.json")
	teamsFile := filepath.Join(ea.dataDir, "teams.json")
	clientsFile := filepath.Join(ea.dataDir, "clients.json")

	ea.mu.RLock()
	usersJSON, _ := json.MarshalIndent(ea.users, "", "  ")
	teamsJSON, _ := json.MarshalIndent(ea.teams, "", "  ")
	clientsJSON, _ := json.MarshalIndent(ea.clients, "", "  ")
	ea.mu.RUnlock()

	os.WriteFile(usersFile, usersJSON, 0600)
	os.WriteFile(teamsFile, teamsJSON, 0600)
	os.WriteFile(clientsFile, clientsJSON, 0600)
}

func (ea *EnterpriseAuth) Load() {
	usersFile := filepath.Join(ea.dataDir, "users.json")
	teamsFile := filepath.Join(ea.dataDir, "teams.json")
	clientsFile := filepath.Join(ea.dataDir, "clients.json")

	ea.mu.Lock()
	defer ea.mu.Unlock()

	if data, err := os.ReadFile(usersFile); err == nil {
		json.Unmarshal(data, &ea.users)
	}
	if data, err := os.ReadFile(teamsFile); err == nil {
		json.Unmarshal(data, &ea.teams)
	}
	if data, err := os.ReadFile(clientsFile); err == nil {
		json.Unmarshal(data, &ea.clients)
	}

	if len(ea.users) == 0 {
		superAdmin, _ := ea.createDefaultAdmin()
		_ = superAdmin
	}
}

func (ea *EnterpriseAuth) createDefaultAdmin() (*User, error) {
	adminTeam := &EnterpriseTeam{
		ID:          generateID(),
		Name:        "Administrators",
		Description: "Default admin team",
		CreatedAt:   time.Now(),
		OwnerID:     "admin",
		MemberIDs:   []string{},
		MaxScans:    999999,
		Plan:        "enterprise",
	}
	ea.teams[adminTeam.ID] = adminTeam

	adminPwd := "admin-" + generateID()[:12]
	admin, err := ea.createUserInternal("admin", "admin@alfannan.local", adminPwd, RoleSuperAdmin, adminTeam.ID)
	if err != nil {
		adminPwd = "admin-" + generateID()[:12]
		admin, _ = ea.createUserInternal("admin", "admin@alfannan.local", adminPwd, RoleSuperAdmin, adminTeam.ID)
	}
	fmt.Printf("  %sDefault admin credentials: admin / %s%s\n", Yellow, adminPwd, Reset)
	adminTeam.MemberIDs = append(adminTeam.MemberIDs, admin.ID)

	analystPwd := "analyst-" + generateID()[:12]
	operatorPwd := "operator-" + generateID()[:12]
	_, _ = ea.createUserInternal("analyst", "analyst@alfannan.local", analystPwd, RoleAnalyst, adminTeam.ID)
	_, _ = ea.createUserInternal("operator", "operator@alfannan.local", operatorPwd, RoleOperator, adminTeam.ID)
	fmt.Printf("  %sDefault analyst credentials: analyst / %s%s\n", BrightBlack, analystPwd, Reset)
	fmt.Printf("  %sDefault operator credentials: operator / %s%s\n", BrightBlack, operatorPwd, Reset)

	ea.clients["default"] = &Client{
		ID:            "default",
		Name:          "Default Client",
		Industry:      "Technology",
		ContactEmail:  "admin@alfannan.local",
		ContractStart: time.Now(),
		ContractEnd:   time.Now().AddDate(1, 0, 0),
		Plan:          "enterprise",
		MaxTargets:    100,
		Active:        true,
		TeamID:        adminTeam.ID,
	}

	return admin, nil
}

func (ea *EnterpriseAuth) createUserInternal(username, email, password string, role UserRole, teamID string) (*User, error) {
	id := generateID()
	hash, err := ea.hashPassword([]byte(password))
	if err != nil {
		return nil, err
	}

	user := &User{
		ID:           id,
		Username:     username,
		Email:        email,
		PasswordHash: hash,
		Role:         role,
		TeamID:       teamID,
		CreatedAt:    time.Now(),
		Enabled:      true,
		Permissions:  ea.defaultPermissions(role),
		APIKey:       generateAPIKey(),
	}
	ea.users[id] = user
	return user, nil
}

func (ea *EnterpriseAuth) PrintAuthStatus() {
	ea.mu.RLock()
	defer ea.mu.RUnlock()

	fmt.Printf("\n  %sEnterprise Authentication Status%s\n", Bold+Cyan, Reset)
	fmt.Printf("  %s\n", strings.Repeat("═", 50))
	fmt.Printf("  Users:  %d\n", len(ea.users))
	fmt.Printf("  Teams:  %d\n", len(ea.teams))
	fmt.Printf("  Clients: %d\n", len(ea.clients))
	fmt.Printf("  Tokens: %d\n", len(ea.tokens))
	fmt.Println()

	for _, t := range ea.teams {
		fmt.Printf("  %sTeam:%s %s (%s)\n", Bold, Reset, t.Name, t.Plan)
		fmt.Printf("    Members: %d, Max Scans: %d, Used: %d\n", len(t.MemberIDs), t.MaxScans, t.ScansUsed)
	}

	for _, u := range ea.users {
		fmt.Printf("  %sUser:%s %s [%s] %s\n",
			Bold, Reset, u.Username,
			u.Role.String(),
			map[bool]string{true: Green + "active" + Reset, false: Red + "disabled" + Reset}[u.Enabled],
		)
	}
	fmt.Println()
}

func (ea *EnterpriseAuth) HasPermission(userID, permission string) bool {
	ea.mu.RLock()
	user, ok := ea.users[userID]
	ea.mu.RUnlock()

	if !ok {
		return false
	}
	if user.Role == RoleSuperAdmin {
		return true
	}
	for _, p := range user.Permissions {
		if p == "*" || p == permission {
			return true
		}
	}
	return false
}

func (ea *EnterpriseAuth) GetUserByAPIKey(key string) *User {
	ea.mu.RLock()
	defer ea.mu.RUnlock()
	for _, u := range ea.users {
		if u.APIKey == key && u.Enabled {
			return u
		}
	}
	return nil
}

func generateID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func generateAPIKey() string {
	b := make([]byte, 32)
	rand.Read(b)
	return "af_" + hex.EncodeToString(b)
}

func AuthMiddleware(token string) (*User, error) {
	InitAuth()
	if token == "" {
		return nil, fmt.Errorf("no auth token")
	}

	if user := GlobalAuth.GetUserByAPIKey(token); user != nil {
		return user, nil
	}

	jwt, err := GlobalAuth.ValidateJWT(token)
	if err != nil {
		return nil, err
	}

	user := GlobalAuth.GetUser(jwt.UserID)
	if user == nil {
		return nil, fmt.Errorf("user not found")
	}
	return user, nil
}
