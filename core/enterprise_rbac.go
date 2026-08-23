package core

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
)

type Permission string

const (
	PermScanRun       Permission = "scan.run"
	PermScanView      Permission = "scan.view"
	PermScanStop      Permission = "scan.stop"
	PermScanExport    Permission = "scan.export"
	PermReportView    Permission = "report.view"
	PermReportGen     Permission = "report.generate"
	PermReportExport  Permission = "report.export"
	PermUserView      Permission = "user.view"
	PermUserCreate    Permission = "user.create"
	PermUserModify    Permission = "user.modify"
	PermUserDelete    Permission = "user.delete"
	PermTeamView      Permission = "team.view"
	PermTeamCreate    Permission = "team.create"
	PermTeamModify    Permission = "team.modify"
	PermTeamDelete    Permission = "team.delete"
	PermClientView    Permission = "client.view"
	PermClientCreate  Permission = "client.create"
	PermClientModify  Permission = "client.modify"
	PermConfigView    Permission = "config.view"
	PermConfigEdit    Permission = "config.edit"
	PermPolicyView    Permission = "policy.view"
	PermPolicyCreate  Permission = "policy.create"
	PermPolicyApply   Permission = "policy.apply"
	PermAuditView     Permission = "audit.view"
	PermAuditExport   Permission = "audit.export"
	PermComplianceView Permission = "compliance.view"
	PermComplianceRun Permission = "compliance.run"
	PermAdmin         Permission = "admin"
	PermAll           Permission = "*"
)

type RoleDefinition struct {
	Name        string       `json:"name"`
	Permissions []Permission `json:"permissions"`
	ParentRole  string       `json:"parent_role"`
	IsSystem    bool         `json:"is_system"`
}

type RBACEngine struct {
	mu       sync.RWMutex
	roles    map[string]*RoleDefinition
	orgPolicies map[string]map[string]bool
}

var GlobalRBAC *RBACEngine

func init() {
	GlobalRBAC = NewRBACEngine()
}

func NewRBACEngine() *RBACEngine {
	r := &RBACEngine{
		roles:    make(map[string]*RoleDefinition),
		orgPolicies: make(map[string]map[string]bool),
	}
	r.initSystemRoles()
	return r
}

func (r *RBACEngine) initSystemRoles() {
	r.roles["superadmin"] = &RoleDefinition{
		Name: "Super Administrator", Permissions: []Permission{PermAll}, IsSystem: true,
	}
	r.roles["admin"] = &RoleDefinition{
		Name: "Administrator",
		Permissions: []Permission{
			PermScanRun, PermScanView, PermScanStop, PermScanExport,
			PermReportView, PermReportGen, PermReportExport,
			PermUserView, PermUserCreate, PermUserModify, PermUserDelete,
			PermTeamView, PermTeamCreate, PermTeamModify, PermTeamDelete,
			PermClientView, PermClientCreate, PermClientModify,
			PermConfigView, PermConfigEdit,
			PermPolicyView, PermPolicyCreate, PermPolicyApply,
			PermAuditView, PermAuditExport,
			PermComplianceView, PermComplianceRun,
		}, IsSystem: true,
	}
	r.roles["operator"] = &RoleDefinition{
		Name: "Operator",
		Permissions: []Permission{
			PermScanRun, PermScanView, PermScanStop, PermScanExport,
			PermReportView, PermReportGen, PermReportExport,
			PermPolicyView, PermPolicyApply,
			PermAuditView,
			PermComplianceView, PermComplianceRun,
		}, IsSystem: true,
	}
	r.roles["analyst"] = &RoleDefinition{
		Name: "Analyst",
		Permissions: []Permission{
			PermScanView, PermScanExport,
			PermReportView, PermReportGen, PermReportExport,
			PermAuditView, PermComplianceView,
		}, IsSystem: true,
	}
	r.roles["viewer"] = &RoleDefinition{
		Name: "Viewer",
		Permissions: []Permission{
			PermScanView, PermReportView,
			PermAuditView, PermComplianceView,
		}, IsSystem: true,
	}
}

func (r *RBACEngine) HasPermission(user *User, perm Permission) bool {
	if user == nil {
		return false
	}

	r.mu.RLock()
	role, ok := r.roles[strings.ToLower(user.Role.String())]
	r.mu.RUnlock()

	if !ok {
		return false
	}

	for _, p := range role.Permissions {
		if p == PermAll || p == perm {
			return true
		}
	}

	orgPerms := r.orgPolicies[user.TeamID]
	if orgPerms != nil && orgPerms[string(perm)] {
		return true
	}

	return false
}

func (r *RBACEngine) HasAnyPermission(user *User, perms ...Permission) bool {
	for _, p := range perms {
		if r.HasPermission(user, p) {
			return true
		}
	}
	return false
}

func (r *RBACEngine) HasAllPermissions(user *User, perms ...Permission) bool {
	for _, p := range perms {
		if !r.HasPermission(user, p) {
			return false
		}
	}
	return true
}

func (r *RBACEngine) RegisterRole(name string, def *RoleDefinition) {
	r.mu.Lock()
	r.roles[name] = def
	r.mu.Unlock()
}

func (r *RBACEngine) GetRole(name string) *RoleDefinition {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.roles[name]
}

func (r *RBACEngine) ListRoles() []*RoleDefinition {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var list []*RoleDefinition
	for _, role := range r.roles {
		list = append(list, role)
	}
	return list
}

func (r *RBACEngine) SetOrgPolicy(orgID string, permission Permission, allowed bool) {
	r.mu.Lock()
	if r.orgPolicies[orgID] == nil {
		r.orgPolicies[orgID] = make(map[string]bool)
	}
	r.orgPolicies[orgID][string(permission)] = allowed
	r.mu.Unlock()
}

func (r *RBACEngine) GetEffectivePermissions(user *User) []Permission {
	if user == nil {
		return nil
	}

	r.mu.RLock()
	role, ok := r.roles[strings.ToLower(user.Role.String())]
	r.mu.RUnlock()

	if !ok {
		return nil
	}

	if role.ParentRole != "" {
		parent := r.GetRole(role.ParentRole)
		if parent != nil {
			combined := append([]Permission{}, parent.Permissions...)
			combined = append(combined, role.Permissions...)
			return combined
		}
	}

	return role.Permissions
}

func CheckPerm(user *User, perm Permission) bool {
	return GlobalRBAC.HasPermission(user, perm)
}

func RequirePerm(w http.ResponseWriter, r *http.Request, user *User, perm Permission) bool {
	if !GlobalRBAC.HasPermission(user, perm) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(403)
		json.NewEncoder(w).Encode(map[string]string{"error": "forbidden: " + string(perm)})
		return false
	}
	return true
}

func PrintRBACStatus() {
	roles := GlobalRBAC.ListRoles()
	fmt.Printf("\n  %sRBAC Engine Status%s\n", Bold+Cyan, Reset)
	fmt.Printf("  %s\n", strings.Repeat("═", 55))
	for _, role := range roles {
		fmt.Printf("  %s%-15s%s %d permissions %s\n",
			Cyan, role.Name, Reset, len(role.Permissions),
			map[bool]string{true: Green + "[system]" + Reset, false: Yellow + "[custom]" + Reset}[role.IsSystem],
		)
	}
	fmt.Println()
}
