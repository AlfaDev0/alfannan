package core

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

type SkillLevel int

const (
	SkillBeginner SkillLevel = iota
	SkillIntermediate
	SkillExpert
)

func (s SkillLevel) String() string {
	switch s {
	case SkillBeginner:
		return "beginner"
	case SkillIntermediate:
		return "intermediate"
	case SkillExpert:
		return "expert"
	}
	return "beginner"
}

func (s SkillLevel) Label(lang string) string {
	switch s {
	case SkillBeginner:
		if lang == "ar" {
			return "مبتدئ"
		}
		return "Beginner"
	case SkillIntermediate:
		if lang == "ar" {
			return "متوسط"
		}
		return "Intermediate"
	case SkillExpert:
		if lang == "ar" {
			return "متقدم"
		}
		return "Expert"
	}
	return "Beginner"
}

func ParseSkillLevel(s string) SkillLevel {
	switch s {
	case "intermediate", "متوسط":
		return SkillIntermediate
	case "expert", "متقدم", "محترف":
		return SkillExpert
	default:
		return SkillBeginner
	}
}

type UserProfile struct {
	mu              sync.RWMutex
	Name            string     `json:"name"`
	SkillLevel      SkillLevel `json:"skill_level"`
	Language        string     `json:"language"`
	AvatarPath      string     `json:"avatar_path"`
	AvatarData      string     `json:"avatar_data,omitempty"`
	Phone           string     `json:"phone"`
	Email           string     `json:"email"`
	Team            string     `json:"team"`
	SelectedVulns   []string   `json:"selected_vulns,omitempty"`
	CustomVulns     []string   `json:"custom_vulns,omitempty"`
	ScanAllVulns    bool       `json:"scan_all_vulns"`
}

var GlobalProfile *UserProfile

func InitUserProfile() *UserProfile {
	GlobalProfile = &UserProfile{
		Name:       Author,
		SkillLevel: SkillBeginner,
		Language:   "ar",
		Phone:      Phone,
		Team:       Team,
	}
	return GlobalProfile
}

func LoadUserProfile(path string) *UserProfile {
	p := InitUserProfile()
	data, err := os.ReadFile(path)
	if err != nil {
		return p
	}
	var raw struct {
		Name          string   `json:"name"`
		SkillLevel    string   `json:"skill_level"`
		Language      string   `json:"language"`
		AvatarPath    string   `json:"avatar_path"`
		AvatarData    string   `json:"avatar_data,omitempty"`
		Phone         string   `json:"phone"`
		Email         string   `json:"email"`
		Team          string   `json:"team"`
		SelectedVulns []string `json:"selected_vulns"`
		CustomVulns   []string `json:"custom_vulns"`
		ScanAllVulns  bool     `json:"scan_all_vulns"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return p
	}
	p.Name = raw.Name
	p.SkillLevel = ParseSkillLevel(raw.SkillLevel)
	p.Language = raw.Language
	p.AvatarPath = raw.AvatarPath
	p.AvatarData = raw.AvatarData
	p.Phone = raw.Phone
	p.Email = raw.Email
	p.Team = raw.Team
	p.SelectedVulns = raw.SelectedVulns
	p.CustomVulns = raw.CustomVulns
	p.ScanAllVulns = raw.ScanAllVulns
	GlobalProfile = p
	return p
}

func (p *UserProfile) Save(path string) error {
	p.mu.RLock()
	defer p.mu.RUnlock()

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}

	data := map[string]interface{}{
		"name":          p.Name,
		"skill_level":   p.SkillLevel.String(),
		"language":      p.Language,
		"avatar_path":   p.AvatarPath,
		"avatar_data":   p.AvatarData,
		"phone":         p.Phone,
		"email":         p.Email,
		"team":          p.Team,
		"selected_vulns": p.SelectedVulns,
		"custom_vulns":  p.CustomVulns,
		"scan_all_vulns": p.ScanAllVulns,
	}

	raw, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0644)
}

func (p *UserProfile) SetAvatarFromFile(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.AvatarData = base64.StdEncoding.EncodeToString(data)
	p.AvatarPath = path
	return nil
}

func (p *UserProfile) GetAvatarData() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.AvatarData
}

func (p *UserProfile) GetName() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.Name == "" {
		return Author
	}
	return p.Name
}

func (p *UserProfile) GetSkillLevel() SkillLevel {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.SkillLevel
}

func (p *UserProfile) ToMap(lang string) map[string]interface{} {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return map[string]interface{}{
		"name":          p.Name,
		"skill_level":   p.SkillLevel.String(),
		"skill_label":   p.SkillLevel.Label(lang),
		"language":      p.Language,
		"has_avatar":    p.AvatarData != "",
		"phone":         p.Phone,
		"email":         p.Email,
		"team":          p.Team,
		"selected_vulns": p.SelectedVulns,
		"custom_vulns":  p.CustomVulns,
		"scan_all_vulns": p.ScanAllVulns,
	}
}

func ProfileConfigPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "alfannan_profile.json"
	}
	return filepath.Join(home, ".config", "alfannan", "profile.json")
}

func ProfileAvatarDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "alfannan_avatars"
	}
	dir := filepath.Join(home, ".config", "alfannan", "avatars")
	os.MkdirAll(dir, 0755)
	return dir
}

func LoadOrInitProfile() *UserProfile {
	path := ProfileConfigPath()
	p := LoadUserProfile(path)
	if p.Name == "" {
		p.Name = Author
		p.Save(path)
	}
	return p
}

func ScanProfileForLevel(level SkillLevel) map[string]interface{} {
	cfg := make(map[string]interface{})

	switch level {
	case SkillBeginner:
		cfg["threads"] = 20
		cfg["timeout"] = 30
		cfg["stealth"] = true
		cfg["deep"] = false
		cfg["modules"] = []string{"--sqli", "--xss", "--api", "--portscan"}
		cfg["description_ar"] = "وضع المبتدئين: فحص آمن وبطيء مع شرح مفصل للنتائج"
		cfg["description_en"] = "Beginner mode: safe and slow scan with detailed explanations"

	case SkillIntermediate:
		cfg["threads"] = 100
		cfg["timeout"] = 15
		cfg["stealth"] = false
		cfg["deep"] = true
		cfg["modules"] = []string{"--all", "--banking", "--api", "--graphql", "--jwt", "--oauth"}
		cfg["description_ar"] = "وضع متوسط: فحص شامل مع أغلب الوحدات"
		cfg["description_en"] = "Intermediate mode: comprehensive scan with most modules"

	case SkillExpert:
		cfg["threads"] = 200
		cfg["timeout"] = 10
		cfg["stealth"] = false
		cfg["deep"] = true
		cfg["modules"] = []string{"--all", "--pwn", "--banking", "--cloud", "--container", "--ad", "--exploit", "--waf-bypass"}
		cfg["description_ar"] = "وضع خبير: فحص كامل مع استغلال الثغرات والتخفي"
		cfg["description_en"] = "Expert mode: full scan with exploitation and evasion"
	}

	return cfg
}

func (p *UserProfile) SetSelectedVulns(vulns []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var clean []string
	for _, v := range vulns {
		v = strings.TrimSpace(v)
		if v != "" {
			clean = append(clean, strings.ToLower(v))
		}
	}
	p.SelectedVulns = clean
	p.ScanAllVulns = len(clean) == 0
}

func (p *UserProfile) AddCustomVuln(name string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	name = strings.TrimSpace(name)
	if name == "" {
		return
	}
	for _, v := range p.CustomVulns {
		if strings.EqualFold(v, name) {
			return
		}
	}
	p.CustomVulns = append(p.CustomVulns, name)
}

func (p *UserProfile) RemoveCustomVuln(name string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var newList []string
	for _, v := range p.CustomVulns {
		if !strings.EqualFold(v, name) {
			newList = append(newList, v)
		}
	}
	p.CustomVulns = newList
}

func (p *UserProfile) GetSelectedVulns() []string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.ScanAllVulns {
		return nil
	}
	result := make([]string, len(p.SelectedVulns))
	copy(result, p.SelectedVulns)
	return result
}

func (p *UserProfile) GetCustomVulns() []string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	result := make([]string, len(p.CustomVulns))
	copy(result, p.CustomVulns)
	return result
}

func (p *UserProfile) GetAllTargetVulns() []string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.ScanAllVulns {
		return AllVulnIDs()
	}
	result := make([]string, len(p.SelectedVulns)+len(p.CustomVulns))
	copy(result, p.SelectedVulns)
	copy(result[len(p.SelectedVulns):], p.CustomVulns)
	return result
}

func (p *UserProfile) VulnSummary(lang string) string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.ScanAllVulns || len(p.SelectedVulns) == 0 {
		if lang == "ar" {
			return fmt.Sprintf("جميع الثغرات (%d وحدة)", len(AllVulnIDs()))
		}
		return fmt.Sprintf("All vulnerabilities (%d modules)", len(AllVulnIDs()))
	}
	desc := FormatVulnList(p.SelectedVulns, lang)
	if len(p.CustomVulns) > 0 {
		desc += fmt.Sprintf(" + %d custom", len(p.CustomVulns))
	}
	return desc
}

func SkillLevelBanner(level SkillLevel, lang string) string {
	switch level {
	case SkillBeginner:
		return fmt.Sprintf("  %s📘 %s%s", Cyan, SkillBeginner.Label(lang), Reset)
	case SkillIntermediate:
		return fmt.Sprintf("  %s📗 %s%s", Green, SkillIntermediate.Label(lang), Reset)
	case SkillExpert:
		return fmt.Sprintf("  %s📕 %s%s", Red, SkillExpert.Label(lang), Reset)
	}
	return ""
}
