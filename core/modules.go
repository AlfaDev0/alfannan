package core

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type ModuleType string

const (
	ModExploit    ModuleType = "exploit"
	ModAuxiliary  ModuleType = "auxiliary"
	ModPost       ModuleType = "post"
	ModPayload    ModuleType = "payload"
	ModEncoder    ModuleType = "encoder"
	ModNop        ModuleType = "nop"
	ModPipeline   ModuleType = "pipeline"
)

type ModuleRank int

const (
	RankNormal  ModuleRank = 0
	RankGood    ModuleRank = 1
	RankGreat   ModuleRank = 2
	RankExcellent ModuleRank = 3
)

type ModuleMetadata struct {
	Name         string            `json:"name"`
	Type         ModuleType        `json:"type"`
	Description  string            `json:"description"`
	Author       string            `json:"author"`
	Version      string            `json:"version"`
	Rank         ModuleRank        `json:"rank"`
	References   []string          `json:"references"`
	Platforms    []string          `json:"platforms"`
	Architectures []string         `json:"architectures"`
	Privileged   bool              `json:"privileged"`
	Targets      []ModuleTarget    `json:"targets"`
	Options      []ModuleOption    `json:"options"`
	Notes        map[string]string `json:"notes"`
	Category     string            `json:"category"`
	Stance       string            `json:"stance"`
}

type ModuleTarget struct {
	Name        string `json:"name"`
	Platform    string `json:"platform"`
	Arch        string `json:"arch"`
	Description string `json:"description"`
}

type ModuleOption struct {
	Name         string      `json:"name"`
	Type         string      `json:"type"`
	Default      interface{} `json:"default"`
	Description  string      `json:"description"`
	Required     bool        `json:"required"`
	Advanced     bool        `json:"advanced"`
	Enum         []string    `json:"enum"`
}

type Module struct {
	Metadata ModuleMetadata
	Run      func(opts map[string]string) *ModuleResult
	Check    func(opts map[string]string) string
}

type ModuleResult struct {
	Success  bool
	Summary  string
	Output   string
	Data     map[string]interface{}
}

type ModuleManager struct {
	modules  map[string]*Module
	categories map[string][]string
}

var GlobalModules = NewModuleManager()

func NewModuleManager() *ModuleManager {
	return &ModuleManager{
		modules:    make(map[string]*Module),
		categories: make(map[string][]string),
	}
}

func (mm *ModuleManager) Register(m *Module) {
	if m == nil || m.Metadata.Name == "" {
		return
	}
	mm.modules[m.Metadata.Name] = m
	cat := string(m.Metadata.Type)
	mm.categories[cat] = append(mm.categories[cat], m.Metadata.Name)
}

func (mm *ModuleManager) Get(name string) *Module {
	return mm.modules[name]
}

func (mm *ModuleManager) Remove(name string) {
	if _, ok := mm.modules[name]; ok {
		delete(mm.modules, name)
		for cat, list := range mm.categories {
			for i, m := range list {
				if m == name {
					mm.categories[cat] = append(list[:i], list[i+1:]...)
					break
				}
			}
		}
	}
}

func (mm *ModuleManager) List(t ModuleType) []string {
	if t == "" {
		var all []string
		for name := range mm.modules {
			all = append(all, name)
		}
		sort.Strings(all)
		return all
	}
	return mm.categories[string(t)]
}

func (mm *ModuleManager) Search(query string) []*Module {
	query = strings.ToLower(query)
	var results []*Module
	for _, m := range mm.modules {
		if strings.Contains(strings.ToLower(m.Metadata.Name), query) ||
			strings.Contains(strings.ToLower(m.Metadata.Description), query) ||
			strings.Contains(strings.ToLower(m.Metadata.Category), query) {
			results = append(results, m)
		}
	}
	return results
}

func (mm *ModuleManager) Count() int {
	return len(mm.modules)
}

func (mm *ModuleManager) CountByType(t ModuleType) int {
	return len(mm.categories[string(t)])
}

func (mm *ModuleManager) LoadDirectory(dir string) error {
	return filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() || !strings.HasSuffix(path, ".json") {
			return nil
		}

		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}

		var meta ModuleMetadata
		if err := json.Unmarshal(data, &meta); err != nil {
			return err
		}

		mm.Register(&Module{
			Metadata: meta,
			Run: func(opts map[string]string) *ModuleResult {
				return &ModuleResult{
					Success: true,
					Summary: fmt.Sprintf("Module %s executed", meta.Name),
				}
			},
		})
		return nil
	})
}

func (mm *ModuleManager) PrintModules(filter ModuleType) {
	modules := mm.List(filter)
	if len(modules) == 0 {
		fmt.Printf("  %sNo modules found for type: %s%s\n", BrightBlack, filter, Reset)
		return
	}

	fmt.Printf("\n  %s%s Modules (%d)%s\n", Bold+Cyan, filter, len(modules), Reset)
	fmt.Printf("  %s\n", strings.Repeat("═", 65))

	groups := make(map[string][]string)
	for _, name := range modules {
		m := mm.Get(name)
		if m == nil {
			continue
		}
		cat := m.Metadata.Category
		if cat == "" {
			cat = "misc"
		}
		groups[cat] = append(groups[cat], name)
	}

	var cats []string
	for c := range groups {
		cats = append(cats, c)
	}
	sort.Strings(cats)

	for _, cat := range cats {
		fmt.Printf("\n  %s%s%s\n", Bold, cat, Reset)
		for _, name := range groups[cat] {
			m := mm.Get(name)
			desc := m.Metadata.Description
			if len(desc) > 48 {
				desc = desc[:45] + "..."
			}
			rankStr := ""
			switch m.Metadata.Rank {
			case RankExcellent:
				rankStr = Green + "★" + Reset
			case RankGreat:
				rankStr = Cyan + "★" + Reset
			case RankGood:
				rankStr = Blue + "★" + Reset
			}
			if rankStr != "" {
				desc = desc + " " + rankStr
			}
			fmt.Printf("    %s%-35s%s %s\n",
				Cyan, name, Reset, desc)
		}
	}
	fmt.Println()
}

func (mm *ModuleManager) PrintModuleInfo(name string) {
	m := mm.Get(name)
	if m == nil {
		fmt.Printf("  %sModule '%s' not found%s\n", Yellow, name, Reset)
		return
	}

	meta := m.Metadata
	fmt.Printf("\n  %sModule: %s%s\n", Bold+Cyan, meta.Name, Reset)
	fmt.Printf("  %s\n", strings.Repeat("═", 55))
	fmt.Printf("  %sType:%s         %s\n", Bold, Reset, meta.Type)
	fmt.Printf("  %sDescription:%s  %s\n", Bold, Reset, meta.Description)
	fmt.Printf("  %sAuthor:%s       %s\n", Bold, Reset, meta.Author)
	fmt.Printf("  %sVersion:%s      %s\n", Bold, Reset, meta.Version)
	fmt.Printf("  %sRank:%s         %d\n", Bold, Reset, meta.Rank)
	fmt.Printf("  %sCategory:%s     %s\n", Bold, Reset, meta.Category)
	fmt.Printf("  %sPrivileged:%s   %v\n", Bold, Reset, meta.Privileged)
	fmt.Printf("  %sStance:%s       %s\n", Bold, Reset, meta.Stance)
	fmt.Printf("  %sPlatforms:%s    %s\n", Bold, Reset, strings.Join(meta.Platforms, ", "))
	fmt.Printf("  %sReferences:%s\n", Bold, Reset)
	for _, ref := range meta.References {
		fmt.Printf("    - %s\n", ref)
	}

	if len(meta.Targets) > 0 {
		fmt.Printf("\n  %sTargets:%s\n", Bold, Reset)
		for _, t := range meta.Targets {
			fmt.Printf("    %s - %s (%s/%s)\n", t.Name, t.Description, t.Platform, t.Arch)
		}
	}

	if len(meta.Options) > 0 {
		fmt.Printf("\n  %sOptions:%s\n", Bold, Reset)
		for _, o := range meta.Options {
			req := "no"
			if o.Required {
				req = "yes"
			}
			fmt.Printf("    %-20s %-8s %-10v %s\n", o.Name, o.Type, o.Default, req)
		}
	}
	fmt.Println()
}

func InitDefaultModules() {
	mm := GlobalModules

	mm.Register(&Module{
		Metadata: ModuleMetadata{
			Name:        "exploit/multi/http/sqli_blind",
			Type:        ModExploit,
			Description: "Blind SQL injection with binary search data extraction",
			Author:      "Alfannan Framework",
			Version:     "2.0",
			Rank:        RankExcellent,
			Category:    "SQL Injection",
			Platforms:   []string{"linux", "windows"},
			References:  []string{"https://owasp.org/www-community/attacks/Blind_SQL_Injection"},
			Targets:     []ModuleTarget{{Name: "Automatic", Platform: "multi", Arch: "multi", Description: "Auto-detect target"}},
			Options: []ModuleOption{
				{Name: "RHOSTS", Type: "string", Required: true, Description: "Target URL"},
				{Name: "RPORT", Type: "integer", Default: 80, Description: "Target port"},
			},
		},
	})

	mm.Register(&Module{
		Metadata: ModuleMetadata{
			Name:        "exploit/multi/http/sqli_union",
			Type:        ModExploit,
			Description: "Union-based SQL injection for data extraction",
			Author:      "Alfannan Framework",
			Version:     "2.0",
			Rank:        RankExcellent,
			Category:    "SQL Injection",
			Platforms:   []string{"linux", "windows"},
			Options: []ModuleOption{
				{Name: "RHOSTS", Type: "string", Required: true, Description: "Target URL"},
				{Name: "RPORT", Type: "integer", Default: 80, Description: "Target port"},
			},
		},
	})

	mm.Register(&Module{
		Metadata: ModuleMetadata{
			Name:        "exploit/multi/http/sqli_stacked",
			Type:        ModExploit,
			Description: "Stacked query SQL injection (xp_cmdshell, INTO OUTFILE)",
			Author:      "Alfannan Framework",
			Version:     "2.0",
			Rank:        RankExcellent,
			Category:    "SQL Injection",
			Platforms:   []string{"linux", "windows"},
		},
	})

	mm.Register(&Module{
		Metadata: ModuleMetadata{
			Name:        "exploit/multi/http/lfi_write",
			Type:        ModExploit,
			Description: "Local File Inclusion with webshell write capability",
			Author:      "Alfannan Framework",
			Version:     "2.0",
			Rank:        RankGreat,
			Category:    "File Inclusion",
			Platforms:   []string{"linux", "windows"},
		},
	})

	mm.Register(&Module{
		Metadata: ModuleMetadata{
			Name:        "exploit/multi/http/xxe_deep",
			Type:        ModExploit,
			Description: "XML External Entity injection (12 techniques + OOB)",
			Author:      "Alfannan Framework",
			Version:     "2.0",
			Rank:        RankExcellent,
			Category:    "XXE Injection",
			Platforms:   []string{"linux", "windows"},
		},
	})

	mm.Register(&Module{
		Metadata: ModuleMetadata{
			Name:        "exploit/multi/http/ssti_deep",
			Type:        ModExploit,
			Description: "Server-Side Template Injection (13 engines via GET/POST)",
			Author:      "Alfannan Framework",
			Version:     "2.0",
			Rank:        RankExcellent,
			Category:    "SSTI",
			Platforms:   []string{"linux", "windows"},
		},
	})

	mm.Register(&Module{
		Metadata: ModuleMetadata{
			Name:        "exploit/multi/http/ssrf_deep",
			Type:        ModExploit,
			Description: "Server-Side Request Forgery (cloud metadata + port scan + OOB)",
			Author:      "Alfannan Framework",
			Version:     "2.0",
			Rank:        RankExcellent,
			Category:    "SSRF",
			Platforms:   []string{"linux", "windows"},
		},
	})

	mm.Register(&Module{
		Metadata: ModuleMetadata{
			Name:        "exploit/multi/http/graphql_deep",
			Type:        ModExploit,
			Description: "GraphQL API security testing (8 attack types)",
			Author:      "Alfannan Framework",
			Version:     "2.0",
			Rank:        RankGreat,
			Category:    "GraphQL",
			Platforms:   []string{"linux", "windows"},
		},
	})

	mm.Register(&Module{
		Metadata: ModuleMetadata{
			Name:        "exploit/multi/http/deser_deep",
			Type:        ModExploit,
			Description: "Deserialization attacks (PHP, Java, Python, Ruby, .NET, Node.js)",
			Author:      "Alfannan Framework",
			Version:     "2.0",
			Rank:        RankExcellent,
			Category:    "Deserialization",
			Platforms:   []string{"linux", "windows"},
		},
	})

	mm.Register(&Module{
		Metadata: ModuleMetadata{
			Name:        "exploit/multi/http/smuggle_deep",
			Type:        ModExploit,
			Description: "HTTP Request Smuggling (CL.TE, TE.CL, TE.TE + HTTP/2)",
			Author:      "Alfannan Framework",
			Version:     "2.0",
			Rank:        RankGreat,
			Category:    "HTTP Smuggling",
			Platforms:   []string{"linux", "windows"},
		},
	})

	mm.Register(&Module{
		Metadata: ModuleMetadata{
			Name:        "exploit/multi/banking/deep",
			Type:        ModExploit,
			Description: "Banking security assessment (2FA, SWIFT, PCI, AML, BIN)",
			Author:      "Alfannan Framework",
			Version:     "2.0",
			Rank:        RankExcellent,
			Category:    "Banking Security",
			Platforms:   []string{"linux", "windows"},
		},
	})

	mm.Register(&Module{
		Metadata: ModuleMetadata{
			Name:        "exploit/windows/ad/cs",
			Type:        ModExploit,
			Description: "Active Directory Certificate Services exploitation (ESC1-ESC13)",
			Author:      "Alfannan Framework",
			Version:     "2.0",
			Rank:        RankExcellent,
			Category:    "AD CS",
			Platforms:   []string{"windows"},
			Privileged:  true,
		},
	})

	mm.Register(&Module{
		Metadata: ModuleMetadata{
			Name:        "auxiliary/scanner/portscan",
			Type:        ModAuxiliary,
			Description: "Port and service scanner with fingerprinting",
			Author:      "Alfannan Framework",
			Version:     "2.0",
			Rank:        RankNormal,
			Category:    "Scanner",
			Platforms:   []string{"multi"},
			Options: []ModuleOption{
				{Name: "RHOSTS", Type: "string", Required: true, Description: "Target IP/range"},
				{Name: "PORTS", Type: "string", Default: "1-10000", Description: "Port range"},
				{Name: "THREADS", Type: "integer", Default: 200, Description: "Thread count"},
			},
		},
	})

	mm.Register(&Module{
		Metadata: ModuleMetadata{
			Name:        "auxiliary/scanner/web",
			Type:        ModAuxiliary,
			Description: "Web technology detection and enumeration",
			Author:      "Alfannan Framework",
			Version:     "2.0",
			Rank:        RankNormal,
			Category:    "Scanner",
			Platforms:   []string{"multi"},
		},
	})

	mm.Register(&Module{
		Metadata: ModuleMetadata{
			Name:        "auxiliary/scanner/subdomain",
			Type:        ModAuxiliary,
			Description: "Subdomain enumeration and discovery",
			Author:      "Alfannan Framework",
			Version:     "2.0",
			Rank:        RankGood,
			Category:    "Scanner",
			Platforms:   []string{"multi"},
		},
	})

	mm.Register(&Module{
		Metadata: ModuleMetadata{
			Name:        "auxiliary/dump/credentials",
			Type:        ModAuxiliary,
			Description: "Credential dumping from config files, env, git",
			Author:      "Alfannan Framework",
			Version:     "2.0",
			Rank:        RankGreat,
			Category:    "Dump",
			Platforms:   []string{"linux", "windows"},
		},
	})

	mm.Register(&Module{
		Metadata: ModuleMetadata{
			Name:        "post/linux/privesc",
			Type:        ModPost,
			Description: "Linux privilege escalation enumeration",
			Author:      "Alfannan Framework",
			Version:     "2.0",
			Rank:        RankGood,
			Category:    "Privilege Escalation",
			Platforms:   []string{"linux"},
		},
	})

	mm.Register(&Module{
		Metadata: ModuleMetadata{
			Name:        "post/windows/privesc",
			Type:        ModPost,
			Description: "Windows privilege escalation enumeration",
			Author:      "Alfannan Framework",
			Version:     "2.0",
			Rank:        RankGood,
			Category:    "Privilege Escalation",
			Platforms:   []string{"windows"},
		},
	})

	mm.Register(&Module{
		Metadata: ModuleMetadata{
			Name:        "payload/linux/reverse_shell",
			Type:        ModPayload,
			Description: "Linux reverse shell payload (bash/python/php/perl/nc/socat)",
			Author:      "Alfannan Framework",
			Version:     "2.0",
			Rank:        RankExcellent,
			Category:    "Reverse Shell",
			Platforms:   []string{"linux"},
			Options: []ModuleOption{
				{Name: "LHOST", Type: "address", Required: true, Description: "Listener IP"},
				{Name: "LPORT", Type: "port", Default: 4444, Description: "Listener port"},
				{Name: "LANG", Type: "string", Default: "bash", Description: "Shell language", Enum: []string{"bash", "python", "php", "perl", "nc", "socat", "ruby", "node", "lua", "golang"}},
			},
		},
	})

	mm.Register(&Module{
		Metadata: ModuleMetadata{
			Name:        "payload/windows/reverse_shell",
			Type:        ModPayload,
			Description: "Windows reverse shell payload (powershell/nc)",
			Author:      "Alfannan Framework",
			Version:     "2.0",
			Rank:        RankExcellent,
			Category:    "Reverse Shell",
			Platforms:   []string{"windows"},
			Options: []ModuleOption{
				{Name: "LHOST", Type: "address", Required: true, Description: "Listener IP"},
				{Name: "LPORT", Type: "port", Default: 4444, Description: "Listener port"},
				{Name: "LANG", Type: "string", Default: "powershell", Description: "Shell language", Enum: []string{"powershell", "nc", "python"}},
			},
		},
	})

	mm.Register(&Module{
		Metadata: ModuleMetadata{
			Name:        "pipeline/autopwn",
			Type:        ModPipeline,
			Description: "Full AutoPwn pipeline (recon, exploit, report)",
			Author:      "Alfannan Framework",
			Version:     "2.0",
			Rank:        RankExcellent,
			Category:    "Pipeline",
			Platforms:   []string{"multi"},
			Options: []ModuleOption{
				{Name: "RHOSTS", Type: "string", Required: true, Description: "Target host"},
				{Name: "DEEP", Type: "bool", Default: true, Description: "Deep scan"},
				{Name: "BANKING", Type: "bool", Default: false, Description: "Banking modules"},
				{Name: "AD_MODE", Type: "bool", Default: false, Description: "AD modules"},
			},
		},
	})

	mm.Register(&Module{
		Metadata: ModuleMetadata{
			Name:        "pipeline/mass_exploit",
			Type:        ModPipeline,
			Description: "Mass exploit across multiple targets",
			Author:      "Alfannan Framework",
			Version:     "2.0",
			Rank:        RankGreat,
			Category:    "Pipeline",
			Platforms:   []string{"multi"},
			Options: []ModuleOption{
				{Name: "RHOSTS", Type: "string", Required: true, Description: "Comma-separated targets"},
				{Name: "CONCURRENT", Type: "integer", Default: 5, Description: "Concurrent targets"},
			},
		},
	})

	mm.Register(&Module{
		Metadata: ModuleMetadata{
			Name:        "encoder/generic/base64",
			Type:        ModEncoder,
			Description: "Base64 encoder for payloads",
			Author:      "Alfannan Framework",
			Version:     "2.0",
			Rank:        RankGood,
			Category:    "Encoder",
			Platforms:   []string{"multi"},
		},
	})

	mm.Register(&Module{
		Metadata: ModuleMetadata{
			Name:        "encoder/generic/hex",
			Type:        ModEncoder,
			Description: "Hex encoder for payloads",
			Author:      "Alfannan Framework",
			Version:     "2.0",
			Rank:        RankGood,
			Category:    "Encoder",
			Platforms:   []string{"multi"},
		},
	})

	mm.Register(&Module{
		Metadata: ModuleMetadata{
			Name:        "nop/generic/simple",
			Type:        ModNop,
			Description: "Simple NOP generator",
			Author:      "Alfannan Framework",
			Version:     "2.0",
			Rank:        RankNormal,
			Category:    "NOP",
			Platforms:   []string{"multi"},
		},
	})
}

func init() {
	InitDefaultModules()
}

func ModulesShowInfo(name string) {
	GlobalModules.PrintModuleInfo(name)
}

func ModulesSearch(query string) []*Module {
	return GlobalModules.Search(query)
}

func ModulesList(modType ModuleType) {
	if modType == "" {
		for _, t := range []ModuleType{ModExploit, ModAuxiliary, ModPost, ModPayload, ModEncoder, ModPipeline, ModNop} {
			GlobalModules.PrintModules(t)
		}
		return
	}
	GlobalModules.PrintModules(modType)
}
