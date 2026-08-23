package core

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type ResourceScript struct {
	Path     string
	Name     string
	Commands []string
	Author   string
	Date     string
	Enabled  bool
}

type ResourceManager struct {
	Scripts  map[string]*ResourceScript
	History  []string
}

var GlobalResources = NewResourceManager()

func NewResourceManager() *ResourceManager {
	return &ResourceManager{
		Scripts: make(map[string]*ResourceScript),
	}
}

func (rm *ResourceManager) Load(path string) (*ResourceScript, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	script := &ResourceScript{
		Path:    path,
		Name:    filepath.Base(path),
		Enabled: true,
	}

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			if strings.HasPrefix(line, "# Author:") {
				script.Author = strings.TrimSpace(line[9:])
			}
			if strings.HasPrefix(line, "# Date:") {
				script.Date = strings.TrimSpace(line[7:])
			}
			continue
		}
		script.Commands = append(script.Commands, line)
	}

	rm.Scripts[script.Name] = script
	rm.History = append(rm.History, fmt.Sprintf("Loaded resource: %s (%d commands)", script.Name, len(script.Commands)))

	return script, scanner.Err()
}

func (rm *ResourceManager) LoadDirectory(dir string) error {
	return filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() || !strings.HasSuffix(path, ".rc") {
			return nil
		}
		_, err2 := rm.Load(path)
		return err2
	})
}

func (rm *ResourceManager) Execute(name string, console *Console) error {
	script, ok := rm.Scripts[name]
	if !ok {
		path := name
		if _, err := os.Stat(path); err == nil {
			script, err = rm.Load(path)
			if err != nil {
				return err
			}
		} else {
			return fmt.Errorf("resource script '%s' not found", name)
		}
	}

	if !script.Enabled {
		return fmt.Errorf("resource script '%s' is disabled", name)
	}

	fmt.Printf("\n  %s[*]%s Executing resource script: %s (%d commands)\n",
		Cyan, Reset, script.Name, len(script.Commands))

	for i, cmd := range script.Commands {
		fmt.Printf("  %s[%d/%d]%s %s\n", BrightBlack, i+1, len(script.Commands), Reset, cmd)
		if console != nil {
			console.handleCommand(cmd)
		}
		time.Sleep(100 * time.Millisecond)
	}

	fmt.Printf("\n  %s[+]%s Resource script '%s' completed\n", Green, Reset, script.Name)
	return nil
}

func (rm *ResourceManager) Create(name string, commands []string) *ResourceScript {
	script := &ResourceScript{
		Name:     name,
		Commands: commands,
		Enabled:  true,
		Date:     time.Now().Format(time.RFC1123),
		Author:   "Alfannan User",
	}
	rm.Scripts[name] = script
	return script
}

func (rm *ResourceManager) Save(script *ResourceScript, path string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	_, err = f.WriteString(fmt.Sprintf("# Alfannan Resource Script\n"))
	if err != nil {
		return err
	}
	_, err = f.WriteString(fmt.Sprintf("# Author: %s\n", script.Author))
	if err != nil {
		return err
	}
	_, err = f.WriteString(fmt.Sprintf("# Date: %s\n", script.Date))
	if err != nil {
		return err
	}
	_, err = f.WriteString(fmt.Sprintf("# Commands: %d\n\n", len(script.Commands)))
	if err != nil {
		return err
	}

	for _, cmd := range script.Commands {
		_, err = f.WriteString(cmd + "\n")
		if err != nil {
			return err
		}
	}

	return nil
}

func (rm *ResourceManager) List() {
	if len(rm.Scripts) == 0 {
		fmt.Printf("  %sNo resource scripts loaded%s\n", BrightBlack, Reset)
		return
	}

	fmt.Printf("\n  %sResource Scripts%s\n", Bold, Reset)
	fmt.Printf("  %s\n", strings.Repeat("═", 50))
	for _, s := range rm.Scripts {
		fmt.Printf("  %s%-25s%s %d commands %s\n",
			Cyan, s.Name, Reset, len(s.Commands),
			map[bool]string{true: Green + "[loaded]" + Reset, false: Yellow + "[disabled]" + Reset}[s.Enabled],
		)
	}
	fmt.Printf("  %sTotal: %d scripts%s\n\n", BrightBlack, len(rm.Scripts), Reset)
}

func (rm *ResourceManager) Remove(name string) bool {
	if _, ok := rm.Scripts[name]; ok {
		delete(rm.Scripts, name)
		return true
	}
	return false
}

func GenerateAutoPwnResource(target, outputPath string) error {
	commands := []string{
		fmt.Sprintf("# AutoPwn resource for %s", target),
		fmt.Sprintf("set RHOSTS %s", target),
		"set DEEP true",
		"set THREADS 200",
		"run",
	}

	if outputPath == "" {
		outputPath = fmt.Sprintf("autopwn_%s.rc", strings.ReplaceAll(target, ":", "_"))
	}

	script := GlobalResources.Create(outputPath, commands)
	script.Author = "Alfannan AutoPwn Generator"

	return GlobalResources.Save(script, outputPath)
}

func GenerateMassScanResource(targets []string, outputPath string) error {
	commands := []string{
		"use auxiliary/scanner/portscan",
		fmt.Sprintf("set RHOSTS %s", strings.Join(targets, ",")),
		"set PORTS 1-10000",
		"set THREADS 500",
		"run",
	}

	if outputPath == "" {
		outputPath = "mass_scan.rc"
	}

	script := GlobalResources.Create(outputPath, commands)
	return GlobalResources.Save(script, outputPath)
}

func ConsoleLoadAndExecuteRC(path string) {
	_, err := GlobalResources.Load(path)
	if err != nil {
		fmt.Printf("  %sError loading resource: %s%s\n", Red, err, Reset)
		return
	}

	name := filepath.Base(path)
	err = GlobalResources.Execute(name, GlobalConsole)
	if err != nil {
		fmt.Printf("  %sError executing resource: %s%s\n", Red, err, Reset)
	}
}

func init() {
	homeDir, _ := os.UserHomeDir()
	rcDir := filepath.Join(homeDir, ".alfannan", "scripts")
	if _, err := os.Stat(rcDir); err == nil {
		_ = GlobalResources.LoadDirectory(rcDir)
	}
}
