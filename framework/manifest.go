package framework

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

type Manifest struct {
	SchemaVersion string         `json:"schema_version"`
	Module        ModuleManifest `json:"module"`
	Build         BuildInfo      `json:"build,omitempty"`
	Signing       SigningInfo    `json:"signing,omitempty"`
}

type ModuleManifest struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Version      string   `json:"version"`
	Author       string   `json:"author"`
	Description  string   `json:"description"`
	Type         string   `json:"type"`
	Tags         []string `json:"tags,omitempty"`
	Platforms    []string `json:"platforms,omitempty"`
	Dependencies []string `json:"dependencies,omitempty"`
	MinVersion   string   `json:"min_version,omitempty"`
	License      string   `json:"license,omitempty"`
	Repository   string   `json:"repository,omitempty"`
	Icon         string   `json:"icon,omitempty"`
	Color        string   `json:"color,omitempty"`

	EntryPoint string `json:"entry_point"`
	Language   string `json:"language"`
	File       string `json:"file"`
}

type BuildInfo struct {
	GoVersion string `json:"go_version,omitempty"`
	BuildTime string `json:"build_time,omitempty"`
	CommitSHA string `json:"commit_sha,omitempty"`
	Arch      string `json:"arch,omitempty"`
	OS        string `json:"os,omitempty"`
}

type SigningInfo struct {
	Signature    string `json:"signature,omitempty"`
	PublicKey    string `json:"public_key,omitempty"`
	KeyID        string `json:"key_id,omitempty"`
	SignedBy     string `json:"signed_by,omitempty"`
	Timestamp    string `json:"timestamp,omitempty"`
}

type ModuleFile struct {
	Path       string
	Manifest   Manifest
	IsEmbedded bool
}

func LoadManifest(path string) (*Manifest, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read manifest %s: %w", path, err)
	}

	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("failed to parse manifest %s: %w", path, err)
	}

	if err := m.Validate(); err != nil {
		return nil, fmt.Errorf("invalid manifest %s: %w", path, err)
	}

	return &m, nil
}

func (m *Manifest) Validate() error {
	if m.SchemaVersion == "" {
		m.SchemaVersion = "1.0"
	}
	if m.Module.ID == "" {
		return fmt.Errorf("module ID is required")
	}
	if m.Module.Name == "" {
		return fmt.Errorf("module name is required")
	}
	if m.Module.Version == "" {
		return fmt.Errorf("module version is required")
	}
	if m.Module.Type == "" {
		return fmt.Errorf("module type is required")
	}
	if m.Module.EntryPoint == "" {
		return fmt.Errorf("entry_point is required")
	}
	return nil
}

func DiscoverManifests(dir string) ([]ModuleFile, error) {
	var modules []ModuleFile

	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		if info.Name() != "module.json" {
			return nil
		}

		manifest, err := LoadManifest(path)
		if err != nil {
			return fmt.Errorf("error loading %s: %w", path, err)
		}

		modules = append(modules, ModuleFile{
			Path:     filepath.Dir(path),
			Manifest: *manifest,
		})
		return nil
	})

	return modules, err
}

func WriteManifest(path string, manifest *Manifest) error {
	data, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal manifest: %w", err)
	}
	return os.WriteFile(path, data, 0644)
}
