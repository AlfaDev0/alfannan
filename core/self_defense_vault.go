package core

import (
	"crypto/aes"
	"crypto/cipher"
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

// ─── Config Vault Engine ──────────────────────────────────────
// خزنة إعدادات مشفرة - تخزين واستعادة آمن مع حماية متعددة الطبقات

type VaultEngine struct {
	mu          sync.RWMutex
	vaultPath   string
	masterKey   []byte
	entries     map[string]VaultEntry
	running     bool
	stopCh      chan struct{}
	backupPaths []string
}

type VaultEntry struct {
	ID        string    `json:"id"`
	Data      string    `json:"data"`
	Nonce     string    `json:"nonce"`
	Created   time.Time `json:"created"`
	Expires   time.Time `json:"expires"`
	AccessKey string    `json:"-"`
	Hmac      string    `json:"hmac"`
}

type VaultConfig struct {
	Version   int                   `json:"version"`
	Created   time.Time             `json:"created"`
	Updated   time.Time             `json:"updated"`
	Entries   map[string]VaultEntry `json:"entries"`
	Integrity string                `json:"integrity"`
}

var GlobalVault *VaultEngine

func InitVaultEngine(vaultPath string) *VaultEngine {
	if vaultPath == "" {
		vaultPath = filepath.Join(os.TempDir(), ".alfannan_vault", "vault.dat")
	}

	key := make([]byte, 32)
	rand.Read(key)

	v := &VaultEngine{
		vaultPath:   vaultPath,
		masterKey:   key,
		entries:     make(map[string]VaultEntry),
		stopCh:      make(chan struct{}),
		backupPaths: []string{},
	}
	GlobalVault = v
	return v
}

func (ve *VaultEngine) Start() {
	ve.mu.Lock()
	defer ve.mu.Unlock()
	if ve.running {
		return
	}
	ve.running = true
	os.MkdirAll(filepath.Dir(ve.vaultPath), 0700)
	ve.load()
	go ve.loop()
}

func (ve *VaultEngine) loop() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ve.stopCh:
			return
		case <-ticker.C:
			ve.autoSave()
			ve.purgeExpired()
		}
	}
}

// 1. Store Encrypted Configuration
func (ve *VaultEngine) Set(id string, data []byte, ttl time.Duration) error {
	ve.mu.Lock()
	defer ve.mu.Unlock()

	entryKey := make([]byte, 32)
	rand.Read(entryKey)

	block, err := aes.NewCipher(entryKey)
	if err != nil {
		return err
	}

	aesGCM, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}

	nonce := make([]byte, aesGCM.NonceSize())
	rand.Read(nonce)

	encrypted := aesGCM.Seal(nil, nonce, data, nil)

	entry := VaultEntry{
		ID:        id,
		Data:      base64.StdEncoding.EncodeToString(encrypted),
		Nonce:     base64.StdEncoding.EncodeToString(nonce),
		Created:   time.Now(),
		Expires:   time.Now().Add(ttl),
		AccessKey: base64.StdEncoding.EncodeToString(entryKey),
	}

	entry.Hmac = ve.signEntry(entry)
	ve.entries[id] = entry

	return nil
}

// 2. Retrieve Decrypted Configuration
func (ve *VaultEngine) Get(id string) ([]byte, error) {
	ve.mu.RLock()
	defer ve.mu.RUnlock()

	entry, ok := ve.entries[id]
	if !ok {
		return nil, fmt.Errorf("entry not found: %s", id)
	}

	if time.Now().After(entry.Expires) {
		return nil, fmt.Errorf("entry expired: %s", id)
	}

	if !ve.verifyEntry(entry) {
		return nil, fmt.Errorf("entry integrity check failed: %s", id)
	}

	encrypted, err := base64.StdEncoding.DecodeString(entry.Data)
	if err != nil {
		return nil, err
	}

	nonce, err := base64.StdEncoding.DecodeString(entry.Nonce)
	if err != nil {
		return nil, err
	}

	key, err := base64.StdEncoding.DecodeString(entry.AccessKey)
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	aesGCM, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	plaintext, err := aesGCM.Open(nil, nonce, encrypted, nil)
	if err != nil {
		return nil, fmt.Errorf("decryption failed: %w", err)
	}

	wiped := make([]byte, len(key))
	copy(wiped, key)
	for i := range wiped {
		wiped[i] = 0
	}

	return plaintext, nil
}

// 3. Delete Entry
func (ve *VaultEngine) Delete(id string) {
	ve.mu.Lock()
	defer ve.mu.Unlock()
	delete(ve.entries, id)
}

// 4. List All Entry IDs
func (ve *VaultEngine) List() []string {
	ve.mu.RLock()
	defer ve.mu.RUnlock()
	var ids []string
	for id := range ve.entries {
		ids = append(ids, id)
	}
	return ids
}

// 5. Auto-Save to Disk
func (ve *VaultEngine) autoSave() error {
	ve.mu.RLock()
	cfg := VaultConfig{
		Version: 1,
		Created: time.Now(),
		Updated: time.Now(),
		Entries: ve.entries,
	}
	ve.mu.RUnlock()

	data, err := json.Marshal(cfg)
	if err != nil {
		return err
	}

	integrity := sha256Hash(data)
	cfg.Integrity = hex.EncodeToString(integrity)

	data, err = json.Marshal(cfg)
	if err != nil {
		return err
	}

	encrypted, err := ve.encryptVault(data)
	if err != nil {
		return err
	}

	return os.WriteFile(ve.vaultPath, encrypted, 0600)
}

func (ve *VaultEngine) encryptVault(data []byte) ([]byte, error) {
	block, err := aes.NewCipher(ve.masterKey)
	if err != nil {
		return nil, err
	}
	aesGCM, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aesGCM.NonceSize())
	rand.Read(nonce)
	return aesGCM.Seal(nonce, nonce, data, nil), nil
}

func (ve *VaultEngine) decryptVault(data []byte) ([]byte, error) {
	block, err := aes.NewCipher(ve.masterKey)
	if err != nil {
		return nil, err
	}
	aesGCM, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonceSize := aesGCM.NonceSize()
	if len(data) < nonceSize {
		return nil, fmt.Errorf("vault data too short")
	}
	nonce, ciphertext := data[:nonceSize], data[nonceSize:]
	return aesGCM.Open(nil, nonce, ciphertext, nil)
}

// 6. Load from Disk
func (ve *VaultEngine) load() {
	data, err := os.ReadFile(ve.vaultPath)
	if err != nil {
		return
	}

	decrypted, err := ve.decryptVault(data)
	if err != nil {
		return
	}

	var cfg VaultConfig
	if err := json.Unmarshal(decrypted, &cfg); err != nil {
		return
	}

	expectedHash, err := hex.DecodeString(cfg.Integrity)
	if err != nil {
		return
	}

	cfg.Integrity = ""
	verifyData, _ := json.Marshal(cfg)
	actualHash := sha256Hash(verifyData)

	if !hmac.Equal(expectedHash, actualHash) {
		return
	}

	ve.mu.Lock()
	ve.entries = cfg.Entries
	ve.mu.Unlock()
}

// 7. Purge Expired Entries
func (ve *VaultEngine) purgeExpired() {
	ve.mu.Lock()
	defer ve.mu.Unlock()
	now := time.Now()
	for id, entry := range ve.entries {
		if now.After(entry.Expires) {
			delete(ve.entries, id)
		}
	}
}

// 8. Signing and Verification
func (ve *VaultEngine) signEntry(entry VaultEntry) string {
	data := []byte(entry.ID + entry.Data + entry.Nonce + entry.Created.String())
	mac := hmac.New(sha256.New, ve.masterKey)
	mac.Write(data)
	return hex.EncodeToString(mac.Sum(nil))
}

func (ve *VaultEngine) verifyEntry(entry VaultEntry) bool {
	expected := ve.signEntry(entry)
	return hmac.Equal([]byte(expected), []byte(entry.Hmac))
}

// 9. Create Backup
func (ve *VaultEngine) Backup() error {
	backupDir := filepath.Join(os.TempDir(), ".alfannan_vault_backup")
	os.MkdirAll(backupDir, 0700)

	backupPath := filepath.Join(backupDir,
		fmt.Sprintf("vault_%s.bak", time.Now().Format("20060102_150405")))

	ve.mu.RLock()
	cfg := VaultConfig{
		Version: 1,
		Created: time.Now(),
		Updated: time.Now(),
		Entries: ve.entries,
	}
	ve.mu.RUnlock()

	data, _ := json.Marshal(cfg)
	encrypted, _ := ve.encryptVault(data)

	if err := os.WriteFile(backupPath, encrypted, 0600); err != nil {
		return err
	}

	ve.mu.Lock()
	ve.backupPaths = append(ve.backupPaths, backupPath)
	ve.mu.Unlock()

	return nil
}

// 10. Restore from Backup
func (ve *VaultEngine) RestoreLatest() error {
	backupDir := filepath.Join(os.TempDir(), ".alfannan_vault_backup")
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		return err
	}

	var latest string
	var latestTime time.Time
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if info.ModTime().After(latestTime) {
			latest = filepath.Join(backupDir, entry.Name())
			latestTime = info.ModTime()
		}
	}

	if latest == "" {
		return fmt.Errorf("no backups found")
	}

	data, err := os.ReadFile(latest)
	if err != nil {
		return err
	}

	decrypted, err := ve.decryptVault(data)
	if err != nil {
		return err
	}

	var cfg VaultConfig
	if err := json.Unmarshal(decrypted, &cfg); err != nil {
		return err
	}

	ve.mu.Lock()
	ve.entries = cfg.Entries
	ve.mu.Unlock()

	return nil
}

func (ve *VaultEngine) GetStats() map[string]interface{} {
	ve.mu.RLock()
	defer ve.mu.RUnlock()
	return map[string]interface{}{
		"entries": len(ve.entries),
		"backups": len(ve.backupPaths),
		"path":    ve.vaultPath,
	}
}

func (ve *VaultEngine) Stop() {
	ve.mu.Lock()
	defer ve.mu.Unlock()
	if !ve.running {
		return
	}
	ve.autoSave()
	ve.running = false
	close(ve.stopCh)
}

func sha256Hash(data []byte) []byte {
	h := sha256.Sum256(data)
	return h[:]
}

var _ = strings.Join
var _ = fmt.Sprintf
