package core

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"
)

// ─── License Types ─────────────────────────────────────────────

type LicenseStatus string

const (
	LicenseValid       LicenseStatus = "valid"
	LicenseInvalid     LicenseStatus = "invalid"
	LicenseExpired     LicenseStatus = "expired"
	LicenseRevoked     LicenseStatus = "revoked"
	LicenseHeartbeatLost LicenseStatus = "heartbeat_lost"
)

type LicenseInfo struct {
	LicenseKey   string    `json:"license_key"`
	Status       LicenseStatus `json:"status"`
	HardwareID   string    `json:"hardware_id"`
	ExpiresAt    time.Time `json:"expires_at"`
	ActivatedAt  time.Time `json:"activated_at"`
	MaxActivations int     `json:"max_activations"`
	CurrentUsers int       `json:"current_users"`
	Tier         string    `json:"tier"` // "basic", "enterprise", "premium"
	Features     []string  `json:"features"`
	Metadata     map[string]string `json:"metadata"`
}

type HeartbeatRequest struct {
	LicenseKey string `json:"license_key"`
	HardwareID string `json:"hardware_id"`
	Timestamp  int64  `json:"timestamp"`
	Signature  string `json:"signature"`
	Version    string `json:"version"`
	Uptime     int64  `json:"uptime_seconds"`
}

type HeartbeatResponse struct {
	Status      LicenseStatus `json:"status"`
	Message     string        `json:"message"`
	ServerTime  int64         `json:"server_time"`
	NextInterval int          `json:"next_interval_seconds"`
	KillSwitch  bool          `json:"kill_switch"`
	KillReason  string        `json:"kill_reason,omitempty"`
}

type LicenseManager struct {
	mu              sync.RWMutex
	license         *LicenseInfo
	config          *SelfDefenseConfig
	client          *http.Client
	sharedSecret    []byte
	missedHeartbeats int
	running         bool
	stopCh          chan struct{}
}

var GlobalLicense *LicenseManager

func InitLicenseManager(cfg *SelfDefenseConfig) *LicenseManager {
	secret := DeriveRuntimeKey("alfannan_license_seed_2024")
	lm := &LicenseManager{
		config:       cfg,
		sharedSecret: secret,
		client: &http.Client{
			Timeout: 15 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					MinVersion: tls.VersionTLS12,
					InsecureSkipVerify: false,
				},
			},
		},
		stopCh: make(chan struct{}),
	}
	GlobalLicense = lm
	return lm
}

func (lm *LicenseManager) SetLicenseKey(key string) {
	lm.mu.Lock()
	defer lm.mu.Unlock()
	if lm.license == nil {
		lm.license = &LicenseInfo{}
	}
	lm.license.LicenseKey = key
}

func (lm *LicenseManager) ValidateLicense() (LicenseStatus, error) {
	lm.mu.RLock()
	key := lm.config.LicenseKey
	lm.mu.RUnlock()

	if key == "" {
		return LicenseInvalid, fmt.Errorf("no license key configured")
	}

	fp := CollectHardwareFingerprint()
	hardwareID := hex.EncodeToString(fp.FingerprintHash())

	req := HeartbeatRequest{
		LicenseKey: key,
		HardwareID: hardwareID,
		Timestamp:  time.Now().Unix(),
		Version:    Version,
	}

	sigInput := fmt.Sprintf("%s|%s|%d|%s", req.LicenseKey, req.HardwareID, req.Timestamp, req.Version)
	mac := hmac.New(sha256.New, lm.sharedSecret)
	mac.Write([]byte(sigInput))
	req.Signature = hex.EncodeToString(mac.Sum(nil))

	data, _ := json.Marshal(req)
	resp, err := lm.client.Post(
		lm.config.LicenseServerURL+"/api/v1/license/verify",
		"application/json",
		bytes.NewReader(data),
	)
	if err != nil {
		return LicenseHeartbeatLost, fmt.Errorf("license server unreachable: %w", err)
	}
	defer resp.Body.Close()

	var lr HeartbeatResponse
	if err := json.NewDecoder(resp.Body).Decode(&lr); err != nil {
		return LicenseInvalid, fmt.Errorf("invalid license response: %w", err)
	}

	if lr.KillSwitch {
		fmt.Fprintf(os.Stderr, "\n  %s🔥 LICENSE KILL SWITCH ACTIVATED: %s%s\n", Red+Bold, lr.KillReason, Reset)
		go GlobalSelfDefense.triggerKillSwitch("license_kill:" + lr.KillReason)
		return LicenseRevoked, fmt.Errorf("license revoked: %s", lr.KillReason)
	}

	lm.mu.Lock()
	lm.license.Status = lr.Status
	lm.missedHeartbeats = 0
	if lr.NextInterval > 0 {
		lm.config.HeartbeatInterval = time.Duration(lr.NextInterval) * time.Second
	}
	lm.mu.Unlock()

	return lr.Status, nil
}

func (lm *LicenseManager) heartbeatLoop() {
	ticker := time.NewTicker(lm.config.HeartbeatInterval)
	defer ticker.Stop()

	for {
		select {
		case <-lm.stopCh:
			return
		case <-ticker.C:
			status, err := lm.ValidateLicense()
			if err != nil {
				lm.mu.Lock()
				lm.missedHeartbeats++
				misses := lm.missedHeartbeats
				maxMisses := lm.config.MaxHeartbeatMisses
				killOnLoss := lm.config.KillOnHeartbeatLoss
				lm.mu.Unlock()

				fmt.Fprintf(os.Stderr, "  %s⚠ Heartbeat %d/%d failed: %v%s\n",
					Yellow, misses, maxMisses, err, Reset)

				if killOnLoss && misses >= maxMisses {
					fmt.Fprintf(os.Stderr, "\n  %s🔥 HEARTBEAT LOST - Kill switch activating%s\n", Red+Bold, Reset)
					GlobalSelfDefense.triggerKillSwitch("heartbeat_max_misses")
				}
			}
			if status == LicenseRevoked || status == LicenseExpired {
				fmt.Fprintf(os.Stderr, "\n  %s🔥 License %s - terminating%s\n", Red+Bold, status, Reset)
				GlobalSelfDefense.triggerKillSwitch("license_" + string(status))
			}
		}
	}
}

func (lm *LicenseManager) Stop() {
	close(lm.stopCh)
}

func (lm *LicenseManager) ActivateLicense(key, serverURL string) (*LicenseInfo, error) {
	lm.mu.Lock()
	lm.config.LicenseKey = key
	lm.config.LicenseServerURL = serverURL
	lm.mu.Unlock()

	status, err := lm.ValidateLicense()
	if err != nil {
		return nil, err
	}

	if status != LicenseValid {
		return nil, fmt.Errorf("license validation failed: %s", status)
	}

	lm.mu.RLock()
	info := lm.license
	lm.mu.RUnlock()
	return info, nil
}

// ─── License Server API (for the Enterprise server side) ───────

type LicenseServer struct {
	mu         sync.RWMutex
	licenses   map[string]*LicenseInfo
	secret     []byte
	clients    map[string]*LicenseClientInfo
}

type LicenseClientInfo struct {
	HardwareID string    `json:"hardware_id"`
	LastSeen   time.Time `json:"last_seen"`
	Version    string    `json:"version"`
	Uptime     int64     `json:"uptime"`
}

func NewLicenseServer(secret []byte) *LicenseServer {
	return &LicenseServer{
		licenses: make(map[string]*LicenseInfo),
		secret:   secret,
		clients:  make(map[string]*LicenseClientInfo),
	}
}

func (ls *LicenseServer) AddLicense(li *LicenseInfo) {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	ls.licenses[li.LicenseKey] = li
}

func (ls *LicenseServer) RevokeLicense(key string) {
	ls.mu.Lock()
	defer ls.mu.Unlock()
	if li, ok := ls.licenses[key]; ok {
		li.Status = LicenseRevoked
	}
}

func (ls *LicenseServer) HandleVerify(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "method not allowed", 405)
		return
	}

	var req HeartbeatRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", 400)
		return
	}

	sigInput := fmt.Sprintf("%s|%s|%d|%s", req.LicenseKey, req.HardwareID, req.Timestamp, req.Version)
	mac := hmac.New(sha256.New, ls.secret)
	mac.Write([]byte(sigInput))
	expectedSig := hex.EncodeToString(mac.Sum(nil))

	if req.Signature != expectedSig {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(401)
		json.NewEncoder(w).Encode(HeartbeatResponse{
			Status:  LicenseInvalid,
			Message: "invalid signature",
		})
		return
	}

	ls.mu.RLock()
	li, exists := ls.licenses[req.LicenseKey]
	ls.mu.RUnlock()

	if !exists {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(403)
		json.NewEncoder(w).Encode(HeartbeatResponse{
			Status:  LicenseInvalid,
			Message: "license key not found",
		})
		return
	}

	if li.Status == LicenseRevoked {
		json.NewEncoder(w).Encode(HeartbeatResponse{
			Status:     LicenseRevoked,
			Message:    "license has been revoked",
			KillSwitch: true,
			KillReason: "License revoked by administrator",
		})
		return
	}

	if time.Now().After(li.ExpiresAt) {
		json.NewEncoder(w).Encode(HeartbeatResponse{
			Status:     LicenseExpired,
			Message:    "license has expired",
			KillSwitch: true,
			KillReason: "License expired on " + li.ExpiresAt.Format("2006-01-02"),
		})
		return
	}

	ls.mu.Lock()
	ls.clients[req.LicenseKey] = &LicenseClientInfo{
		HardwareID: req.HardwareID,
		LastSeen:   time.Now(),
		Version:    req.Version,
		Uptime:     req.Uptime,
	}
	ls.mu.Unlock()

	response := HeartbeatResponse{
		Status:       LicenseValid,
		Message:      "license valid",
		ServerTime:   time.Now().Unix(),
		NextInterval: 30,
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}

// ─── Payload Encryption (Core Engine Encryption) ──────────────

type EncryptedPayload struct {
	Data      string `json:"data"`
	IV        string `json:"iv"`
	Checksum  string `json:"checksum"`
}

func EncryptPayload(plaintext []byte, key []byte) (*EncryptedPayload, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes new cipher: %w", err)
	}

	iv := make([]byte, aes.BlockSize)
	if _, err := rand.Read(iv); err != nil {
		return nil, fmt.Errorf("rand read: %w", err)
	}

	padded := pkcs7Pad(plaintext, aes.BlockSize)
	ciphertext := make([]byte, len(padded))
	mode := cipher.NewCBCEncrypter(block, iv)
	mode.CryptBlocks(ciphertext, padded)

	checksum := sha256.Sum256(ciphertext)

	return &EncryptedPayload{
		Data:     base64.StdEncoding.EncodeToString(ciphertext),
		IV:       base64.StdEncoding.EncodeToString(iv),
		Checksum: hex.EncodeToString(checksum[:]),
	}, nil
}

func DecryptPayload(ep *EncryptedPayload, key []byte) ([]byte, error) {
	ciphertext, err := base64.StdEncoding.DecodeString(ep.Data)
	if err != nil {
		return nil, fmt.Errorf("base64 decode: %w", err)
	}

	iv, err := base64.StdEncoding.DecodeString(ep.IV)
	if err != nil {
		return nil, fmt.Errorf("iv decode: %w", err)
	}

	actual := sha256.Sum256(ciphertext)
	expected, err := hex.DecodeString(ep.Checksum)
	if err != nil || !hmac.Equal(actual[:], expected) {
		return nil, fmt.Errorf("payload checksum mismatch - data integrity compromised")
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes new cipher: %w", err)
	}

	if len(ciphertext)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("ciphertext not a multiple of block size")
	}

	mode := cipher.NewCBCDecrypter(block, iv)
	plaintext := make([]byte, len(ciphertext))
	mode.CryptBlocks(plaintext, ciphertext)

	return pkcs7Unpad(plaintext)
}

func pkcs7Pad(data []byte, blockSize int) []byte {
	padding := blockSize - len(data)%blockSize
	padtext := bytes.Repeat([]byte{byte(padding)}, padding)
	return append(data, padtext...)
}

func pkcs7Unpad(data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("empty data")
	}
	padding := int(data[len(data)-1])
	if padding > len(data) || padding > 256 {
		return nil, fmt.Errorf("invalid padding size")
	}
	for i := len(data) - padding; i < len(data); i++ {
		if int(data[i]) != padding {
			return nil, fmt.Errorf("invalid padding")
		}
	}
	return data[:len(data)-padding], nil
}

// ─── Temporary In-Memory Execution ─────────────────────────────

type TempExecutor struct {
	key        []byte
	cache      map[string]*SecureMemory
}

func NewTempExecutor(key []byte) *TempExecutor {
	return &TempExecutor{
		key:   key,
		cache: make(map[string]*SecureMemory),
	}
}

func (te *TempExecutor) LoadAndExecute(payload *EncryptedPayload, fn func([]byte) error) error {
	plaintext, err := DecryptPayload(payload, te.key)
	if err != nil {
		return fmt.Errorf("decrypt failed: %w", err)
	}

	sm := NewSecureMemory(len(plaintext))
	sm.Write(plaintext)
	sm.Lock()

	for i := range plaintext {
		plaintext[i] = 0
	}

	sm.Unlock()
	data := sm.Read()

	if err := fn(data); err != nil {
		return err
	}

	sm.Wipe()
	return nil
}


