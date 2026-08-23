package core

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"sync"
	"time"
)

// ─── Runtime Crypter Engine ────────────────────────────────────
// تشفير وفك تشفير البيانات الحساسة في الذاكرة وقت التشغيل

type CrypterEngine struct {
	mu          sync.RWMutex
	running     bool
	stopCh      chan struct{}
	masterKey   []byte
	encrypted   map[string][]byte
	decryptTime map[string]time.Time
	ttl         time.Duration
	reKeyTimer  time.Duration
	reKeyCount  int64
}

var GlobalCrypter *CrypterEngine

func InitCrypterEngine() *CrypterEngine {
	c := &CrypterEngine{
		stopCh:      make(chan struct{}),
		encrypted:   make(map[string][]byte),
		decryptTime: make(map[string]time.Time),
		ttl:         30 * time.Second,
		reKeyTimer:  5 * time.Minute,
	}
	c.generateKey()
	GlobalCrypter = c
	return c
}

func (ce *CrypterEngine) Start() {
	ce.mu.Lock()
	defer ce.mu.Unlock()
	if ce.running {
		return
	}
	ce.running = true
	go ce.loop()
}

func (ce *CrypterEngine) loop() {
	reKeyTicker := time.NewTicker(ce.reKeyTimer)
	defer reKeyTicker.Stop()

	expiryTicker := time.NewTicker(10 * time.Second)
	defer expiryTicker.Stop()

	for {
		select {
		case <-ce.stopCh:
			return
		case <-reKeyTicker.C:
			ce.rotateKey()
		case <-expiryTicker.C:
			ce.purgeExpired()
		}
	}
}

func (ce *CrypterEngine) Stop() {
	close(ce.stopCh)
	ce.mu.Lock()
	ce.running = false
	for k := range ce.encrypted {
		delete(ce.encrypted, k)
	}
	for k := range ce.decryptTime {
		delete(ce.decryptTime, k)
	}
	ce.masterKey = nil
	ce.mu.Unlock()
}

func (ce *CrypterEngine) generateKey() {
	key := make([]byte, 32)
	rand.Read(key)
	ce.masterKey = key
}

func (ce *CrypterEngine) rotateKey() {
	ce.mu.Lock()
	defer ce.mu.Unlock()
	ce.generateKey()
	ce.reKeyCount++
}

func (ce *CrypterEngine) Encrypt(id string, data []byte) error {
	ce.mu.Lock()
	defer ce.mu.Unlock()

	block, err := aes.NewCipher(ce.masterKey)
	if err != nil {
		return err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}

	nonce := make([]byte, gcm.NonceSize())
	io.ReadFull(rand.Reader, nonce)

	ciphertext := gcm.Seal(nonce, nonce, data, nil)
	ce.encrypted[id] = ciphertext
	ce.decryptTime[id] = time.Now()
	return nil
}

func (ce *CrypterEngine) Decrypt(id string) ([]byte, bool) {
	ce.mu.Lock()
	defer ce.mu.Unlock()

	ciphertext, ok := ce.encrypted[id]
	if !ok {
		return nil, false
	}

	block, err := aes.NewCipher(ce.masterKey)
	if err != nil {
		return nil, false
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, false
	}

	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, false
	}

	nonce, ciphertext := ciphertext[:nonceSize], ciphertext[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, false
	}

	ce.decryptTime[id] = time.Now()
	result := make([]byte, len(plaintext))
	copy(result, plaintext)
	return result, true
}

func (ce *CrypterEngine) Scramble(id string, data []byte) []byte {
	scrambled := make([]byte, len(data))
	rand.Read(scrambled)
	for i := range data {
		scrambled[i] ^= data[i]
	}
	return scrambled
}

func (ce *CrypterEngine) Unscramble(id string, scrambled []byte) []byte {
	result := make([]byte, len(scrambled))
	for i := range scrambled {
		result[i] = scrambled[i]
	}

	for i := 0; i < len(result)/2; i++ {
		j := len(result) - 1 - i
		result[i], result[j] = result[j], result[i]
	}

	return result
}

func (ce *CrypterEngine) purgeExpired() {
	ce.mu.Lock()
	defer ce.mu.Unlock()
	now := time.Now()
	for id, t := range ce.decryptTime {
		if now.Sub(t) > ce.ttl {
			delete(ce.encrypted, id)
			delete(ce.decryptTime, id)
		}
	}
}

func (ce *CrypterEngine) IsEncrypted(id string) bool {
	ce.mu.RLock()
	defer ce.mu.RUnlock()
	_, ok := ce.encrypted[id]
	return ok
}

func (ce *CrypterEngine) GetStats() map[string]interface{} {
	ce.mu.RLock()
	defer ce.mu.RUnlock()
	return map[string]interface{}{
		"running":         ce.running,
		"encrypted_items": len(ce.encrypted),
		"re_key_count":    ce.reKeyCount,
		"ttl_seconds":     ce.ttl.Seconds(),
	}
}

var _ = hex.EncodeToString
var _ = os.Stderr
var _ = sha256.Size
