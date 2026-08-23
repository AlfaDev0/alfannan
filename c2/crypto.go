package c2

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
)

type CryptoManager struct {
	Key []byte
}

func NewCryptoManager(psk string) *CryptoManager {
	hash := sha256.Sum256([]byte(psk))
	return &CryptoManager{Key: hash[:]}
}

func (cm *CryptoManager) Encrypt(plaintext []byte) (string, error) {
	block, err := aes.NewCipher(cm.Key)
	if err != nil {
		return "", err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}

	ciphertext := gcm.Seal(nonce, nonce, plaintext, nil)
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

func (cm *CryptoManager) Decrypt(cipherB64 string) ([]byte, error) {
	ciphertext, err := base64.StdEncoding.DecodeString(cipherB64)
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(cm.Key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, fmt.Errorf("ciphertext too short")
	}

	nonce, ciphertext := ciphertext[:nonceSize], ciphertext[nonceSize:]
	return gcm.Open(nil, nonce, ciphertext, nil)
}

func (cm *CryptoManager) EncryptHex(plaintext []byte) (string, error) {
	enc, err := cm.Encrypt(plaintext)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString([]byte(enc)), nil
}

func (cm *CryptoManager) DecryptHex(cipherHex string) ([]byte, error) {
	dec, err := hex.DecodeString(cipherHex)
	if err != nil {
		return nil, err
	}
	return cm.Decrypt(string(dec))
}

func (cm *CryptoManager) EncryptRaw(plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(cm.Key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

func (cm *CryptoManager) DecryptRaw(data []byte) ([]byte, error) {
	block, err := aes.NewCipher(cm.Key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonceSize := gcm.NonceSize()
	if len(data) < nonceSize {
		return nil, fmt.Errorf("data too short")
	}

	nonce, ciphertext := data[:nonceSize], data[nonceSize:]
	return gcm.Open(nil, nonce, ciphertext, nil)
}

func GeneratePSK() string {
	key := make([]byte, 32)
	rand.Read(key)
	return hex.EncodeToString(key)
}


