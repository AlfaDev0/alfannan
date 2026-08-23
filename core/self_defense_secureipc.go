package core

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"io"
	"os"
	"sync"
	"time"
)

// ─── Secure IPC Engine ─────────────────────────────────────────
// اتصال مشفر بين العمليات عبر الذاكرة المشتركة والأنابيب

type SecureIPCEngine struct {
	mu            sync.RWMutex
	running       bool
	stopCh        chan struct{}
	channels      map[string]*SecureChannel
	key           []byte
	numMessages   int64
	lastMessageAt time.Time
}

type SecureChannel struct {
	id      string
	key     []byte
	pipeR   *os.File
	pipeW   *os.File
	created time.Time
}

var GlobalSecureIPC *SecureIPCEngine

func InitSecureIPCEngine() *SecureIPCEngine {
	s := &SecureIPCEngine{
		stopCh:   make(chan struct{}),
		channels: make(map[string]*SecureChannel),
	}
	s.generateKey()
	GlobalSecureIPC = s
	return s
}

func (si *SecureIPCEngine) Start() {
	si.mu.Lock()
	defer si.mu.Unlock()
	if si.running {
		return
	}
	si.running = true
}

func (si *SecureIPCEngine) Stop() {
	close(si.stopCh)
	si.mu.Lock()
	si.running = false
	for id, ch := range si.channels {
		ch.pipeR.Close()
		ch.pipeW.Close()
		delete(si.channels, id)
	}
	si.mu.Unlock()
}

func (si *SecureIPCEngine) generateKey() {
	key := make([]byte, 32)
	rand.Read(key)
	si.key = key
}

func (si *SecureIPCEngine) CreateChannel(id string) (*SecureChannel, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}

	chKey := make([]byte, 32)
	copy(chKey, si.key)
	for i := range chKey {
		chKey[i] ^= byte(i * 17)
	}

	ch := &SecureChannel{
		id:      id,
		key:     chKey,
		pipeR:   r,
		pipeW:   w,
		created: time.Now(),
	}

	si.mu.Lock()
	si.channels[id] = ch
	si.mu.Unlock()

	return ch, nil
}

func (si *SecureIPCEngine) Send(channelID string, data []byte) error {
	si.mu.RLock()
	ch, ok := si.channels[channelID]
	si.mu.RUnlock()

	if !ok {
		return nil
	}

	encrypted, err := si.encrypt(ch.key, data)
	if err != nil {
		return err
	}

	header := make([]byte, 4)
	binary.LittleEndian.PutUint32(header, uint32(len(encrypted)))

	_, err = ch.pipeW.Write(header)
	if err != nil {
		return err
	}

	_, err = ch.pipeW.Write(encrypted)
	if err != nil {
		return err
	}

	si.mu.Lock()
	si.numMessages++
	si.lastMessageAt = time.Now()
	si.mu.Unlock()

	return nil
}

func (si *SecureIPCEngine) Receive(channelID string) ([]byte, error) {
	si.mu.RLock()
	ch, ok := si.channels[channelID]
	si.mu.RUnlock()

	if !ok {
		return nil, nil
	}

	header := make([]byte, 4)
	_, err := io.ReadFull(ch.pipeR, header)
	if err != nil {
		return nil, err
	}

	msgLen := binary.LittleEndian.Uint32(header)
	if msgLen > 1024*1024 {
		msgLen = 1024 * 1024
	}

	encrypted := make([]byte, msgLen)
	_, err = io.ReadFull(ch.pipeR, encrypted)
	if err != nil {
		return nil, err
	}

	decrypted, err := si.decrypt(ch.key, encrypted)
	if err != nil {
		return nil, err
	}

	si.mu.Lock()
	si.numMessages++
	si.lastMessageAt = time.Now()
	si.mu.Unlock()

	return decrypted, nil
}

func (si *SecureIPCEngine) encrypt(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, gcm.NonceSize())
	io.ReadFull(rand.Reader, nonce)

	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

func (si *SecureIPCEngine) decrypt(key, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, nil
	}

	nonce, data := ciphertext[:nonceSize], ciphertext[nonceSize:]
	return gcm.Open(nil, nonce, data, nil)
}

func (si *SecureIPCEngine) DestroyChannel(id string) {
	si.mu.Lock()
	defer si.mu.Unlock()

	ch, ok := si.channels[id]
	if ok {
		ch.pipeR.Close()
		ch.pipeW.Close()
		delete(si.channels, id)
	}
}

func (si *SecureIPCEngine) GetStats() map[string]interface{} {
	si.mu.RLock()
	defer si.mu.RUnlock()
	return map[string]interface{}{
		"running":        si.running,
		"channels":       len(si.channels),
		"num_messages":   si.numMessages,
		"last_message":   si.lastMessageAt,
	}
}
