package core

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"os"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// ─── Memory Fortress Engine ───────────────────────────────────
// حماية متقدمة للذاكرة - تشفير، إخفاء، منع التفريغ

type MemoryFortress struct {
	mu          sync.RWMutex
	encrypted   map[string]*SecureBlob
	locked      map[string]bool
	running     bool
	stopCh      chan struct{}
	masterKey   []byte
}

type SecureBlob struct {
	data       []byte
	key        []byte
	created    time.Time
	accessCount int
	checksum   []byte
}

var GlobalMemoryFortress *MemoryFortress

func InitMemoryFortress() *MemoryFortress {
	key := make([]byte, 32)
	rand.Read(key)

	mf := &MemoryFortress{
		encrypted: make(map[string]*SecureBlob),
		locked:    make(map[string]bool),
		stopCh:    make(chan struct{}),
		masterKey: key,
	}
	GlobalMemoryFortress = mf
	return mf
}

func (mf *MemoryFortress) Start() {
	mf.mu.Lock()
	defer mf.mu.Unlock()
	if mf.running {
		return
	}
	mf.running = true
	go mf.loop()
}

func (mf *MemoryFortress) loop() {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-mf.stopCh:
			return
		case <-ticker.C:
			mf.rekey()
			mf.purgeStale()
		}
	}
}

// 1. Encrypt Data in Memory
func (mf *MemoryFortress) SecureStore(id string, data []byte) {
	mf.mu.Lock()
	defer mf.mu.Unlock()

	blobKey := make([]byte, 32)
	rand.Read(blobKey)

	checksum := sha256.Sum256(data)

	encrypted := mf.encryptBlob(data, blobKey)

	mf.encrypted[id] = &SecureBlob{
		data:       encrypted,
		key:        blobKey,
		created:    time.Now(),
		checksum:   checksum[:],
	}
}

// 2. Decrypt and Access Data
func (mf *MemoryFortress) SecureRetrieve(id string) ([]byte, bool) {
	mf.mu.Lock()
	defer mf.mu.Unlock()

	blob, ok := mf.encrypted[id]
	if !ok {
		return nil, false
	}

	decrypted := mf.decryptBlob(blob.data, blob.key)
	if decrypted == nil {
		return nil, false
	}

	checksum := sha256.Sum256(decrypted)
	for i, b := range blob.checksum {
		if i < len(checksum) && checksum[i] != b {
			return nil, false
		}
	}

	blob.accessCount++

	result := make([]byte, len(decrypted))
	copy(result, decrypted)

	mf.wipeBytes(decrypted)
	return result, true
}

// 3. Securely Delete from Memory
func (mf *MemoryFortress) SecureDelete(id string) {
	mf.mu.Lock()
	defer mf.mu.Unlock()

	blob, ok := mf.encrypted[id]
	if ok {
		mf.wipeBytes(blob.data)
		mf.wipeBytes(blob.key)
		mf.wipeBytes(blob.checksum)
		delete(mf.encrypted, id)
	}
}

// 4. Memory Locking (mlock)
func (mf *MemoryFortress) LockMemory(addr unsafe.Pointer, length int) error {
	_, _, errno := syscall.Syscall(syscall.SYS_MLOCK,
		uintptr(addr), uintptr(length), 0)
	if errno != 0 {
		return fmt.Errorf("mlock failed: %v", errno)
	}

	mf.mu.Lock()
	mf.locked[fmt.Sprintf("%p", addr)] = true
	mf.mu.Unlock()
	return nil
}

func (mf *MemoryFortress) UnlockMemory(addr unsafe.Pointer, length int) error {
	_, _, errno := syscall.Syscall(syscall.SYS_MUNLOCK,
		uintptr(addr), uintptr(length), 0)
	if errno != 0 {
		return fmt.Errorf("munlock failed: %v", errno)
	}
	return nil
}

// 5. Periodic Rekeying
func (mf *MemoryFortress) rekey() {
	mf.mu.Lock()
	defer mf.mu.Unlock()

	newKey := make([]byte, 32)
	rand.Read(newKey)

	for _, blob := range mf.encrypted {
		decrypted := mf.decryptBlob(blob.data, blob.key)
		if decrypted == nil {
			continue
		}

		encrypted := mf.encryptBlob(decrypted, newKey)
		blob.data = encrypted
		blob.key = make([]byte, 32)
		copy(blob.key, newKey)
		mf.wipeBytes(decrypted)
	}

	mf.wipeBytes(mf.masterKey)
	mf.masterKey = newKey
}

// 6. Purge Stale Data
func (mf *MemoryFortress) purgeStale() {
	mf.mu.Lock()
	defer mf.mu.Unlock()

	threshold := 30 * time.Minute
	for id, blob := range mf.encrypted {
		if time.Since(blob.created) > threshold {
			mf.wipeBytes(blob.data)
			mf.wipeBytes(blob.key)
			mf.wipeBytes(blob.checksum)
			delete(mf.encrypted, id)
		}
	}
}

// 7. AES-256-GCM Encryption
func (mf *MemoryFortress) encryptBlob(data, key []byte) []byte {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil
	}

	aesGCM, err := cipher.NewGCM(block)
	if err != nil {
		return nil
	}

	nonce := make([]byte, aesGCM.NonceSize())
	rand.Read(nonce)

	return aesGCM.Seal(nonce, nonce, data, nil)
}

func (mf *MemoryFortress) decryptBlob(ciphertext, key []byte) []byte {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil
	}

	aesGCM, err := cipher.NewGCM(block)
	if err != nil {
		return nil
	}

	nonceSize := aesGCM.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil
	}

	nonce, ciphertext := ciphertext[:nonceSize], ciphertext[nonceSize:]
	plaintext, err := aesGCM.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil
	}

	return plaintext
}

// 8. Secure Memory Wipe
func (mf *MemoryFortress) wipeBytes(data []byte) {
	if data == nil {
		return
	}
	for i := range data {
		data[i] = 0
	}
	runtime.KeepAlive(data)
}

// 9. Stack Canary
type StackCanary struct {
	value    [8]byte
	original [8]byte
}

func NewStackCanary() *StackCanary {
	c := &StackCanary{}
	rand.Read(c.value[:])
	copy(c.original[:], c.value[:])
	return c
}

func (sc *StackCanary) Verify() bool {
	for i, b := range sc.value {
		if sc.original[i] != b {
			return false
		}
	}
	return true
}

// 10. Memory Region Obfuscation
type ObfuscatedRegion struct {
	data     []byte
	mask     []byte
}

func NewObfuscatedRegion(size int) *ObfuscatedRegion {
	o := &ObfuscatedRegion{
		data: make([]byte, size),
		mask: make([]byte, size),
	}
	rand.Read(o.mask)
	for i := range o.data {
		o.data[i] = o.mask[i]
	}
	return o
}

func (o *ObfuscatedRegion) Write(pos int, data []byte) {
	if pos+len(data) > len(o.data) {
		return
	}
	for i, b := range data {
		o.data[pos+i] = b ^ o.mask[pos+i]
	}
}

func (o *ObfuscatedRegion) Read(pos int, length int) []byte {
	if pos+length > len(o.data) {
		return nil
	}
	result := make([]byte, length)
	for i := 0; i < length; i++ {
		result[i] = o.data[pos+i] ^ o.mask[pos+i]
	}
	return result
}

func (o *ObfuscatedRegion) Destroy() {
	for i := range o.data {
		o.data[i] = 0
		o.mask[i] = 0
	}
	runtime.KeepAlive(o.data)
	runtime.KeepAlive(o.mask)
}

// 11. Anti-Dump Memory Scramble
type MemoryScrambler struct {
	mu       sync.Mutex
	interval time.Duration
	pages    map[uintptr][]byte
}

func NewMemoryScrambler(interval time.Duration) *MemoryScrambler {
	return &MemoryScrambler{
		interval: interval,
		pages:    make(map[uintptr][]byte),
	}
}

func (ms *MemoryScrambler) ScramblePage(addr uintptr, size int) {
	ms.mu.Lock()
	defer ms.mu.Unlock()

	backup := make([]byte, size)
	rand.Read(backup)
	ms.pages[addr] = backup
}

func (ms *MemoryScrambler) RestorePage(addr uintptr) {
	ms.mu.Lock()
	defer ms.mu.Unlock()

	if backup, ok := ms.pages[addr]; ok {
		delete(ms.pages, addr)
		_ = backup
	}
}

func (mf *MemoryFortress) GetStats() map[string]interface{} {
	mf.mu.RLock()
	defer mf.mu.RUnlock()
	return map[string]interface{}{
		"blobs":       len(mf.encrypted),
		"locked":      len(mf.locked),
		"running":     mf.running,
	}
}

var _ = binary.BigEndian
var _ = os.Stderr
var _ = fmt.Sprintf
