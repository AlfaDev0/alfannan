package core

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"sync"
	"time"
)

// ─── Secure Audit Log Engine ───────────────────────────────────
// سجل تدقيق آمن ضد التلاعب مع HMAC chains

type SecureLogEngine struct {
	mu          sync.RWMutex
	running     bool
	stopCh      chan struct{}
	logPath     string
	key         []byte
	entries     []LogEntry
	chainHash   []byte
	entryCount  int64
	lastEntryAt time.Time
}

type LogEntry struct {
	ID        int64     `json:"id"`
	Timestamp time.Time `json:"ts"`
	Level     string    `json:"lvl"`
	Source    string    `json:"src"`
	Message   string    `json:"msg"`
	PrevHash  string    `json:"prev"`
	Hash      string    `json:"hash"`
}

var GlobalSecureLog *SecureLogEngine

func InitSecureLogEngine() *SecureLogEngine {
	s := &SecureLogEngine{
		stopCh:  make(chan struct{}),
		logPath: "/var/log/.alfannan_audit",
		key:     make([]byte, 32),
	}
	rand.Read(s.key)
	GlobalSecureLog = s
	return s
}

func (sl *SecureLogEngine) Start() {
	sl.mu.Lock()
	defer sl.mu.Unlock()
	if sl.running {
		return
	}
	sl.running = true
}

func (sl *SecureLogEngine) Stop() {
	close(sl.stopCh)
	sl.mu.Lock()
	sl.running = false
	sl.mu.Unlock()
}

func (sl *SecureLogEngine) Log(level, source, message string) error {
	sl.mu.Lock()
	defer sl.mu.Unlock()

	entry := LogEntry{
		ID:        sl.entryCount + 1,
		Timestamp: time.Now(),
		Level:     level,
		Source:    source,
		Message:   message,
	}

	if len(sl.entries) > 0 {
		entry.PrevHash = sl.entries[len(sl.entries)-1].Hash
	}

	entry.Hash = sl.computeHash(entry)
	sl.entries = append(sl.entries, entry)
	sl.chainHash = sl.computeChainHash()
	sl.entryCount++
	sl.lastEntryAt = time.Now()

	sl.writeEntry(entry)

	return nil
}

func (sl *SecureLogEngine) computeHash(entry LogEntry) string {
	data := fmt.Sprintf("%d|%s|%s|%s|%s|%s",
		entry.ID, entry.Timestamp, entry.Level,
		entry.Source, entry.Message, entry.PrevHash)

	mac := hmac.New(sha256.New, sl.key)
	mac.Write([]byte(data))
	return hex.EncodeToString(mac.Sum(nil))
}

func (sl *SecureLogEngine) computeChainHash() []byte {
	if len(sl.entries) == 0 {
		return nil
	}

	lastHash := sl.entries[len(sl.entries)-1].Hash
	hash := sha256.Sum256([]byte(lastHash))
	return hash[:]
}

func (sl *SecureLogEngine) writeEntry(entry LogEntry) {
	data := fmt.Sprintf("[%s] [%s] [%s] %s | hash=%s prev=%s\n",
		entry.Timestamp.Format(time.RFC3339),
		entry.Level, entry.Source, entry.Message,
		entry.Hash, entry.PrevHash)

	os.MkdirAll("/var/log", 0755)
	os.WriteFile(sl.logPath, []byte(data), 0600)
}

func (sl *SecureLogEngine) VerifyChain() bool {
	sl.mu.RLock()
	defer sl.mu.RUnlock()

	for i, entry := range sl.entries {
		expectedHash := sl.computeHash(entry)
		if entry.Hash != expectedHash {
			return false
		}

		if i > 0 {
			if entry.PrevHash != sl.entries[i-1].Hash {
				return false
			}
		}
	}

	return true
}

func (sl *SecureLogEngine) LogInfo(source, message string) {
	sl.Log("INFO", source, message)
}

func (sl *SecureLogEngine) LogWarn(source, message string) {
	sl.Log("WARN", source, message)
}

func (sl *SecureLogEngine) LogError(source, message string) {
	sl.Log("ERRO", source, message)
}

func (sl *SecureLogEngine) LogSec(source, message string) {
	sl.Log("SEC", source, message)
}

func (sl *SecureLogEngine) GetRecent(n int) []LogEntry {
	sl.mu.RLock()
	defer sl.mu.RUnlock()

	if n <= 0 || n > len(sl.entries) {
		n = len(sl.entries)
	}

	result := make([]LogEntry, n)
	copy(result, sl.entries[len(sl.entries)-n:])
	return result
}

func (sl *SecureLogEngine) GetStats() map[string]interface{} {
	sl.mu.RLock()
	defer sl.mu.RUnlock()
	return map[string]interface{}{
		"running":      sl.running,
		"log_path":     sl.logPath,
		"entries":      sl.entryCount,
		"last_entry":   sl.lastEntryAt,
		"chain_valid":  sl.VerifyChain(),
	}
}
