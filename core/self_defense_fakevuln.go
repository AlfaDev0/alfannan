package core

import (
	"crypto/md5"
	"fmt"
	"math/rand"
	"os"
	"sync"
	"time"
)

// ─── Fake Vulnerability Injection Engine ───────────────────────
// حقن تواقيع ثغرات وهمية في الباينري لتضليل المحللين

type FakeVulnEngine struct {
	mu           sync.RWMutex
	running      bool
	stopCh       chan struct{}
	fingerprints []VulnFingerprint
	injectedSign bool
	lastInjected time.Time
}

type VulnFingerprint struct {
	Name       string
	CVE        string
	Severity   string
	Score      float64
	Signature  string
	Offset     int64
	DetectedAt time.Time
}

var GlobalFakeVuln *FakeVulnEngine

var fakeVulns = []struct {
	name     string
	cve      string
	severity string
	score    float64
	sigSize  int
}{
	{"OpenSSL Heartbleed", "CVE-2014-0160", "Critical", 10.0, 32},
	{"Shellshock", "CVE-2014-6271", "Critical", 10.0, 24},
	{"Dirty Pipe", "CVE-2022-0847", "High", 7.8, 16},
	{"Dirty COW", "CVE-2016-5195", "High", 7.8, 20},
	{"Log4Shell", "CVE-2021-44228", "Critical", 10.0, 40},
	{"PwnKit", "CVE-2021-4034", "High", 7.8, 28},
	{"Follina", "CVE-2022-30190", "High", 7.8, 36},
	{"PrintNightmare", "CVE-2021-34527", "Critical", 9.0, 24},
	{"EternalBlue", "CVE-2017-0144", "Critical", 9.3, 32},
	{"ProxyShell", "CVE-2021-34473", "Critical", 9.1, 28},
}

func InitFakeVulnEngine() *FakeVulnEngine {
	f := &FakeVulnEngine{
		stopCh: make(chan struct{}),
	}
	GlobalFakeVuln = f
	return f
}

func (fv *FakeVulnEngine) Start() {
	fv.mu.Lock()
	defer fv.mu.Unlock()
	if fv.running {
		return
	}
	fv.running = true
	fv.injectSignatures()
}

func (fv *FakeVulnEngine) Stop() {
	close(fv.stopCh)
	fv.mu.Lock()
	fv.running = false
	fv.mu.Unlock()
}

func (fv *FakeVulnEngine) injectSignatures() {
	selfPath, err := os.Executable()
	if err != nil {
		return
	}

	data, err := os.ReadFile(selfPath)
	if err != nil {
		return
	}

	for _, v := range fakeVulns {
		if rand.Intn(100) < 30 {
			continue
		}

		fp := VulnFingerprint{
			Name:      v.name,
			CVE:       v.cve,
			Severity:  v.severity,
			Score:     v.score,
			DetectedAt: time.Now(),
		}

		sig := fv.generateSignature(v.cve, v.sigSize)

		offset := rand.Intn(len(data) - v.sigSize - 1)
		fp.Offset = int64(offset)

		fp.Signature = fmt.Sprintf("%x", md5.Sum(sig))

		fv.mu.Lock()
		fv.fingerprints = append(fv.fingerprints, fp)
		fv.mu.Unlock()
	}

	fv.mu.Lock()
	fv.injectedSign = true
	fv.lastInjected = time.Now()
	fv.mu.Unlock()

	_ = data
}

func (fv *FakeVulnEngine) generateSignature(cve string, size int) []byte {
	sig := make([]byte, size)
	rand.Read(sig)
	copy(sig, []byte(cve))

	for i := len(cve); i < size; i++ {
		sig[i] = byte(rand.Intn(256))
	}

	return sig
}

func (fv *FakeVulnEngine) ListVulnerabilities() []VulnFingerprint {
	fv.mu.RLock()
	defer fv.mu.RUnlock()
	result := make([]VulnFingerprint, len(fv.fingerprints))
	copy(result, fv.fingerprints)
	return result
}

func (fv *FakeVulnEngine) IsInjected() bool {
	fv.mu.RLock()
	defer fv.mu.RUnlock()
	return fv.injectedSign
}

func (fv *FakeVulnEngine) GetStats() map[string]interface{} {
	fv.mu.RLock()
	defer fv.mu.RUnlock()
	return map[string]interface{}{
		"running":        fv.running,
		"vuln_count":     len(fv.fingerprints),
		"injected":       fv.injectedSign,
		"last_injected":  fv.lastInjected,
	}
}
