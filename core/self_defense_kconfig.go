package core

import (
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"io"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

type KConfigEngine struct {
	mu            sync.RWMutex
	running       bool
	stopCh        chan struct{}
	kernelVersion string
	configHash    string
	securityOpts  map[string]string
	alerts        int64
}

var GlobalKConfig *KConfigEngine

func InitKConfigEngine() *KConfigEngine {
	k := &KConfigEngine{stopCh: make(chan struct{})}
	GlobalKConfig = k
	return k
}

func (ke *KConfigEngine) Start() {
	ke.mu.Lock()
	defer ke.mu.Unlock()
	if ke.running {
		return
	}
	ke.running = true
	ke.detect()
	go ke.loop()
}

func (ke *KConfigEngine) loop() {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ke.stopCh:
			return
		case <-ticker.C:
			ke.detect()
		}
	}
}

func (ke *KConfigEngine) detect() {
	ke.mu.Lock()
	defer ke.mu.Unlock()

	data, err := os.ReadFile("/proc/version")
	if err == nil {
		ke.kernelVersion = strings.TrimSpace(string(data))
	}

	configData, err := readGzipFile("/proc/config.gz")
	if err != nil {
		configData, err = os.ReadFile("/boot/config-"+ke.kernelVersion)
		if err != nil {
			return
		}
	}

	if ke.configHash == "" {
		h := sha256.Sum256(configData)
		ke.configHash = fmt.Sprintf("%x", h[:8])
	}

	if ke.securityOpts == nil {
		ke.securityOpts = make(map[string]string)
	}

	securityKeys := []string{
		"CONFIG_SECCOMP", "CONFIG_SECURITY", "CONFIG_SECURITY_SELINUX",
		"CONFIG_SECURITY_APPARMOR", "CONFIG_SECURITY_TOMOYO", "CONFIG_SECURITY_YAMA",
		"CONFIG_SECURITY_LOADPIN", "CONFIG_SECURITY_SAFESETID",
		"CONFIG_STACKPROTECTOR", "CONFIG_STACKPROTECTOR_STRONG",
		"CONFIG_RANDOMIZE_BASE", "CONFIG_RANDOMIZE_MEMORY",
		"CONFIG_HARDENED_USERCOPY", "CONFIG_FORTIFY_SOURCE",
		"CONFIG_SYN_COOKIES", "CONFIG_DEBUG_CREDENTIALS",
		"CONFIG_DEBUG_LIST", "CONFIG_DEBUG_SG",
		"CONFIG_DEBUG_NOTIFIERS", "CONFIG_DEBUG_VIRTUAL",
	}

	for _, line := range strings.Split(string(configData), "\n") {
		for _, key := range securityKeys {
			if strings.HasPrefix(line, key+"=") || strings.HasPrefix(line, key+" ") || strings.HasPrefix(line, key+"\t") {
				parts := strings.SplitN(line, "=", 2)
				if len(parts) == 2 {
					ke.securityOpts[key] = parts[1]
				}
				break
			}
		}
	}
}

func readGzipFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	gr, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	defer gr.Close()

	return io.ReadAll(gr)
}

func (ke *KConfigEngine) GetHardeningScore() int {
	ke.mu.RLock()
	defer ke.mu.RUnlock()
	score := 0
	for k, v := range ke.securityOpts {
		if v == "y" || v == "Y" || v == "1" {
			if strings.Contains(k, "SECCOMP") || strings.Contains(k, "STACKPROTECTOR") ||
				strings.Contains(k, "RANDOMIZE_BASE") || strings.Contains(k, "FORTIFY") ||
				strings.Contains(k, "HARDENED_USERCOPY") {
				score += 2
			} else {
				score++
			}
		}
	}
	return score
}

func (ke *KConfigEngine) GetStats() map[string]interface{} {
	ke.mu.RLock()
	defer ke.mu.RUnlock()
	return map[string]interface{}{
		"running":        ke.running,
		"kernel_version": ke.kernelVersion,
		"config_hash":    ke.configHash,
		"security_opts":  len(ke.securityOpts),
		"hardening_score": ke.GetHardeningScore(),
		"alerts":         ke.alerts,
	}
}

var _ = bufio.NewReader
var _ = fmt.Sprintf
var _ = rand.Int
