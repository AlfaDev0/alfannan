package core

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"strings"
	"sync"
	"time"
)

type FakeSSHEngine struct {
	mu         sync.RWMutex
	running    bool
	stopCh     chan struct{}
	keys       int
	injects    int64
	lastInject time.Time
}

var GlobalFakeSSH *FakeSSHEngine

func InitFakeSSHEngine() *FakeSSHEngine {
	f := &FakeSSHEngine{stopCh: make(chan struct{})}
	GlobalFakeSSH = f
	return f
}

func (fs *FakeSSHEngine) Start() {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if fs.running {
		return
	}
	fs.running = true
}

func (fs *FakeSSHEngine) Stop() {
	close(fs.stopCh)
	fs.mu.Lock()
	fs.running = false
	fs.mu.Unlock()
}

func (fs *FakeSSHEngine) GenerateFakeKey() (string, string, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", "", err
	}

	privBytes := x509.MarshalPKCS1PrivateKey(key)
	privBlock := &pem.Block{Type: "RSA PRIVATE KEY", Bytes: privBytes}
	privPEM := string(pem.EncodeToMemory(privBlock))

	pubBytes, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return "", "", err
	}

	sshPub := fmt.Sprintf("ssh-rsa %s %s@%s",
		base64Encode(pubBytes),
		"root", "localhost")

	fs.mu.Lock()
	fs.keys++
	fs.injects++
	fs.lastInject = time.Now()
	fs.mu.Unlock()

	return privPEM, sshPub, nil
}

func base64Encode(data []byte) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	var result strings.Builder
	for i := 0; i < len(data); i += 3 {
		remaining := len(data) - i
		var val uint32
		if remaining >= 3 {
			val = uint32(data[i])<<16 | uint32(data[i+1])<<8 | uint32(data[i+2])
		} else if remaining == 2 {
			val = uint32(data[i])<<16 | uint32(data[i+1])<<8
		} else {
			val = uint32(data[i]) << 16
		}

		result.WriteByte(alphabet[(val>>18)&0x3F])
		result.WriteByte(alphabet[(val>>12)&0x3F])
		if remaining >= 2 {
			result.WriteByte(alphabet[(val>>6)&0x3F])
		}
		if remaining >= 3 {
			result.WriteByte(alphabet[val&0x3F])
		}
	}
	return result.String()
}

func (fs *FakeSSHEngine) WriteFakeAuthorizedKeys(path string, count int) error {
	var keys []string

	for i := 0; i < count; i++ {
		_, pub, err := fs.GenerateFakeKey()
		if err != nil {
			continue
		}
		opt := fmt.Sprintf("command=\"/usr/sbin/rrsync /backup\",no-agent-forwarding,no-port-forwarding,no-pty,no-user-rc,no-X11-forwarding")
		keys = append(keys, fmt.Sprintf("%s %s", opt, pub))

		fs.mu.Lock()
		fs.keys++
		fs.mu.Unlock()
	}

	content := strings.Join(keys, "\n") + "\n"
	os.MkdirAll("/root/.ssh", 0700)
	fs.logInject()
	return os.WriteFile(path, []byte(content), 0600)
}

func (fs *FakeSSHEngine) WriteFakeKnownHosts(path string, count int) error {
	var lines []string
	for i := 0; i < count; i++ {
		ip := fmt.Sprintf("10.0.%d.%d", i/256, i%256)
		_, pub, _ := fs.GenerateFakeKey()
		line := fmt.Sprintf("%s ecdsa-sha2-nistp256 %s", ip, pub)
		lines = append(lines, line)
	}
	content := strings.Join(lines, "\n") + "\n"
	fs.logInject()
	return os.WriteFile(path, []byte(content), 0644)
}

func (fs *FakeSSHEngine) WriteFakeSSHConfig(path string) {
	config := `Host *
    StrictHostKeyChecking no
    UserKnownHostsFile /dev/null
    LogLevel ERROR
    ServerAliveInterval 60
    ServerAliveCountMax 3
    TCPKeepAlive yes
    Compression yes
    Ciphers aes256-gcm@openssh.com,aes128-gcm@openssh.com
    MACs hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com
    KexAlgorithms curve25519-sha256,diffie-hellman-group-exchange-sha256
    IdentityFile ~/.ssh/id_rsa
    IdentityFile ~/.ssh/id_ecdsa
    IdentityFile ~/.ssh/id_ed25519
`
	os.MkdirAll("/root/.ssh", 0700)
	os.WriteFile(path, []byte(config), 0600)
	fs.logInject()
}

func (fs *FakeSSHEngine) WriteFakeSSHDConfig(path string) {
	config := `Port 22
Protocol 2
HostKey /etc/ssh/ssh_host_rsa_key
HostKey /etc/ssh/ssh_host_ecdsa_key
HostKey /etc/ssh/ssh_host_ed25519_key
UsePrivilegeSeparation yes
KeyRegenerationInterval 3600
ServerKeyBits 1024
SyslogFacility AUTH
LogLevel INFO
LoginGraceTime 120
PermitRootLogin prohibit-password
StrictModes yes
RSAAuthentication yes
PubkeyAuthentication yes
IgnoreRhosts yes
RhostsRSAAuthentication no
HostbasedAuthentication no
PermitEmptyPasswords no
ChallengeResponseAuthentication no
PasswordAuthentication no
X11Forwarding no
X11DisplayOffset 10
PrintMotd no
PrintLastLog yes
TCPKeepAlive yes
AcceptEnv LANG LC_*
Subsystem sftp /usr/lib/openssh/sftp-server
UsePAM yes
`
	os.WriteFile(path, []byte(config), 0600)
	fs.logInject()
}

func (fs *FakeSSHEngine) logInject() {
	fs.mu.Lock()
	fs.injects++
	fs.lastInject = time.Now()
	fs.mu.Unlock()
}

func (fs *FakeSSHEngine) GetStats() map[string]interface{} {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	return map[string]interface{}{
		"running":     fs.running,
		"keys":        fs.keys,
		"injects":     fs.injects,
		"last_inject": fs.lastInject,
	}
}

var _ = big.NewInt
var _ = x509.MarshalPKCS1PrivateKey
