package core

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type EnterpriseCrypto struct {
	CertDir    string
	CACert     *x509.Certificate
	CAKey      interface{}
	ServerCert *tls.Certificate
	PSK        []byte
}

type EncryptedMessage struct {
	IV           string `json:"iv"`
	Ciphertext   string `json:"ct"`
	HMAC         string `json:"hmac"`
	KeyID        string `json:"kid"`
	Timestamp    int64  `json:"ts"`
}

type SessionKey struct {
	ID        string
	Key       []byte
	CreatedAt time.Time
	ExpiresAt time.Time
	PeerID    string
}

var (
	GlobalCrypto   *EnterpriseCrypto
	cryptoInitOnce sync.Once
)

var SessionKeyStore = struct {
	keys map[string]*SessionKey
}{
	keys: make(map[string]*SessionKey),
}

func InitCrypto() {
	cryptoInitOnce.Do(func() {
		homeDir, _ := os.UserHomeDir()
		certDir := filepath.Join(homeDir, ".alfannan", "certs")
		os.MkdirAll(certDir, 0700)

		GlobalCrypto = &EnterpriseCrypto{CertDir: certDir}
		GlobalCrypto.Init()
	})
}

func (ec *EnterpriseCrypto) Init() error {
	caCertPath := filepath.Join(ec.CertDir, "ca.crt")
	caKeyPath := filepath.Join(ec.CertDir, "ca.key")
	serverCertPath := filepath.Join(ec.CertDir, "server.crt")
	serverKeyPath := filepath.Join(ec.CertDir, "server.key")

	if _, err := os.Stat(caCertPath); os.IsNotExist(err) {
		if err := ec.generateCA(caCertPath, caKeyPath); err != nil {
			return err
		}
	}

	if _, err := os.Stat(serverCertPath); os.IsNotExist(err) {
		if err := ec.generateServerCert(caCertPath, caKeyPath, serverCertPath, serverKeyPath); err != nil {
			return err
		}
	}

	caPEM, err := os.ReadFile(caCertPath)
	if err != nil {
		return err
	}
	caBlock, _ := pem.Decode(caPEM)
	if caBlock == nil {
		return fmt.Errorf("failed to decode CA cert")
	}
	ec.CACert, err = x509.ParseCertificate(caBlock.Bytes)
	if err != nil {
		return err
	}

	caKeyPEM, err := os.ReadFile(caKeyPath)
	if err != nil {
		return err
	}
	caKeyBlock, _ := pem.Decode(caKeyPEM)
	if caKeyBlock != nil {
		ec.CAKey, _ = x509.ParseECPrivateKey(caKeyBlock.Bytes)
	}

	serverCert, err := tls.LoadX509KeyPair(serverCertPath, serverKeyPath)
	if err != nil {
		return err
	}
	ec.ServerCert = &serverCert

	psk := make([]byte, 32)
	rand.Read(psk)
	ec.PSK = psk

	fmt.Printf("  %sEnterprise Crypto initialized (CA: %s)%s\n",
		Green+"✓"+Reset, caCertPath, Reset)
	return nil
}

func (ec *EnterpriseCrypto) generateCA(certPath, keyPath string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject: pkix.Name{
			CommonName:   "Alfannan Enterprise CA",
			Organization: []string{"Alfannan Security"},
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return err
	}

	certOut, _ := os.Create(certPath)
	pem.Encode(certOut, &pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	certOut.Close()

	keyOut, _ := os.OpenFile(keyPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0600)
	keyBytes, _ := x509.MarshalECPrivateKey(key)
	pem.Encode(keyOut, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})
	keyOut.Close()

	return nil
}

func (ec *EnterpriseCrypto) generateServerCert(caCertPath, caKeyPath, certPath, keyPath string) error {
	caPEM, _ := os.ReadFile(caCertPath)
	caBlock, _ := pem.Decode(caPEM)
	caCert, _ := x509.ParseCertificate(caBlock.Bytes)

	caKeyPEM, _ := os.ReadFile(caKeyPath)
	caKeyBlock, _ := pem.Decode(caKeyPEM)
	caKey, _ := x509.ParseECPrivateKey(caKeyBlock.Bytes)

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject: pkix.Name{
			CommonName:   "Alfannan Enterprise Server",
			Organization: []string{"Alfannan Security"},
		},
		NotBefore:   time.Now(),
		NotAfter:    time.Now().AddDate(5, 0, 0),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}

	certDER, _ := x509.CreateCertificate(rand.Reader, template, caCert, &key.PublicKey, caKey)

	certOut, _ := os.Create(certPath)
	pem.Encode(certOut, &pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	certOut.Close()

	keyOut, _ := os.OpenFile(keyPath, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0600)
	keyBytes, _ := x509.MarshalECPrivateKey(key)
	pem.Encode(keyOut, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})
	keyOut.Close()

	return nil
}

func (ec *EnterpriseCrypto) GenerateClientCert(clientID string) (*tls.Certificate, error) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject: pkix.Name{
			CommonName:   clientID,
			Organization: []string{"Alfannan Enterprise Client"},
		},
		NotBefore:   time.Now(),
		NotAfter:    time.Now().AddDate(1, 0, 0),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}

	caPEM, _ := os.ReadFile(filepath.Join(ec.CertDir, "ca.crt"))
	caBlock, _ := pem.Decode(caPEM)
	caCert, _ := x509.ParseCertificate(caBlock.Bytes)

	caKeyPEM, _ := os.ReadFile(filepath.Join(ec.CertDir, "ca.key"))
	caKeyBlock, _ := pem.Decode(caKeyPEM)
	caKey, _ := x509.ParseECPrivateKey(caKeyBlock.Bytes)

	certDER, _ := x509.CreateCertificate(rand.Reader, template, caCert, &key.PublicKey, caKey)

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyBytes, _ := x509.MarshalECPrivateKey(key)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})

	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	return &tlsCert, err
}

func (ec *EnterpriseCrypto) GetTLSConfig() *tls.Config {
	caCertPool := x509.NewCertPool()
	caPEM, _ := os.ReadFile(filepath.Join(ec.CertDir, "ca.crt"))
	caCertPool.AppendCertsFromPEM(caPEM)

	return &tls.Config{
		Certificates: []tls.Certificate{*ec.ServerCert},
		ClientCAs:    caCertPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
		CipherSuites: []uint16{
			tls.TLS_AES_256_GCM_SHA384,
			tls.TLS_CHACHA20_POLY1305_SHA256,
		},
	}
}

func EncryptAESGCM(plaintext []byte, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, aesgcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	ciphertext := aesgcm.Seal(nil, nonce, plaintext, nil)
	return append(nonce, ciphertext...), nil
}

func DecryptAESGCM(ciphertext []byte, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonceSize := aesgcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, fmt.Errorf("ciphertext too short")
	}

	nonce, ciphertext := ciphertext[:nonceSize], ciphertext[nonceSize:]
	return aesgcm.Open(nil, nonce, ciphertext, nil)
}

func ECDHExchange(priv *ecdsa.PrivateKey, pub *ecdsa.PublicKey) ([]byte, error) {
	x, _ := pub.Curve.ScalarMult(pub.X, pub.Y, priv.D.Bytes())
	if x == nil {
		return nil, fmt.Errorf("shared secret is nil")
	}
	secret := sha256.Sum256(x.Bytes())
	return secret[:], nil
}

func GenerateSessionKey(peerID string) *SessionKey {
	key := make([]byte, 32)
	rand.Read(key)
	return &SessionKey{
		ID:        generateID(),
		Key:       key,
		CreatedAt: time.Now(),
		ExpiresAt: time.Now().Add(24 * time.Hour),
		PeerID:    peerID,
	}
}

func CreateEncryptedMessage(plaintext []byte, keyID string) (*EncryptedMessage, error) {
	sk, ok := SessionKeyStore.keys[keyID]
	if !ok {
		return nil, fmt.Errorf("session key not found")
	}
	if time.Now().After(sk.ExpiresAt) {
		return nil, fmt.Errorf("session key expired")
	}

	nonce := make([]byte, 12)
	rand.Read(nonce)

	block, _ := aes.NewCipher(sk.Key)
	aesgcm, _ := cipher.NewGCM(block)
	ciphertext := aesgcm.Seal(nil, nonce, plaintext, nil)

	mac := hmac.New(sha256.New, sk.Key)
	mac.Write(ciphertext)
	hmacVal := mac.Sum(nil)

	return &EncryptedMessage{
		IV:         hex.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ciphertext),
		HMAC:       hex.EncodeToString(hmacVal),
		KeyID:      keyID,
		Timestamp:  time.Now().Unix(),
	}, nil
}

func DecryptEncryptedMessage(msg *EncryptedMessage) ([]byte, error) {
	sk, ok := SessionKeyStore.keys[msg.KeyID]
	if !ok {
		return nil, fmt.Errorf("session key not found")
	}
	if time.Now().After(sk.ExpiresAt) {
		return nil, fmt.Errorf("session key expired")
	}

	ciphertext, _ := base64.StdEncoding.DecodeString(msg.Ciphertext)
	nonce, _ := hex.DecodeString(msg.IV)

	mac := hmac.New(sha256.New, sk.Key)
	mac.Write(ciphertext)
	expectedHMAC := hex.EncodeToString(mac.Sum(nil))
	if msg.HMAC != expectedHMAC {
		return nil, fmt.Errorf("HMAC mismatch")
	}

	block, _ := aes.NewCipher(sk.Key)
	aesgcm, _ := cipher.NewGCM(block)
	return aesgcm.Open(nil, nonce, ciphertext, nil)
}

func StartTLSListener(addr string) (net.Listener, error) {
	InitCrypto()
	config := GlobalCrypto.GetTLSConfig()
	return tls.Listen("tcp", addr, config)
}

func DialTLS(addr string) (*tls.Conn, error) {
	InitCrypto()
	config := &tls.Config{
		RootCAs:    x509.NewCertPool(),
		MinVersion: tls.VersionTLS13,
	}
	caPEM, _ := os.ReadFile(filepath.Join(GlobalCrypto.CertDir, "ca.crt"))
	config.RootCAs.AppendCertsFromPEM(caPEM)

	clientCert, err := GlobalCrypto.GenerateClientCert("client-" + generateID()[:8])
	if err != nil {
		return nil, err
	}
	config.Certificates = []tls.Certificate{*clientCert}

	return tls.Dial("tcp", addr, config)
}

func PrintCryptoStatus() {
	InitCrypto()
	fmt.Printf("\n  %sEnterprise C2 Encryption Status%s\n", Bold+Cyan, Reset)
	fmt.Printf("  %s\n", strings.Repeat("═", 50))
	fmt.Printf("  CA Certificate:   %s\n", filepath.Join(GlobalCrypto.CertDir, "ca.crt"))
	fmt.Printf("  Server Certificate: %s\n", filepath.Join(GlobalCrypto.CertDir, "server.crt"))
	fmt.Printf("  TLS Version:     1.3\n")
	fmt.Printf("  Cipher:          AES-256-GCM / CHACHA20-POLY1305\n")
	fmt.Printf("  Key Exchange:    ECDHE P-256\n")
	fmt.Printf("  Active Sessions: %d\n", len(SessionKeyStore.keys))
	fmt.Println()

	for id, sk := range SessionKeyStore.keys {
		remaining := time.Until(sk.ExpiresAt).Round(time.Minute)
		fmt.Printf("  Session %s: peer=%s, expires=%s, remaining=%s\n",
			Red+id[:8]+Reset, Cyan+sk.PeerID+Reset, sk.ExpiresAt.Format("15:04"), remaining)
	}
	fmt.Println()
}


