package protocols

import (
	"fmt"
	"strings"
	"time"
)

type HSMProtocol string

const (
	PKCS11  HSMProtocol = "PKCS#11"
	Thales  HSMProtocol = "THALES"
	Utimaco HSMProtocol = "UTIMACO"
	Futurex HSMProtocol = "FUTUREX"
	IBM     HSMProtocol = "IBM"
	Oberthur HSMProtocol = "OBERTHUR"
)

type HSMModel struct {
	Vendor      string
	Model       string
	Protocol    HSMProtocol
	Port        int
	FIPSLevel   string
	PCIHSMVer   string
	Interfaces  []string
	MaxSessions int
	KeyCapacity int
	SupportsHA  bool
}

var HSMModels = []HSMModel{
	{Vendor: "Thales", Model: "payShield 9000", Protocol: Thales, Port: 1500, FIPSLevel: "140-2 L3", PCIHSMVer: "3.0", Interfaces: []string{"TCP", "USB", "Ethernet"}, MaxSessions: 100, KeyCapacity: 5000, SupportsHA: true},
	{Vendor: "Thales", Model: "payShield 10K", Protocol: Thales, Port: 1500, FIPSLevel: "140-2 L3", PCIHSMVer: "3.0", Interfaces: []string{"TCP", "USB"}, MaxSessions: 50, KeyCapacity: 3000, SupportsHA: true},
	{Vendor: "Utimaco", Model: "SecurityServer Se60", Protocol: Utimaco, Port: 3001, FIPSLevel: "140-2 L4", PCIHSMVer: "3.0", Interfaces: []string{"TCP", "PCIe"}, MaxSessions: 200, KeyCapacity: 10000, SupportsHA: true},
	{Vendor: "Utimaco", Model: "AT1000", Protocol: Utimaco, Port: 3001, FIPSLevel: "140-2 L4", PCIHSMVer: "3.0", Interfaces: []string{"TCP", "PCIe"}, MaxSessions: 100, KeyCapacity: 8000, SupportsHA: false},
	{Vendor: "IBM", Model: "4769", Protocol: IBM, Port: 9000, FIPSLevel: "140-2 L4", PCIHSMVer: "2.0", Interfaces: []string{"PCIe", "TCP"}, MaxSessions: 50, KeyCapacity: 2000, SupportsHA: true},
	{Vendor: "IBM", Model: "4768", Protocol: IBM, Port: 9000, FIPSLevel: "140-2 L4", PCIHSMVer: "2.0", Interfaces: []string{"PCIe"}, MaxSessions: 30, KeyCapacity: 1000, SupportsHA: false},
	{Vendor: "Futurex", Model: "Vectera Plus", Protocol: Futurex, Port: 443, FIPSLevel: "140-2 L3", PCIHSMVer: "3.0", Interfaces: []string{"TCP", "TLS", "SSH"}, MaxSessions: 150, KeyCapacity: 6000, SupportsHA: true},
	{Vendor: "Dell", Model: "SafeNet Luna SA7", Protocol: PKCS11, Port: 1792, FIPSLevel: "140-2 L3", PCIHSMVer: "2.0", Interfaces: []string{"TCP", "TLS"}, MaxSessions: 100, KeyCapacity: 5000, SupportsHA: true},
	{Vendor: "AWS", Model: "CloudHSM", Protocol: PKCS11, Port: 2223, FIPSLevel: "140-2 L3", PCIHSMVer: "3.0", Interfaces: []string{"TCP", "TLS"}, MaxSessions: 300, KeyCapacity: 20000, SupportsHA: true},
	{Vendor: "Azure", Model: "Dedicated HSM", Protocol: PKCS11, Port: 1792, FIPSLevel: "140-2 L3", PCIHSMVer: "3.0", Interfaces: []string{"TCP", "TLS"}, MaxSessions: 250, KeyCapacity: 15000, SupportsHA: true},
	{Vendor: "Oberthur", Model: "ID-ONE", Protocol: Oberthur, Port: 9898, FIPSLevel: "140-2 L3", PCIHSMVer: "3.0", Interfaces: []string{"TCP", "USB"}, MaxSessions: 30, KeyCapacity: 1000, SupportsHA: false},
}

type HSMClient struct {
	*TCPClient
	Protocol HSMProtocol
	LoggedIn bool
	Version  string
	SessionID string
	AuthLevel int
	KeyHandles map[string]string
}

func NewHSMClient(host string, port int, protocol HSMProtocol, timeout time.Duration) (*HSMClient, error) {
	tcp, err := Dial(TCPConfig{
		Host:    host,
		Port:    port,
		Timeout: timeout,
	})
	if err != nil {
		return nil, fmt.Errorf("hsm dial: %w", err)
	}
	return &HSMClient{
		TCPClient:  tcp,
		Protocol:   protocol,
		KeyHandles: make(map[string]string),
	}, nil
}

func NewThalesHSMClient(host string, port int, timeout time.Duration) (*HSMClient, error) {
	if port == 0 {
		port = 1500
	}
	return NewHSMClient(host, port, Thales, timeout)
}

func NewPKCS11HSMClient(host string, port int, timeout time.Duration) (*HSMClient, error) {
	if port == 0 {
		port = 1792
	}
	return NewHSMClient(host, port, PKCS11, timeout)
}

func (c *HSMClient) SendRawCommand(cmd string) (string, error) {
	payload := c.formatCommand(cmd)
	if err := c.Send([]byte(payload)); err != nil {
		return "", fmt.Errorf("hsm send: %w", err)
	}
	resp, err := c.Recv(65535)
	if err != nil {
		return "", fmt.Errorf("hsm recv: %w", err)
	}
	return c.parseResponse(string(resp)), nil
}

func (c *HSMClient) formatCommand(cmd string) string {
	switch c.Protocol {
	case Thales:
		header := fmt.Sprintf("%04d", len(cmd))
		cksm := c.thalesChecksum(cmd)
		return header + cmd + cksm
	case Utimaco:
		return fmt.Sprintf("%08x%s", len(cmd), cmd)
	case Futurex:
		return fmt.Sprintf("<?xml version=\"1.0\"?><Request><Data>%s</Data></Request>", cmd)
	case IBM:
		header := make([]byte, 4)
		header[0] = 0x01
		header[1] = byte(len(cmd) >> 8)
		header[2] = byte(len(cmd) & 0xFF)
		header[3] = 0x00
		return string(header) + cmd
	case PKCS11:
		return cmd
	default:
		return cmd
	}
}

func (c *HSMClient) thalesChecksum(cmd string) string {
	sum := 0
	for _, ch := range cmd {
		sum += int(ch)
	}
	return fmt.Sprintf("%02X", sum&0xFF)
}

func (c *HSMClient) parseResponse(resp string) string {
	if c.Protocol == Thales && len(resp) >= 4 {
		lenStr := resp[:4]
		dataLen := 0
		fmt.Sscanf(lenStr, "%04d", &dataLen)
		if dataLen > 0 && dataLen+6 <= len(resp) {
			return resp[4 : 4+dataLen]
		}
	}
	return strings.TrimSpace(resp)
}

func (c *HSMClient) SendCommand(cmd string) (string, error) {
	return c.SendRawCommand(cmd)
}

func (c *HSMClient) Echo() (string, error) {
	return c.SendCommand("E")
}

func (c *HSMClient) Status() (string, error) {
	return c.SendCommand("S")
}

func (c *HSMClient) GetVersion() (string, error) {
	resp, err := c.SendCommand("V")
	if err != nil {
		return "", err
	}
	c.Version = strings.TrimSpace(resp)
	return c.Version, nil
}

func (c *HSMClient) Authenticate(username, password string) error {
	resp, err := c.SendCommand(fmt.Sprintf("A%s,%s", username, password))
	if err != nil {
		return err
	}
	c.LoggedIn = !strings.Contains(resp, "FAIL") && !strings.Contains(resp, "ERROR")
	if c.LoggedIn {
		c.AuthLevel = 1
		c.SessionID = fmt.Sprintf("SESS_%x", time.Now().UnixNano())
	}
	return nil
}

func (c *HSMClient) DualControlAuthenticate(user1, pwd1, user2, pwd2 string) error {
	err := c.Authenticate(user1, pwd1)
	if err != nil {
		return err
	}
	c.AuthLevel = 1
	resp, err := c.SendCommand(fmt.Sprintf("AU%s,%s", user2, pwd2))
	if err != nil {
		return err
	}
	if !strings.Contains(resp, "FAIL") {
		c.AuthLevel = 2
	}
	return nil
}

func (c *HSMClient) Logoff() error {
	_, err := c.SendCommand("LO")
	c.LoggedIn = false
	c.AuthLevel = 0
	return err
}

func (c *HSMClient) GenerateKey(keyType string, keyLen int, label string) (string, error) {
	keyTypeStr := keyType
	if keyType == "" {
		keyTypeStr = "TDES"
	}
	resp, err := c.SendCommand(fmt.Sprintf("G%s,%d,%s", keyTypeStr, keyLen, label))
	if err != nil {
		return "", err
	}
	keyID := fmt.Sprintf("KEY_%s_%x", label, time.Now().UnixNano())
	c.KeyHandles[label] = keyID
	return resp, nil
}

func (c *HSMClient) GenerateKeyPair(keyType string, keyLen int, label string) (pubKey, privKey string, err error) {
	resp, err := c.SendCommand(fmt.Sprintf("GP%s,%d,%s", keyType, keyLen, label))
	if err != nil {
		return "", "", err
	}
	c.KeyHandles[label+"_PUB"] = fmt.Sprintf("PUB_%s", label)
	c.KeyHandles[label+"_PRIV"] = fmt.Sprintf("PRIV_%s", label)
	return resp, resp, nil
}

func (c *HSMClient) GenerateLMKPair() (string, error) {
	return c.SendCommand("GLMK")
}

func (c *HSMClient) Encrypt(algorithm string, data string) (string, error) {
	if algorithm == "" {
		algorithm = "DES"
	}
	return c.SendCommand(fmt.Sprintf("E%s,%s", algorithm, data))
}

func (c *HSMClient) Decrypt(algorithm string, data string) (string, error) {
	if algorithm == "" {
		algorithm = "DES"
	}
	return c.SendCommand(fmt.Sprintf("D%s,%s", algorithm, data))
}

func (c *HSMClient) Sign(keyID, algorithm, data string) (string, error) {
	return c.SendCommand(fmt.Sprintf("S%s,%s,%s", keyID, algorithm, data))
}

func (c *HSMClient) Verify(keyID, algorithm, data, signature string) (string, error) {
	return c.SendCommand(fmt.Sprintf("V%s,%s,%s,%s", keyID, algorithm, data, signature))
}

func (c *HSMClient) MAC(keyID, data string, algorithm string) (string, error) {
	if algorithm == "" {
		algorithm = "ISO9797"
	}
	return c.SendCommand(fmt.Sprintf("M%s,%s,%s", keyID, algorithm, data))
}

func (c *HSMClient) GenerateMAC(keyID, data string) (string, error) {
	return c.MAC(keyID, data, "ISO9797_M1")
}

func (c *HSMClient) VerifyMAC(keyID, data, mac string) (bool, error) {
	resp, err := c.MAC(keyID, data, "VERIFY")
	if err != nil {
		return false, err
	}
	return strings.HasPrefix(resp, mac), nil
}

func (c *HSMClient) ImportKey(keyType, keyData string) (string, error) {
	return c.SendCommand(fmt.Sprintf("I%s,%s", keyType, keyData))
}

func (c *HSMClient) ExportKey(keyID string) (string, error) {
	return c.SendCommand(fmt.Sprintf("EX%s", keyID))
}

func (c *HSMClient) DeleteKey(keyID string) (string, error) {
	resp, err := c.SendCommand(fmt.Sprintf("X%s", keyID))
	if err == nil {
		delete(c.KeyHandles, keyID)
	}
	return resp, err
}

func (c *HSMClient) ListKeys() (string, error) {
	return c.SendCommand("L")
}

func (c *HSMClient) ListKeyTypes() (string, error) {
	return c.SendCommand("LT")
}

func (c *HSMClient) GetKeyInfo(keyID string) (string, error) {
	return c.SendCommand(fmt.Sprintf("KI%s", keyID))
}

func (c *HSMClient) FormKeyCheckValue(keyID string) (string, error) {
	return c.SendCommand(fmt.Sprintf("KCV%s", keyID))
}

func (c *HSMClient) WrapKey(keyID, kekID string) (string, error) {
	return c.SendCommand(fmt.Sprintf("WR%s,%s", keyID, kekID))
}

func (c *HSMClient) UnwrapKey(wrappedKey, kekID string) (string, error) {
	return c.SendCommand(fmt.Sprintf("UW%s,%s", wrappedKey, kekID))
}

func (c *HSMClient) GeneratePINBlock(pan, pin, pinblockFormat string) (string, error) {
	if pinblockFormat == "" {
		pinblockFormat = "ISO_0"
	}
	return c.SendCommand(fmt.Sprintf("P%s,%s,%s", pan, pin, pinblockFormat))
}

func (c *HSMClient) TranslatePINBlock(pan, currentPinblock, newPan, newFormat string) (string, error) {
	return c.SendCommand(fmt.Sprintf("T%s,%s,%s,%s", pan, currentPinblock, newPan, newFormat))
}

func (c *HSMClient) VerifyPIN(pan, pinblock, pin string) (string, error) {
	return c.SendCommand(fmt.Sprintf("K%s,%s,%s", pan, pinblock, pin))
}

func (c *HSMClient) VerifyPINBlockFormat(pan, pinblock, pinblockFormat string) (string, error) {
	return c.SendCommand(fmt.Sprintf("KF%s,%s,%s", pan, pinblock, pinblockFormat))
}

func (c *HSMClient) GeneratePVV(pan, pin, pvk, pvki string) (string, error) {
	return c.SendCommand(fmt.Sprintf("Y%s,%s,%s,%s", pan, pin, pvk, pvki))
}

func (c *HSMClient) VerifyPVV(pan, pin, pvk, pvki, pvv string) (string, error) {
	return c.SendCommand(fmt.Sprintf("Z%s,%s,%s,%s,%s", pan, pin, pvk, pvki, pvv))
}

func (c *HSMClient) GenerateCVV(pan, expiry, serviceCode, cvk1, cvk2 string) (string, error) {
	return c.SendCommand(fmt.Sprintf("C%s,%s,%s,%s,%s", pan, expiry, serviceCode, cvk1, cvk2))
}

func (c *HSMClient) VerifyCVV(pan, expiry, serviceCode, cvv string) (string, error) {
	return c.SendCommand(fmt.Sprintf("CV%s,%s,%s,%s", pan, expiry, serviceCode, cvv))
}

func (c *HSMClient) GenerateICVV(pan, expiry, serviceCode string) (string, error) {
	return c.SendCommand(fmt.Sprintf("ICVV%s,%s,%s", pan, expiry, serviceCode))
}

func (c *HSMClient) GenerateARQC(pan, amount, transactionData, acKey string) (string, error) {
	return c.SendCommand(fmt.Sprintf("ARQC%s,%s,%s,%s", pan, amount, transactionData, acKey))
}

func (c *HSMClient) GenerateARQCWithATC(pan, amount, transactionData, acKey string, atc int) (string, error) {
	return c.SendCommand(fmt.Sprintf("ARQC2%s,%s,%s,%s,%d", pan, amount, transactionData, acKey, atc))
}

func (c *HSMClient) VerifyARQC(pan, arqc, arpc, acKey string) (string, error) {
	return c.SendCommand(fmt.Sprintf("ARQC-VERIFY%s,%s,%s,%s", pan, arqc, arpc, acKey))
}

func (c *HSMClient) GenerateARPC(pan, arqc, responseCode, acKey string) (string, error) {
	return c.SendCommand(fmt.Sprintf("ARPC%s,%s,%s,%s", pan, arqc, responseCode, acKey))
}

func (c *HSMClient) GenerateDUKPTKey(bdk, ksn string) (string, error) {
	return c.SendCommand(fmt.Sprintf("DUKPT%s,%s", bdk, ksn))
}

func (c *HSMClient) DUKPTDecrypt(bdk, ksn, ciphertext string) (string, error) {
	return c.SendCommand(fmt.Sprintf("DUKPTDEC%s,%s,%s", bdk, ksn, ciphertext))
}

func (c *HSMClient) DUKPTEncrypt(bdk, ksn, plaintext string) (string, error) {
	return c.SendCommand(fmt.Sprintf("DUKPTENC%s,%s,%s", bdk, ksn, plaintext))
}

func (c *HSMClient) DUKPTGeneratePINBlock(bdk, ksn, pan, pin, pinblockFormat string) (string, error) {
	return c.SendCommand(fmt.Sprintf("DUKPT-PIN%s,%s,%s,%s,%s", bdk, ksn, pan, pin, pinblockFormat))
}

func (c *HSMClient) GenerateEMVKey(issuerMasterKey, pan, panSeq, derivationMethod string) (string, error) {
	return c.SendCommand(fmt.Sprintf("EMVK%s,%s,%s,%s", issuerMasterKey, pan, panSeq, derivationMethod))
}

func (c *HSMClient) EMVACGeneration(pan, amount, tvr, tsi, acKey string) (string, error) {
	return c.SendCommand(fmt.Sprintf("EMVAC%s,%s,%s,%s,%s", pan, amount, tvr, tsi, acKey))
}

func (c *HSMClient) SDAVerify(pan, certData, caKey string) (string, error) {
	return c.SendCommand(fmt.Sprintf("SDA%s,%s,%s", pan, certData, caKey))
}

func (c *HSMClient) DDAVerify(pan, certData, caKey string) (string, error) {
	return c.SendCommand(fmt.Sprintf("DDA%s,%s,%s", pan, certData, caKey))
}

func (c *HSMClient) GeneratePINMailer(pan, pin, mailerFormat string) (string, error) {
	return c.SendCommand(fmt.Sprintf("PINM%s,%s,%s", pan, pin, mailerFormat))
}

func (c *HSMClient) TranslatePINToMailer(pan, currentPinblock, mailerFormat string) (string, error) {
	return c.SendCommand(fmt.Sprintf("PINMT%s,%s,%s", pan, currentPinblock, mailerFormat))
}

func (c *HSMClient) CalculateCVCA(cvc1, cvc2, cvk string) (string, error) {
	return c.SendCommand(fmt.Sprintf("CVCA%s,%s,%s", cvc1, cvc2, cvk))
}

func (c *HSMClient) HSMClusterHealth(peerAddresses []string) map[string]string {
	results := make(map[string]string)
	for _, peer := range peerAddresses {
		peerClient, err := NewHSMClient(peer, 0, c.Protocol, 5*time.Second)
		if err != nil {
			results[peer] = "UNREACHABLE"
			continue
		}
		_, err = peerClient.Echo()
		if err != nil {
			results[peer] = "ERROR"
			continue
		}
		results[peer] = "HEALTHY"
		peerClient.Close()
	}
	return results
}

func (c *HSMClient) SecureMessagingInit(hostKey string) (string, error) {
	return c.SendCommand(fmt.Sprintf("SMI%s", hostKey))
}

func (c *HSMClient) SecureMessagingSend(sessionKey, data string) (string, error) {
	return c.SendCommand(fmt.Sprintf("SMS%s,%s", sessionKey, data))
}

func (c *HSMClient) HardwareRandom(numberOfBytes int) (string, error) {
	return c.SendCommand(fmt.Sprintf("HRNG%d", numberOfBytes))
}

type HSMKeyType string

const (
	KeyTDES   HSMKeyType = "TDES"
	KeyAES    HSMKeyType = "AES"
	KeyRSA    HSMKeyType = "RSA"
	KeyEC     HSMKeyType = "EC"
	KeyLMK    HSMKeyType = "LMK"
	KeyZMK    HSMKeyType = "ZMK"
	KeyBDK    HSMKeyType = "BDK"
	KeyCVK    HSMKeyType = "CVK"
	KeyPVK    HSMKeyType = "PVK"
	KeyTAK    HSMKeyType = "TAK"
	KeyMAC    HSMKeyType = "MAC"
	KeyZPK    HSMKeyType = "ZPK"
	KeyTPK    HSMKeyType = "TPK"
	KeyTMK    HSMKeyType = "TMK"
	KeyKEK    HSMKeyType = "KEK"
	KeyTDEA   HSMKeyType = "TDEA"
)

type HSMCommand struct {
	Code        string
	Name        string
	Description string
	Category    string
	Level       int
}

var HSMCommands = []HSMCommand{
	{Code: "E", Name: "Echo", Description: "HSM echo/test connectivity", Category: "management", Level: 0},
	{Code: "S", Name: "Status", Description: "HSM status information", Category: "management", Level: 0},
	{Code: "V", Name: "Version", Description: "HSM version/firmware info", Category: "management", Level: 0},
	{Code: "A", Name: "Authenticate", Description: "HSM login", Category: "security", Level: 0},
	{Code: "AU", Name: "Dual Authenticate", Description: "Second factor authentication", Category: "security", Level: 1},
	{Code: "LO", Name: "Logoff", Description: "HSM logout", Category: "security", Level: 1},
	{Code: "G", Name: "Generate Key", Description: "Generate symmetric key", Category: "key_mgmt", Level: 1},
	{Code: "GP", Name: "Generate Key Pair", Description: "Generate asymmetric key pair", Category: "key_mgmt", Level: 1},
	{Code: "GLMK", Name: "Generate LMK", Description: "Generate Local Master Key pair", Category: "key_mgmt", Level: 2},
	{Code: "I", Name: "Import Key", Description: "Import key into HSM", Category: "key_mgmt", Level: 1},
	{Code: "EX", Name: "Export Key", Description: "Export key from HSM (wrapped)", Category: "key_mgmt", Level: 2},
	{Code: "L", Name: "List Keys", Description: "List all key handles", Category: "key_mgmt", Level: 1},
	{Code: "LT", Name: "List Key Types", Description: "List supported key types", Category: "key_mgmt", Level: 0},
	{Code: "KI", Name: "Key Info", Description: "Get key metadata", Category: "key_mgmt", Level: 1},
	{Code: "KCV", Name: "Key Check Value", Description: "Calculate key check value", Category: "key_mgmt", Level: 1},
	{Code: "WR", Name: "Wrap Key", Description: "Wrap key under KEK", Category: "key_mgmt", Level: 2},
	{Code: "UW", Name: "Unwrap Key", Description: "Unwrap key from KEK", Category: "key_mgmt", Level: 2},
	{Code: "X", Name: "Delete Key", Description: "Delete key from HSM", Category: "key_mgmt", Level: 2},
	{Code: "E(nc)", Name: "Encrypt", Description: "Encrypt data", Category: "crypto", Level: 1},
	{Code: "D", Name: "Decrypt", Description: "Decrypt data", Category: "crypto", Level: 1},
	{Code: "S", Name: "Sign", Description: "Generate digital signature", Category: "crypto", Level: 1},
	{Code: "V", Name: "Verify", Description: "Verify digital signature", Category: "crypto", Level: 1},
	{Code: "M", Name: "MAC", Description: "Generate/verify MAC", Category: "crypto", Level: 1},
	{Code: "P", Name: "PIN Block", Description: "Generate PIN block (ISO 9564)", Category: "pin", Level: 1},
	{Code: "T", Name: "Translate PIN", Description: "Translate PIN block between formats", Category: "pin", Level: 1},
	{Code: "KF", Name: "Verify PIN Format", Description: "Verify PIN block format", Category: "pin", Level: 1},
	{Code: "Y", Name: "Generate PVV", Description: "Generate PIN verification value", Category: "pin", Level: 1},
	{Code: "Z", Name: "Verify PVV", Description: "Verify PIN against PVV", Category: "pin", Level: 1},
	{Code: "K", Name: "Verify PIN", Description: "Verify PIN against HSM stored value", Category: "pin", Level: 1},
	{Code: "C", Name: "Generate CVV", Description: "Generate CVV1/CVV2", Category: "cvv", Level: 1},
	{Code: "CV", Name: "Verify CVV", Description: "Verify CVV value", Category: "cvv", Level: 1},
	{Code: "ICVV", Name: "Generate iCVV", Description: "Generate integrated circuit CVV", Category: "cvv", Level: 1},
	{Code: "ARQC", Name: "Generate ARQC", Description: "Generate EMV Application Cryptogram", Category: "emv", Level: 1},
	{Code: "ARQC2", Name: "ARQC with ATC", Description: "Generate ARQC with specific ATC", Category: "emv", Level: 1},
	{Code: "ARQC-VERIFY", Name: "Verify ARQC", Description: "Verify ARQC and generate ARPC", Category: "emv", Level: 1},
	{Code: "ARPC", Name: "Generate ARPC", Description: "Generate ARPC response", Category: "emv", Level: 1},
	{Code: "EMVK", Name: "EMV Key Derivation", Description: "Derive EMV session key from IMK", Category: "emv", Level: 1},
	{Code: "EMVAC", Name: "EMV AC Generation", Description: "Generate EMV Application Cryptogram offline", Category: "emv", Level: 1},
	{Code: "SDA", Name: "SDA Verify", Description: "Static Data Authentication verification", Category: "emv", Level: 1},
	{Code: "DDA", Name: "DDA Verify", Description: "Dynamic Data Authentication verification", Category: "emv", Level: 1},
	{Code: "DUKPT", Name: "DUKPT Key", Description: "Derive DUKPT key from BDK+KSN", Category: "key_mgmt", Level: 1},
	{Code: "DUKPTDEC", Name: "DUKPT Decrypt", Description: "Decrypt using DUKPT derived key", Category: "crypto", Level: 1},
	{Code: "DUKPTENC", Name: "DUKPT Encrypt", Description: "Encrypt using DUKPT derived key", Category: "crypto", Level: 1},
	{Code: "DUKPT-PIN", Name: "DUKPT PIN Block", Description: "Generate PIN block with DUKPT key", Category: "pin", Level: 1},
	{Code: "PINM", Name: "PIN Mailer", Description: "Generate PIN mailer value", Category: "pin", Level: 1},
	{Code: "PINMT", Name: "Translate to Mailer", Description: "Translate PIN block to mailer format", Category: "pin", Level: 1},
	{Code: "CVCA", Name: "CVC Calculation", Description: "Calculate Card Verification Code", Category: "cvv", Level: 1},
	{Code: "SMI", Name: "Secure Msg Init", Description: "Initialize secure messaging channel", Category: "security", Level: 2},
	{Code: "SMS", Name: "Secure Msg Send", Description: "Send encrypted command to HSM", Category: "security", Level: 2},
	{Code: "HRNG", Name: "Hardware Random", Description: "Generate hardware random numbers", Category: "management", Level: 0},
}
