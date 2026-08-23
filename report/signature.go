package report

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

type SignatureInfo struct {
	SignedBy    string    `json:"signed_by"`
	SignerTitle string    `json:"signer_title"`
	Timestamp   time.Time `json:"timestamp"`
	Hash        string    `json:"hash"`
	Algorithm   string    `json:"algorithm"`
	PublicKeyID string    `json:"public_key_id"`
}

type SignedReport struct {
	Signature SignatureInfo `json:"signature"`
	Content   interface{}   `json:"content"`
}

func GenerateSignatureKey(keyID string) (secret string, err error) {
	data := []byte(fmt.Sprintf("alfannan-signing-key-%s-%d", keyID, time.Now().Unix()))
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:16]), nil
}

func SignReport(content interface{}, signer, title, keyID, secret string) (*SignedReport, error) {
	data, err := json.Marshal(content)
	if err != nil {
		return nil, fmt.Errorf("marshal content: %w", err)
	}

	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(data)
	sig := hex.EncodeToString(mac.Sum(nil))

	return &SignedReport{
		Signature: SignatureInfo{
			SignedBy:    signer,
			SignerTitle: title,
			Timestamp:   time.Now(),
			Hash:        sig,
			Algorithm:   "HMAC-SHA256",
			PublicKeyID: keyID,
		},
		Content: content,
	}, nil
}

func VerifyReport(sr *SignedReport, secret string) (bool, error) {
	if sr.Signature.Algorithm != "HMAC-SHA256" {
		return false, fmt.Errorf("unsupported algorithm: %s", sr.Signature.Algorithm)
	}

	data, err := json.Marshal(sr.Content)
	if err != nil {
		return false, fmt.Errorf("marshal content: %w", err)
	}

	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(data)
	expected := hex.EncodeToString(mac.Sum(nil))

	return hmac.Equal([]byte(sr.Signature.Hash), []byte(expected)), nil
}

func (sr *SignedReport) VerifyIntegrity(secret string) error {
	valid, err := VerifyReport(sr, secret)
	if err != nil {
		return err
	}
	if !valid {
		return fmt.Errorf("signature mismatch - report has been tampered with")
	}
	return nil
}

func (sr *SignedReport) SignerInfo() string {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("  Signed by: %s\n", sr.Signature.SignedBy))
	sb.WriteString(fmt.Sprintf("  Title: %s\n", sr.Signature.SignerTitle))
	sb.WriteString(fmt.Sprintf("  Date: %s\n", sr.Signature.Timestamp.Format(time.RFC3339)))
	sb.WriteString(fmt.Sprintf("  Algorithm: %s\n", sr.Signature.Algorithm))
	sb.WriteString(fmt.Sprintf("  Key ID: %s\n", sr.Signature.PublicKeyID))
	sb.WriteString(fmt.Sprintf("  Hash: %s...\n", safeTruncate(sr.Signature.Hash, 16)))
	return sb.String()
}

func safeTruncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func SaveSignedReport(path string, sr *SignedReport) error {
	data, err := json.MarshalIndent(sr, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}

func LoadSignedReport(path string) (*SignedReport, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var sr SignedReport
	if err := json.Unmarshal(data, &sr); err != nil {
		return nil, err
	}
	return &sr, nil
}

func (er *ExecutiveReport) SignAndSave(outputPath, signer, title, keyID, secret string) error {
	signed, err := SignReport(er, signer, title, keyID, secret)
	if err != nil {
		return err
	}

	jsonPath := strings.TrimSuffix(outputPath, ".pdf") + ".signed.json"
	if err := SaveSignedReport(jsonPath, signed); err != nil {
		return err
	}

	if err := os.MkdirAll(ensureDir(outputPath), 0755); err != nil {
		return err
	}

	pdfOut := strings.TrimSuffix(outputPath, ".pdf") + "_signed.pdf"
	if err := er.GenerateBoardReport(pdfOut); err != nil {
		return err
	}

	fmt.Printf("  Signed report saved: %s\n", pdfOut)
	fmt.Printf("  Signature file: %s\n", jsonPath)
	return nil
}

func ensureDir(path string) string {
	idx := strings.LastIndex(path, "/")
	if idx == -1 {
		return "."
	}
	return path[:idx]
}
