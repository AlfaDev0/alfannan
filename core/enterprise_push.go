package core

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

type PushProvider string

const (
	ProviderFirebase PushProvider = "firebase"
	ProviderAPNs     PushProvider = "apns"
)

type PushConfig struct {
	Provider   PushProvider `json:"provider"`
	ServerKey  string       `json:"server_key"`
	AppID      string       `json:"app_id"`
	KeyID      string       `json:"key_id"`
	TeamID     string       `json:"team_id"`
	PrivateKey string       `json:"private_key"`
	Sandbox    bool         `json:"sandbox"`
}

type PushManager struct {
	mu     sync.RWMutex
	config *PushConfig
	client *http.Client
	stats  PushStats
}

type PushStats struct {
	Sent      int `json:"sent"`
	Delivered int `json:"delivered"`
	Failed    int `json:"failed"`
}

var GlobalPush *PushManager

func init() {
	GlobalPush = &PushManager{
		client: &http.Client{Timeout: 15 * time.Second},
	}
}

func (pm *PushManager) Configure(cfg PushConfig) {
	pm.mu.Lock()
	pm.config = &cfg
	pm.mu.Unlock()
	fmt.Printf("  %sPush notifications configured: %s%s\n", Green, cfg.Provider, Reset)
}

func (pm *PushManager) SendFirebase(token, title, body string, data map[string]string) error {
	payload := map[string]interface{}{
		"to": token,
		"notification": map[string]string{
			"title": title,
			"body":  body,
			"sound": "default",
		},
		"data": data,
		"priority": "high",
	}

	bodyBytes, _ := json.Marshal(payload)
	req, _ := http.NewRequest("POST", "https://fcm.googleapis.com/fcm/send", bytes.NewBuffer(bodyBytes))
	req.Header.Set("Authorization", "key="+pm.config.ServerKey)
	req.Header.Set("Content-Type", "application/json")

	resp, err := pm.client.Do(req)
	if err != nil {
		pm.stats.Failed++
		return fmt.Errorf("firebase error: %v", err)
	}
	defer resp.Body.Close()

	var result struct {
		Success int `json:"success"`
		Failure int `json:"failure"`
	}
	json.NewDecoder(resp.Body).Decode(&result)

	if result.Success > 0 {
		pm.stats.Sent++
		pm.stats.Delivered++
	} else {
		pm.stats.Failed++
	}

	return nil
}

func (pm *PushManager) SendAPNs(token, title, body string, data map[string]string) error {
	pushPayload := map[string]interface{}{
		"aps": map[string]interface{}{
			"alert": map[string]string{
				"title": title,
				"body":  body,
			},
			"sound": "default",
			"badge": 1,
			"mutable-content": 1,
		},
		"data": data,
	}

	bodyBytes, _ := json.Marshal(pushPayload)
	host := "api.push.apple.com"
	if pm.config.Sandbox {
		host = "api.development.push.apple.com"
	}

	url := fmt.Sprintf("https://%s/3/device/%s", host, token)
	req, _ := http.NewRequest("POST", url, bytes.NewBuffer(bodyBytes))

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("apns-topic", pm.config.AppID)
	req.Header.Set("apns-push-type", "alert")
	req.Header.Set("apns-priority", "10")

	resp, err := pm.client.Do(req)
	if err != nil {
		pm.stats.Failed++
		return fmt.Errorf("apns error: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == 200 {
		pm.stats.Sent++
		pm.stats.Delivered++
	} else {
		pm.stats.Failed++
	}

	return nil
}

func (pm *PushManager) SendPushNotification(token, title, body string, data map[string]string) error {
	pm.mu.RLock()
	cfg := pm.config
	pm.mu.RUnlock()

	if cfg == nil {
		return fmt.Errorf("push not configured")
	}

	switch cfg.Provider {
	case ProviderFirebase:
		return pm.SendFirebase(token, title, body, data)
	case ProviderAPNs:
		return pm.SendAPNs(token, title, body, data)
	default:
		return fmt.Errorf("unknown provider: %s", cfg.Provider)
	}
}

func (pm *PushManager) SendToMobile(userID, title, body string, data map[string]string) {
	GlobalMobile.mu.RLock()
	defer GlobalMobile.mu.RUnlock()

	for _, device := range GlobalMobile.devices {
		if device.UserID != userID || device.PushToken == "" {
			continue
		}
		_ = pm.SendPushNotification(device.PushToken, title, body, data)
	}
}

func (pm *PushManager) BroadcastSecurityAlert(alertType, message, severity string) {
	payload := map[string]string{
		"type":     alertType,
		"severity": severity,
	}

	pm.mu.RLock()
	cfg := pm.config
	pm.mu.RUnlock()

	if cfg == nil {
		return
	}

	GlobalMobile.mu.RLock()
	defer GlobalMobile.mu.RUnlock()

	for _, device := range GlobalMobile.devices {
		if device.PushToken == "" {
			continue
		}
		_ = pm.SendPushNotification(device.PushToken, message, message, payload)
	}
}

func PrintPushStatus() {
	pm := GlobalPush
	pm.mu.RLock()
	defer pm.mu.RUnlock()

	fmt.Printf("\n  %sPush Notification Engine%s\n", Bold+Cyan, Reset)
	fmt.Printf("  %s\n", strings.Repeat("═", 50))
	if pm.config != nil {
		fmt.Printf("  Provider:  %s%s%s\n", Green, pm.config.Provider, Reset)
		fmt.Printf("  App ID:    %s\n", pm.config.AppID)
	} else {
		fmt.Printf("  Status:    %sNot configured%s\n", Yellow, Reset)
	}
	fmt.Printf("  Sent:      %d\n", pm.stats.Sent)
	fmt.Printf("  Delivered: %d\n", pm.stats.Delivered)
	fmt.Printf("  Failed:    %d\n", pm.stats.Failed)
	fmt.Printf("  Supported: Firebase FCM, Apple APNs\n")
	fmt.Println()
}
