package core

import (
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

type MobilePlatform string

const (
	MobileiOS     MobilePlatform = "ios"
	MobileAndroid MobilePlatform = "android"
)

type DeviceInfo struct {
	DeviceID   string         `json:"device_id"`
	Platform   MobilePlatform `json:"platform"`
	PushToken  string         `json:"push_token"`
	AppVersion string         `json:"app_version"`
	Model      string         `json:"model"`
	OSVersion  string         `json:"os_version"`
	LastSeen   time.Time      `json:"last_seen"`
	UserID     string         `json:"user_id"`
}

type PushNotification struct {
	ID        string    `json:"id"`
	UserID    string    `json:"user_id"`
	Title     string    `json:"title"`
	Body      string    `json:"body"`
	Data      map[string]string `json:"data"`
	Priority  string    `json:"priority"`
	CreatedAt time.Time `json:"created_at"`
	Read      bool      `json:"read"`
}

type MobileAPIServer struct {
	mu          sync.RWMutex
	devices     map[string]*DeviceInfo
	notifs      map[string][]*PushNotification
	apiKey      string
	secretKey   []byte
	server      *http.Server
}

var GlobalMobile *MobileAPIServer

func init() {
	GlobalMobile = &MobileAPIServer{
		devices: make(map[string]*DeviceInfo),
		notifs:  make(map[string][]*PushNotification),
	}
}

func (m *MobileAPIServer) Start(port int, apiKey, secret string) {
	m.apiKey = apiKey
	m.secretKey = []byte(secret)

	mux := http.NewServeMux()

	mux.HandleFunc("/api/v1/mobile/register", m.handleRegister)
	mux.HandleFunc("/api/v1/mobile/scans", m.handleMobileScans)
	mux.HandleFunc("/api/v1/mobile/scan/", m.handleMobileScanDetail)
	mux.HandleFunc("/api/v1/mobile/notifications", m.handleMobileNotifs)
	mux.HandleFunc("/api/v1/mobile/notification/", m.handleMobileNotifRead)
	mux.HandleFunc("/api/v1/mobile/dashboard", m.handleMobileDashboard)
	mux.HandleFunc("/api/v1/mobile/device", m.handleMobileDevice)
	mux.HandleFunc("/api/v1/mobile/alerts", m.handleMobileAlerts)
	mux.HandleFunc("/api/v1/mobile/push/register", m.handlePushRegister)
	mux.HandleFunc("/api/v1/mobile/push/unregister", m.handlePushUnregister)
	mux.HandleFunc("/api/v1/mobile/push/send", m.handlePushSend)

	m.server = &http.Server{
		Addr:    fmt.Sprintf(":%d", port),
		Handler: m.mobileAuthMiddleware(mux),
	}

	go func() {
		fmt.Printf("  %sMobile API listening on :%d%s\n", Green, port, Reset)
		if err := m.server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			fmt.Printf("  %sMobile API error: %v%s\n", Red, err, Reset)
		}
	}()
}

func (m *MobileAPIServer) mobileAuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := r.Header.Get("Authorization")
		if token == "" {
			token = r.URL.Query().Get("token")
		}
		token = strings.TrimPrefix(token, "Bearer ")

		if token == "" || !m.validateMobileToken(token) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(401)
			json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized"})
			return
		}

		next.ServeHTTP(w, r)
	})
}

func (m *MobileAPIServer) validateMobileToken(token string) bool {
	if token == m.apiKey {
		return true
	}

	if len(token) > 40 {
		parts := strings.Split(token, ".")
		if len(parts) == 2 {
			mac := hmac.New(sha256.New, m.secretKey)
			mac.Write([]byte(parts[0]))
			expected := base64.URLEncoding.EncodeToString(mac.Sum(nil))
			return parts[1] == expected
		}
	}
	return false
}

func (m *MobileAPIServer) GenerateMobileToken(userID string) string {
	mac := hmac.New(sha256.New, m.secretKey)
	mac.Write([]byte(userID + ":" + time.Now().Format(time.RFC3339)))
	sig := base64.URLEncoding.EncodeToString(mac.Sum(nil))
	return userID + "." + sig
}

func (m *MobileAPIServer) handleRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "method not allowed", 405)
		return
	}

	var device DeviceInfo
	if err := json.NewDecoder(r.Body).Decode(&device); err != nil {
		http.Error(w, "bad request", 400)
		return
	}

	device.LastSeen = time.Now()

	m.mu.Lock()
	existing, exists := m.devices[device.DeviceID]
	if exists {
		device.UserID = existing.UserID
	}
	m.devices[device.DeviceID] = &device
	m.mu.Unlock()

	token := m.GenerateMobileToken(device.UserID)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"device_id": device.DeviceID,
		"token":     token,
		"status":    "registered",
	})
}

func (m *MobileAPIServer) handleMobileScans(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	json.NewEncoder(w).Encode(map[string]interface{}{
		"scans": []map[string]interface{}{},
		"total": 0,
	})
}

func (m *MobileAPIServer) handleMobileScanDetail(w http.ResponseWriter, r *http.Request) {
	scanID := strings.TrimPrefix(r.URL.Path, "/api/v1/mobile/scan/")
	w.Header().Set("Content-Type", "application/json")

	scan := GetScanByID(scanID)
	if scan == nil {
		json.NewEncoder(w).Encode(map[string]string{"error": "scan not found"})
		return
	}

	json.NewEncoder(w).Encode(scan)
}

func (m *MobileAPIServer) handleMobileNotifs(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	userID := r.URL.Query().Get("user_id")
	unreadOnly := r.URL.Query().Get("unread") == "true"

	m.mu.RLock()
	notifs := m.notifs[userID]
	m.mu.RUnlock()

	var result []*PushNotification
	for _, n := range notifs {
		if unreadOnly && n.Read {
			continue
		}
		result = append(result, n)
	}

	if result == nil {
		result = []*PushNotification{}
	}

	json.NewEncoder(w).Encode(map[string]interface{}{
		"notifications": result,
		"unread":        countUnread(notifs),
	})
}

func (m *MobileAPIServer) handleMobileNotifRead(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "method not allowed", 405)
		return
	}

	notifID := strings.TrimPrefix(r.URL.Path, "/api/v1/mobile/notification/")

	m.mu.Lock()
	for _, notifs := range m.notifs {
		for _, n := range notifs {
			if n.ID == notifID {
				n.Read = true
			}
		}
	}
	m.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "marked_read"})
}

func (m *MobileAPIServer) handleMobileDashboard(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	dashboard := GetDashboardSummary()
	json.NewEncoder(w).Encode(dashboard)
}

func (m *MobileAPIServer) handleMobileDevice(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	deviceID := r.URL.Query().Get("device_id")
	m.mu.RLock()
	device := m.devices[deviceID]
	m.mu.RUnlock()

	if device == nil {
		json.NewEncoder(w).Encode(map[string]string{"error": "device not found"})
		return
	}

	json.NewEncoder(w).Encode(device)
}

func (m *MobileAPIServer) handleMobileAlerts(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	alerts := []map[string]interface{}{
		{"id": "alert-1", "type": "critical_vuln", "message": "Critical vulnerability detected on 10.0.0.50", "severity": "critical", "time": time.Now().Add(-5 * time.Minute)},
		{"id": "alert-2", "type": "scan_complete", "message": "Scan completed on internal-network", "severity": "info", "time": time.Now().Add(-15 * time.Minute)},
		{"id": "alert-3", "type": "intrusion", "message": "Port scan detected from external IP", "severity": "high", "time": time.Now().Add(-1 * time.Hour)},
	}

	json.NewEncoder(w).Encode(map[string]interface{}{
		"alerts": alerts,
		"total":  len(alerts),
	})
}

func (m *MobileAPIServer) handlePushRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "method not allowed", 405)
		return
	}

	var req struct {
		DeviceID  string `json:"device_id"`
		PushToken string `json:"push_token"`
		Platform  string `json:"platform"`
	}
	json.NewDecoder(r.Body).Decode(&req)

	m.mu.Lock()
	if dev, ok := m.devices[req.DeviceID]; ok {
		dev.PushToken = req.PushToken
	}
	m.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "push_registered"})
}

func (m *MobileAPIServer) handlePushUnregister(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "method not allowed", 405)
		return
	}

	var req struct {
		DeviceID string `json:"device_id"`
	}
	json.NewDecoder(r.Body).Decode(&req)

	m.mu.Lock()
	if dev, ok := m.devices[req.DeviceID]; ok {
		dev.PushToken = ""
	}
	m.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "push_unregistered"})
}

func (m *MobileAPIServer) handlePushSend(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "method not allowed", 405)
		return
	}

	var notification PushNotification
	if err := json.NewDecoder(r.Body).Decode(&notification); err != nil {
		http.Error(w, "bad request", 400)
		return
	}

	notification.ID = generateID()
	notification.CreatedAt = time.Now()

	m.mu.Lock()
	m.notifs[notification.UserID] = append(m.notifs[notification.UserID], &notification)
	m.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"notification_id": notification.ID,
		"status":          "sent",
	})
}

func (m *MobileAPIServer) SendPush(userID, title, body string, data map[string]string) {
	notif := &PushNotification{
		ID:        generateID(),
		UserID:    userID,
		Title:     title,
		Body:      body,
		Data:      data,
		Priority:  "normal",
		CreatedAt: time.Now(),
	}

	m.mu.Lock()
	m.notifs[userID] = append(m.notifs[userID], notif)
	m.mu.Unlock()
}

func (m *MobileAPIServer) Stop() {
	if m.server != nil {
		m.server.Close()
	}
}

func countUnread(notifs []*PushNotification) int {
	count := 0
	for _, n := range notifs {
		if !n.Read {
			count++
		}
	}
	return count
}

func GetRecentScans(limit int) []map[string]interface{} {
	if limit <= 0 {
		limit = 10
	}
	var scans []map[string]interface{}

	if GlobalEnterpriseDB != nil {
		rows, err := GlobalEnterpriseDB.Query("SELECT id, target, scan_type, status, created_at FROM scans ORDER BY created_at DESC LIMIT ?", limit)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var id, target, scanType, status string
				var createdAt time.Time
				if err := rows.Scan(&id, &target, &scanType, &status, &createdAt); err == nil {
					scans = append(scans, map[string]interface{}{
						"id":         id,
						"target":     target,
						"scan_type":  scanType,
						"status":     status,
						"started_at": createdAt,
					})
				}
			}
		}
	}

	if scans == nil {
		scans = []map[string]interface{}{}
	}
	return scans
}

func GetScanByID(id string) map[string]interface{} {
	if GlobalEnterpriseDB != nil {
		row := GlobalEnterpriseDB.QueryRow("SELECT id, target, scan_type, status, created_at, completed_at FROM scans WHERE id = ?", id)
		var scanID, target, scanType, status string
		var startedAt, completedAt sql.NullTime
		err := row.Scan(&scanID, &target, &scanType, &status, &startedAt, &completedAt)
		if err == nil {
			var completed interface{}
			if completedAt.Valid {
				completed = completedAt.Time
			}
			return map[string]interface{}{
				"id":           scanID,
				"target":       target,
				"scan_type":    scanType,
				"status":       status,
				"started_at":   startedAt.Time,
				"completed_at": completed,
			}
		}
	}
	return nil
}

func GetDashboardSummary() map[string]interface{} {
	totalScans := 0
	activeScans := 0

	if GlobalEnterpriseDB != nil {
		GlobalEnterpriseDB.QueryRow("SELECT COUNT(*) FROM scans").Scan(&totalScans)
		GlobalEnterpriseDB.QueryRow("SELECT COUNT(*) FROM scans WHERE status = 'running'").Scan(&activeScans)
	}

	return map[string]interface{}{
		"total_scans":    totalScans,
		"active_scans":   activeScans,
		"recent_alerts":  len(GlobalMobile.notifs),
		"online_devices": len(GlobalMobile.devices),
		"timestamp":      time.Now(),
	}
}

func PrintMobileStatus() {
	GlobalMobile.mu.RLock()
	defer GlobalMobile.mu.RUnlock()

	fmt.Printf("\n  %sMobile API Backend%s\n", Bold+Cyan, Reset)
	fmt.Printf("  %s\n", strings.Repeat("═", 50))
	fmt.Printf("  Registered devices: %d\n", len(GlobalMobile.devices))
	fmt.Printf("  Active push tokens: ")
	count := 0
	for _, d := range GlobalMobile.devices {
		if d.PushToken != "" {
			count++
		}
	}
	fmt.Printf("%d\n", count)
	totalNotifs := 0
	for _, notifs := range GlobalMobile.notifs {
		totalNotifs += len(notifs)
	}
	fmt.Printf("  Total notifications: %d\n", totalNotifs)
	fmt.Printf("  Endpoints:\n")
	fmt.Printf("    POST /api/v1/mobile/register\n")
	fmt.Printf("    GET  /api/v1/mobile/scans\n")
	fmt.Printf("    GET  /api/v1/mobile/dashboard\n")
	fmt.Printf("    GET  /api/v1/mobile/notifications\n")
	fmt.Printf("    POST /api/v1/mobile/push/send\n")
	fmt.Println()
}
