package core

import (
	"encoding/json"
	"net/http"
	"strings"
)

func RegisterEnterpriseAPIRoutes() {
	api := EnterpriseAPIMux
	if api == nil {
		return
	}

	api.HandleFunc("/api/v1/rbac/roles", authWrap(handleRBACRoles))
	api.HandleFunc("/api/v1/rbac/check", authWrap(handleRBACCheck))

	api.HandleFunc("/api/v1/container/scan", authWrap(handleContainerScan))
	api.HandleFunc("/api/v1/container/k8s", authWrap(handleContainerK8s))
	api.HandleFunc("/api/v1/container/status", authWrap(handleContainerStatus))

	api.HandleFunc("/api/v1/cicd/config", authWrap(handleCICDConfig))
	api.HandleFunc("/api/v1/cicd/status", authWrap(handleCICDStatus))

	api.HandleFunc("/api/v1/push/status", authWrap(handlePushStatus))
	api.HandleFunc("/api/v1/push/send", authWrap(handlePushSend))

	api.HandleFunc("/api/v1/ml/status", authWrap(handleMLStatus))
	api.HandleFunc("/api/v1/ml/predict", authWrap(handleMLPredict))
	api.HandleFunc("/api/v1/ml/train", authWrap(handleMLTrain))

	api.HandleFunc("/api/v1/enterprise/overview", authWrap(handleEnterpriseOverview))

	api.HandleFunc("/api/v1/self-defense/stats", authWrap(handleSelfDefenseStats))
}

func handleRBACRoles(w http.ResponseWriter, r *http.Request) {
	roles := GlobalRBAC.ListRoles()
	roleData := make([]map[string]interface{}, 0)
	for _, role := range roles {
		roleData = append(roleData, map[string]interface{}{
			"name":        role.Name,
			"permissions": len(role.Permissions),
			"is_system":   role.IsSystem,
		})
	}
	writeJSON(w, roleData)
}

func handleRBACCheck(w http.ResponseWriter, r *http.Request) {
	userID := r.URL.Query().Get("user")
	permStr := r.URL.Query().Get("perm")

	var hasPerm bool
	user := GlobalAuth.GetUser(userID)
	if user != nil {
		hasPerm = GlobalRBAC.HasPermission(user, Permission(permStr))
	}
	writeJSON(w, map[string]interface{}{
		"user":       userID,
		"permission": permStr,
		"allowed":    hasPerm,
	})
}

func handleContainerScan(w http.ResponseWriter, r *http.Request) {
	image := r.URL.Query().Get("image")
	if image == "" {
		writeJSON(w, map[string]string{"error": "image parameter required"})
		return
	}
	result, err := GlobalContainer.ScanImage(image)
	if err != nil {
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, result)
}

func handleContainerK8s(w http.ResponseWriter, r *http.Request) {
	manifest := r.URL.Query().Get("manifest")
	if manifest == "" {
		writeJSON(w, map[string]string{"error": "manifest parameter required"})
		return
	}
	issues, err := GlobalContainer.ScanK8sManifest(manifest)
	if err != nil {
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, issues)
}

func handleContainerStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]interface{}{
		"docker": GlobalContainer.CheckDockerDaemon(),
		"kubectl": GlobalContainer.CheckKubectlConnection(),
		"escape_techniques": len(dockerK8sEscapes),
		"cis_checks": len(containerRBAC),
	})
}

func handleCICDConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method == "POST" {
		var cfg CIIntegration
		if err := json.NewDecoder(r.Body).Decode(&cfg); err == nil {
			GlobalCI.Register(cfg)
			writeJSON(w, map[string]string{"status": "configured"})
			return
		}
		writeJSON(w, map[string]string{"error": "bad request"})
		return
	}
	writeJSON(w, map[string]string{"message": "use POST to configure"})
}

func handleCICDStatus(w http.ResponseWriter, r *http.Request) {
	GlobalCI.mu.RLock()
	configs := make([]map[string]interface{}, 0)
	for _, cfg := range GlobalCI.configs {
		configs = append(configs, map[string]interface{}{
			"type":    cfg.Type,
			"project": cfg.Project,
			"enabled": cfg.Enabled,
		})
	}
	GlobalCI.mu.RUnlock()
	writeJSON(w, map[string]interface{}{
		"integrations": configs,
		"total":        len(configs),
	})
}

func handlePushStatus(w http.ResponseWriter, r *http.Request) {
	GlobalPush.mu.RLock()
	cfg := GlobalPush.config
	stats := GlobalPush.stats
	GlobalPush.mu.RUnlock()

	var provider string
	if cfg != nil {
		provider = string(cfg.Provider)
	}

	writeJSON(w, map[string]interface{}{
		"provider":   provider,
		"sent":       stats.Sent,
		"delivered":  stats.Delivered,
		"failed":     stats.Failed,
	})
}

func handlePushSend(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		writeJSON(w, map[string]string{"error": "use POST"})
		return
	}
	var req struct {
		Token string `json:"token"`
		Title string `json:"title"`
		Body  string `json:"body"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, map[string]string{"error": "bad request"})
		return
	}
	err := GlobalPush.SendPushNotification(req.Token, req.Title, req.Body, nil)
	if err != nil {
		writeJSON(w, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, map[string]string{"status": "sent"})
}

func handleMLStatus(w http.ResponseWriter, r *http.Request) {
	GlobalMLFraud.mu.RLock()
	records := len(GlobalMLFraud.records)
	models := make([]map[string]interface{}, 0)
	for _, m := range GlobalMLFraud.models {
		models = append(models, map[string]interface{}{
			"type":      m.Type,
			"accuracy":  m.Accuracy,
			"precision": m.Precision,
			"recall":    m.Recall,
			"f1":        m.F1Score,
			"samples":   m.Samples,
		})
	}
	GlobalMLFraud.mu.RUnlock()

	writeJSON(w, map[string]interface{}{
		"records": records,
		"models":  models,
	})
}

func handleMLPredict(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		writeJSON(w, map[string]string{"error": "use POST"})
		return
	}
	var feat MLFeatureVector
	if err := json.NewDecoder(r.Body).Decode(&feat); err != nil {
		writeJSON(w, map[string]string{"error": "bad request"})
		return
	}
	score, models := GlobalMLFraud.EnsemblePredict(feat)
	writeJSON(w, map[string]interface{}{
		"score":        score,
		"models_voted": models,
		"predictions":  GlobalMLFraud.Predict(feat),
	})
}

func handleMLTrain(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		writeJSON(w, map[string]string{"error": "use POST"})
		return
	}
	var req struct {
		Model string `json:"model"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, map[string]string{"error": "bad request"})
		return
	}
	GlobalMLFraud.GenerateSyntheticData(10000, 0.05)
	modelType := MLModelType(strings.ToLower(req.Model))
	m := GlobalMLFraud.TrainModel(modelType)
	writeJSON(w, map[string]interface{}{
		"status":    "trained",
		"model":     m.Type,
		"accuracy":  m.Accuracy,
		"precision": m.Precision,
		"recall":    m.Recall,
		"f1":        m.F1Score,
	})
}

func handleEnterpriseOverview(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]interface{}{
		"banking": map[string]interface{}{
			"swift":   len(GlobalSWIFT.checklist),
			"sap":     len(GlobalSAP.GetVulns()),
			"oracle":  len(GlobalOracle.GetVulns()),
			"hsm":     len(GlobalHSM.models),
			"atm":     len(GlobalATM.GetTests()),
			"fraud":   len(GlobalFraud.transactions),
			"psd2":    len(GlobalPSD2.GetTests()),
			"pci_pin": len(GlobalPCIPIN.GetControls()),
		},
		"container": map[string]interface{}{
			"docker": GlobalContainer.CheckDockerDaemon(),
			"kubectl": GlobalContainer.CheckKubectlConnection(),
		},
		"ml": map[string]interface{}{
			"records": len(GlobalMLFraud.records),
			"models":  len(GlobalMLFraud.models),
		},
		"rbac": map[string]interface{}{
			"roles": len(GlobalRBAC.ListRoles()),
		},
		"ha": map[string]interface{}{
			"state":  GlobalHA.GetState().State,
			"leader": GlobalHA.GetState().LeaderID,
			"peers":  len(GlobalHA.GetPeers()),
		},
		"audit": map[string]interface{}{
			"events": len(GlobalAuditLog.Recent(100000)),
		},
	})
}
