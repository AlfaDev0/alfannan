package core

import (
	"encoding/json"
	"net/http"
	"strings"
)

var bankingRoutesRegistered bool

func RegisterBankingAPIRoutes() {
	if bankingRoutesRegistered {
		return
	}
	bankingRoutesRegistered = true

	api := EnterpriseAPIMux
	if api == nil {
		return
	}

	api.HandleFunc("/api/v1/banking/swift", authWrap(handleBankingSWIFT))
	api.HandleFunc("/api/v1/banking/sap", authWrap(handleBankingSAP))
	api.HandleFunc("/api/v1/banking/oracle", authWrap(handleBankingOracle))
	api.HandleFunc("/api/v1/banking/hsm", authWrap(handleBankingHSM))
	api.HandleFunc("/api/v1/banking/fraud", authWrap(handleBankingFraud))
	api.HandleFunc("/api/v1/banking/basel", authWrap(handleBankingBasel))
	api.HandleFunc("/api/v1/banking/psd2", authWrap(handleBankingPSD2))
	api.HandleFunc("/api/v1/banking/pci_pin", authWrap(handleBankingPCIPIN))
	api.HandleFunc("/api/v1/banking/atm", authWrap(handleBankingATM))
	api.HandleFunc("/api/v1/banking/iso8583", authWrap(handleBankingISO8583))
	api.HandleFunc("/api/v1/banking/all", authWrap(handleBankingAll))
}

func authWrap(h func(http.ResponseWriter, *http.Request)) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, err := AuthMiddleware(extractToken(r)); err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(401)
			json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized"})
			return
		}
		h(w, r)
	}
}

func extractToken(r *http.Request) string {
	token := r.Header.Get("Authorization")
	if token == "" {
		token = r.URL.Query().Get("token")
	}
	if strings.HasPrefix(token, "Bearer ") {
		token = token[7:]
	}
	return token
}

func handleBankingSWIFT(w http.ResponseWriter, r *http.Request) {
	q := strings.ToLower(r.URL.Query().Get("q"))

	var result interface{}
	switch q {
	case "checklist":
		results := GlobalSWIFT.RunChecklist()
		result = results
	case "architecture":
		result = GlobalSWIFT.GetArchitecture()
	case "report":
		result = GlobalSWIFT.GenerateComplianceReport()
	default:
		result = map[string]interface{}{
			"controls":    len(GlobalSWIFT.checklist),
			"mandatory":   countSWIFTMandatory(GlobalSWIFT.checklist),
			"components":  len(GlobalSWIFT.GetArchitecture()),
			"mt_types":    8,
		}
	}

	writeJSON(w, result)
}

func handleBankingSAP(w http.ResponseWriter, r *http.Request) {
	q := strings.ToLower(r.URL.Query().Get("q"))
	switch q {
	case "components":
		writeJSON(w, GlobalSAP.GetComponents())
	case "vulns":
		writeJSON(w, GlobalSAP.GetVulns())
	case "vectors":
		writeJSON(w, GlobalSAP.GetAttackVectors())
	case "critical":
		writeJSON(w, GlobalSAP.GetCriticalVulns())
	default:
		writeJSON(w, map[string]interface{}{
			"components": len(GlobalSAP.GetComponents()),
			"vulns":      len(GlobalSAP.GetVulns()),
			"critical":   len(GlobalSAP.GetCriticalVulns()),
			"vectors":    len(GlobalSAP.GetAttackVectors()),
		})
	}
}

func handleBankingOracle(w http.ResponseWriter, r *http.Request) {
	q := strings.ToLower(r.URL.Query().Get("q"))
	switch q {
	case "components":
		writeJSON(w, GlobalOracle.GetComponents())
	case "vulns":
		writeJSON(w, GlobalOracle.GetVulns())
	case "vectors":
		writeJSON(w, GlobalOracle.GetAttackVectors())
	case "creds":
		writeJSON(w, GlobalOracle.DefaultCredsMatrix())
	default:
		writeJSON(w, map[string]interface{}{
			"components": len(GlobalOracle.GetComponents()),
			"vulns":      len(GlobalOracle.GetVulns()),
			"vectors":    len(GlobalOracle.GetAttackVectors()),
			"creds":      len(GlobalOracle.DefaultCredsMatrix()),
		})
	}
}

func handleBankingHSM(w http.ResponseWriter, r *http.Request) {
	q := strings.ToLower(r.URL.Query().Get("q"))
	switch q {
	case "tests":
		writeJSON(w, GlobalHSM.GetTests())
	case "vectors":
		writeJSON(w, GlobalHSM.AttackVectors())
	case "models":
		writeJSON(w, GlobalHSM.models)
	default:
		writeJSON(w, map[string]interface{}{
			"models":  len(GlobalHSM.models),
			"tests":   len(GlobalHSM.GetTests()),
			"vectors": len(GlobalHSM.AttackVectors()),
		})
	}
}

func handleBankingFraud(w http.ResponseWriter, r *http.Request) {
	q := strings.ToLower(r.URL.Query().Get("q"))

	switch r.Method {
	case "POST":
		var tx TransactionEvent
		if err := json.NewDecoder(r.Body).Decode(&tx); err == nil {
			score := GlobalFraud.AnalyzeTransaction(tx)
			writeJSON(w, score)
			return
		}
		writeJSON(w, map[string]string{"error": "bad request"})
	case "GET":
		switch q {
		case "blacklist":
			writeJSON(w, map[string]interface{}{
				"ips":   len(GlobalFraud.blacklistIPs),
				"devs":  len(GlobalFraud.blacklistDevs),
			})
		default:
			writeJSON(w, map[string]interface{}{
				"status":         "active",
				"transactions":   len(GlobalFraud.transactions),
				"blacklisted_ips": len(GlobalFraud.blacklistIPs),
				"thresholds":     GlobalFraud.thresholds,
			})
		}
	}
}

func handleBankingBasel(w http.ResponseWriter, r *http.Request) {
	q := strings.ToLower(r.URL.Query().Get("q"))
	switch q {
	case "rwa":
		rwa := GlobalBasel.CalculateRWA()
		adj := GlobalBasel.SecurityRiskAdjusted()
		writeJSON(w, map[string]interface{}{
			"rwa":           rwa,
			"risk_adjusted": adj,
		})
	default:
		writeJSON(w, GlobalBasel.Assess())
	}
}

func handleBankingPSD2(w http.ResponseWriter, r *http.Request) {
	q := strings.ToLower(r.URL.Query().Get("q"))
	switch q {
	case "endpoints":
		writeJSON(w, GlobalPSD2.GetEndpoints())
	case "tests":
		writeJSON(w, GlobalPSD2.GetTests())
	default:
		writeJSON(w, map[string]interface{}{
			"endpoints": len(GlobalPSD2.GetEndpoints()),
			"tests":     len(GlobalPSD2.GetTests()),
		})
	}
}

func handleBankingPCIPIN(w http.ResponseWriter, r *http.Request) {
	q := strings.ToLower(r.URL.Query().Get("q"))
	switch q {
	case "controls":
		writeJSON(w, GlobalPCIPIN.GetControls())
	case "vectors":
		writeJSON(w, GlobalPCIPIN.AttackVectors())
	default:
		writeJSON(w, map[string]interface{}{
			"controls": len(GlobalPCIPIN.GetControls()),
			"vectors":  len(GlobalPCIPIN.AttackVectors()),
		})
	}
}

func handleBankingATM(w http.ResponseWriter, r *http.Request) {
	q := strings.ToLower(r.URL.Query().Get("q"))
	switch q {
	case "components":
		writeJSON(w, GlobalATM.GetArchitecture())
	case "tests":
		writeJSON(w, GlobalATM.GetTests())
	case "vectors":
		writeJSON(w, GlobalATM.AttackVectors())
	default:
		writeJSON(w, map[string]interface{}{
			"components":     len(GlobalATM.GetArchitecture()),
			"tests":          len(GlobalATM.GetTests()),
			"attack_vectors": len(GlobalATM.AttackVectors()),
		})
	}
}

func handleBankingISO8583(w http.ResponseWriter, r *http.Request) {
	q := strings.ToLower(r.URL.Query().Get("q"))
	switch q {
	case "testcases":
		writeJSON(w, GlobalISO8583.GenerateTestCases())
	case "iso20022":
		writeJSON(w, GlobalISO8583.GenerateISO20022Tests())
	case "xxe":
		writeJSON(w, GlobalISO8583.TestXXEInjection())
	default:
		writeJSON(w, map[string]interface{}{
			"mtis":     10,
			"fields":   20,
			"mutations": len(GlobalISO8583.mutations),
			"iso20022": 5,
			"xxe":      5,
		})
	}
}

func handleBankingAll(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]interface{}{
		"swift": map[string]interface{}{
			"controls":    len(GlobalSWIFT.checklist),
			"components":  len(GlobalSWIFT.GetArchitecture()),
		},
		"sap": map[string]interface{}{
			"components": len(GlobalSAP.GetComponents()),
			"vulns":      len(GlobalSAP.GetVulns()),
			"critical":   len(GlobalSAP.GetCriticalVulns()),
		},
		"oracle": map[string]interface{}{
			"components": len(GlobalOracle.GetComponents()),
			"vulns":      len(GlobalOracle.GetVulns()),
			"creds":      len(GlobalOracle.DefaultCredsMatrix()),
		},
		"hsm": map[string]interface{}{
			"models":  len(GlobalHSM.models),
			"tests":   len(GlobalHSM.GetTests()),
		},
		"atm": map[string]interface{}{
			"components": len(GlobalATM.GetArchitecture()),
			"tests":      len(GlobalATM.GetTests()),
		},
		"fraud": map[string]interface{}{
			"transactions": len(GlobalFraud.transactions),
			"blacklisted":  len(GlobalFraud.blacklistIPs) + len(GlobalFraud.blacklistDevs),
		},
		"basel": GlobalBasel.Assess(),
		"psd2": map[string]interface{}{
			"endpoints": len(GlobalPSD2.GetEndpoints()),
			"tests":     len(GlobalPSD2.GetTests()),
		},
		"pci_pin": map[string]interface{}{
			"controls": len(GlobalPCIPIN.GetControls()),
		},
	})
}

func writeJSON(w http.ResponseWriter, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(data)
}
