package core

import (
	"encoding/json"
	"fmt"
	"strings"
)

type CapitalRatio struct {
	CET1       float64 `json:"cet1"`
	Tier1      float64 `json:"tier1"`
	Tier2      float64 `json:"tier2"`
	Total      float64 `json:"total"`
	Leverage   float64 `json:"leverage"`
	LCR        float64 `json:"lcr"`
	NSFR       float64 `json:"nsfr"`
}

type RiskWeight struct {
	Category string  `json:"category"`
	Weight   float64 `json:"weight"`
	Exposure float64 `json:"exposure"`
	RWA      float64 `json:"rwa"`
}

type BaselScorer struct {
	capital CapitalRatio
	weights []RiskWeight
}

var GlobalBasel *BaselScorer

func init() {
	GlobalBasel = &BaselScorer{
		capital: CapitalRatio{
			CET1:     13.5,
			Tier1:    14.8,
			Tier2:    2.1,
			Total:    16.9,
			Leverage: 5.2,
			LCR:     145.0,
			NSFR:    115.0,
		},
		weights: []RiskWeight{
			{Category: "Sovereign", Weight: 0.0, Exposure: 5000000000},
			{Category: "Bank/Financial", Weight: 0.20, Exposure: 3000000000},
			{Category: "Corporate", Weight: 0.50, Exposure: 8000000000},
			{Category: "Retail Mortgages", Weight: 0.35, Exposure: 12000000000},
			{Category: "Retail Other", Weight: 0.75, Exposure: 4000000000},
			{Category: "Credit Cards", Weight: 0.45, Exposure: 2000000000},
			{Category: "SME", Weight: 0.85, Exposure: 3000000000},
		},
	}
}

func (b *BaselScorer) CalculateRWA() float64 {
	var total float64
	for _, w := range b.weights {
		rwa := w.Exposure * w.Weight
		total += rwa
	}
	return total
}

func (b *BaselScorer) Assess() map[string]interface{} {
	rwa := b.CalculateRWA()
	cet1Ratio := b.capital.CET1 / rwa * 100

	status := "PASS"
	if cet1Ratio < 4.5 {
		status = "CRITICAL"
	} else if cet1Ratio < 7.0 {
		status = "WARNING"
	}

	return map[string]interface{}{
		"capital_ratios": b.capital,
		"risk_weights":   b.weights,
		"total_rwa":      rwa,
		"cet1_ratio":     cet1Ratio,
		"leverage_ratio": b.capital.Leverage,
		"lcr_ratio":      b.capital.LCR,
		"nsfr_ratio":     b.capital.NSFR,
		"status":         status,
		"regulatory": map[string]float64{
			"cet1_minimum":      4.5,
			"tier1_minimum":     6.0,
			"total_capital_min": 8.0,
			"leverage_min":      3.0,
			"lcr_minimum":      100.0,
			"nsfr_minimum":     100.0,
		},
	}
}

func (b *BaselScorer) SecurityRiskAdjusted() []RiskWeight {
	var adjusted []RiskWeight
	for _, w := range b.weights {
		adj := w
		switch w.Category {
		case "Sovereign":
			adj.Weight *= 1.0
		case "Bank/Financial":
			adj.Weight *= 1.5
		case "Corporate":
			adj.Weight *= 2.0
		case "Credit Cards":
			adj.Weight *= 1.3
		}
		adjusted = append(adjusted, adj)
	}
	return adjusted
}

func PrintBaselStatus() {
	assessment := GlobalBasel.Assess()
	data, _ := json.MarshalIndent(assessment, "  ", "  ")

	fmt.Printf("\n  %sBasel III Risk Scoring%s\n", Bold+Cyan, Reset)
	fmt.Printf("  %s\n", strings.Repeat("═", 50))
	fmt.Printf("  Capital:    CET1=%.1f%% Tier1=%.1f%% Total=%.1f%%\n",
		GlobalBasel.capital.CET1, GlobalBasel.capital.Tier1, GlobalBasel.capital.Total)
	fmt.Printf("  RWA:        $%.0f\n", assessment["total_rwa"])
	fmt.Printf("  Status:     %s%s%s\n",
		map[string]string{"PASS": Green, "WARNING": Yellow, "CRITICAL": Red}[assessment["status"].(string)],
		assessment["status"], Reset)
	fmt.Printf("  LCR:        %.1f%% (min: %.0f%%)%s\n",
		assessment["lcr_ratio"], assessment["regulatory"].(map[string]float64)["lcr_minimum"],
		map[bool]string{true: " "+Green+"✓"+Reset, false: " "+Red+"✗"+Reset}[assessment["lcr_ratio"].(float64) >= assessment["regulatory"].(map[string]float64)["lcr_minimum"]])
	fmt.Printf("  NSFR:       %.1f%% (min: %.0f%%)%s\n",
		assessment["nsfr_ratio"], assessment["regulatory"].(map[string]float64)["nsfr_minimum"],
		map[bool]string{true: " "+Green+"✓"+Reset, false: " "+Red+"✗"+Reset}[assessment["nsfr_ratio"].(float64) >= assessment["regulatory"].(map[string]float64)["nsfr_minimum"]])
	_ = data
	fmt.Println()
}
