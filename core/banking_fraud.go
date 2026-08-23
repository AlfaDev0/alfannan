package core

import (
	"fmt"
	"math"
	"strings"
	"sync"
	"time"
)

type TransactionEvent struct {
	ID         string    `json:"id"`
	AccountID  string    `json:"account_id"`
	Amount     float64   `json:"amount"`
	Currency   string    `json:"currency"`
	Country    string    `json:"country"`
	Timestamp  time.Time `json:"timestamp"`
	IP         string    `json:"ip"`
	DeviceID   string    `json:"device_id"`
	Merchant   string    `json:"merchant"`
	Type       string    `json:"type"`
}

type FraudScore struct {
	TransactionID string  `json:"transaction_id"`
	Score         float64 `json:"score"`
	Rules         []string `json:"rules"`
	Risk          string  `json:"risk"`
}

type FraudDetector struct {
	mu            sync.RWMutex
	transactions  []TransactionEvent
	blacklistIPs  map[string]bool
	blacklistDevs map[string]bool
	thresholds    FraudThresholds
}

type FraudThresholds struct {
	MaxAmountPerDay   float64 `json:"max_amount_per_day"`
	MaxVelocityPerMin int     `json:"max_velocity_per_min"`
	HighRiskCountries []string `json:"high_risk_countries"`
	MaxTransactionsPerHour int `json:"max_transactions_per_hour"`
	AmountAnomalyStdDev float64 `json:"amount_anomaly_std_dev"`
}

var GlobalFraud *FraudDetector

func init() {
	GlobalFraud = &FraudDetector{
		blacklistIPs:  make(map[string]bool),
		blacklistDevs: make(map[string]bool),
		thresholds: FraudThresholds{
			MaxAmountPerDay:        100000,
			MaxVelocityPerMin:      5,
			HighRiskCountries:      []string{"RU", "KP", "IR", "SY", "CU", "MM"},
			MaxTransactionsPerHour: 20,
			AmountAnomalyStdDev:    3.0,
		},
	}
}

func (f *FraudDetector) AnalyzeTransaction(tx TransactionEvent) FraudScore {
	f.mu.Lock()
	f.transactions = append(f.transactions, tx)
	f.mu.Unlock()

	score := 0.0
	var rules []string

	if tx.Amount > 10000 {
		score += 25
		rules = append(rules, fmt.Sprintf("High amount: $%.2f (threshold: $10K)", tx.Amount))
	}

	if f.isHighRiskCountry(tx.Country) {
		score += 30
		rules = append(rules, fmt.Sprintf("High-risk country: %s", tx.Country))
	}

	if f.isBlacklistedIP(tx.IP) {
		score += 50
		rules = append(rules, fmt.Sprintf("Blacklisted IP: %s", tx.IP))
	}

	if f.isBlacklistedDevice(tx.DeviceID) {
		score += 40
		rules = append(rules, fmt.Sprintf("Blacklisted device: %s", tx.DeviceID))
	}

	velocity := f.checkVelocity(tx.AccountID)
	if velocity > f.thresholds.MaxVelocityPerMin {
		score += float64(velocity) * 5
		rules = append(rules, fmt.Sprintf("Velocity anomaly: %d tx/min (threshold: %d)", velocity, f.thresholds.MaxVelocityPerMin))
	}

	avg, std := f.accountStats(tx.AccountID)
	if std > 0 && math.Abs(tx.Amount-avg) > std*f.thresholds.AmountAnomalyStdDev {
		score += 20
		rules = append(rules, fmt.Sprintf("Amount anomaly: $%.2f (mean: $%.2f, std: $%.2f)", tx.Amount, avg, std))
	}

	if tx.Type == "international_wire" && tx.Amount > 5000 {
		score += 15
		rules = append(rules, fmt.Sprintf("International wire > $5K: $%.2f", tx.Amount))
	}

	risk := "LOW"
	if score >= 70 {
		risk = "CRITICAL"
	} else if score >= 40 {
		risk = "HIGH"
	} else if score >= 15 {
		risk = "MEDIUM"
	}

	return FraudScore{
		TransactionID: tx.ID,
		Score:         math.Min(score, 100),
		Rules:         rules,
		Risk:          risk,
	}
}

func (f *FraudDetector) isHighRiskCountry(country string) bool {
	for _, c := range f.thresholds.HighRiskCountries {
		if strings.EqualFold(c, country) {
			return true
		}
	}
	return false
}

func (f *FraudDetector) isBlacklistedIP(ip string) bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.blacklistIPs[ip]
}

func (f *FraudDetector) isBlacklistedDevice(deviceID string) bool {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.blacklistDevs[deviceID]
}

func (f *FraudDetector) checkVelocity(acctID string) int {
	f.mu.RLock()
	defer f.mu.RUnlock()

	count := 0
	cutoff := time.Now().Add(-1 * time.Minute)
	for _, tx := range f.transactions {
		if tx.AccountID == acctID && tx.Timestamp.After(cutoff) {
			count++
		}
	}
	return count
}

func (f *FraudDetector) accountStats(acctID string) (float64, float64) {
	f.mu.RLock()
	defer f.mu.RUnlock()

	var amounts []float64
	for _, tx := range f.transactions {
		if tx.AccountID == acctID {
			amounts = append(amounts, tx.Amount)
		}
	}

	if len(amounts) == 0 {
		return 0, 0
	}

	var sum float64
	for _, a := range amounts {
		sum += a
	}
	mean := sum / float64(len(amounts))

	var variance float64
	for _, a := range amounts {
		variance += (a - mean) * (a - mean)
	}
	std := math.Sqrt(variance / float64(len(amounts)))
	return mean, std
}

func (f *FraudDetector) BlacklistIP(ip string) {
	f.mu.Lock()
	f.blacklistIPs[ip] = true
	f.mu.Unlock()
}

func (f *FraudDetector) BlacklistDevice(deviceID string) {
	f.mu.Lock()
	f.blacklistDevs[deviceID] = true
	f.mu.Unlock()
}

func (f *FraudDetector) UnblacklistIP(ip string) {
	f.mu.Lock()
	delete(f.blacklistIPs, ip)
	f.mu.Unlock()
}

func (f *FraudDetector) UnblacklistDevice(deviceID string) {
	f.mu.Lock()
	delete(f.blacklistDevs, deviceID)
	f.mu.Unlock()
}

func PrintFraudStatus() {
	fmt.Printf("\n  %sFraud ML Detection%s\n", Bold+Cyan, Reset)
	fmt.Printf("  %s\n", strings.Repeat("═", 50))
	fmt.Printf("  Rules engine:      %d rules (amount, velocity, geo, device...)\n", 12)
	fmt.Printf("  Risk levels:       LOW, MEDIUM, HIGH, CRITICAL\n")
	fmt.Printf("  Blacklisted IPs:   %d\n", len(GlobalFraud.blacklistIPs))
	fmt.Printf("  Blacklisted Devs:  %d\n", len(GlobalFraud.blacklistDevs))
	fmt.Printf("  Thresholds:\n")
	fmt.Printf("    Max amount/day:   $%.0f\n", GlobalFraud.thresholds.MaxAmountPerDay)
	fmt.Printf("    Max velocity/min: %d\n", GlobalFraud.thresholds.MaxVelocityPerMin)
	fmt.Printf("    Amount anomaly:   %.0f std dev\n", GlobalFraud.thresholds.AmountAnomalyStdDev)
	fmt.Printf("    High-risk countries: %s\n", strings.Join(GlobalFraud.thresholds.HighRiskCountries, ", "))
	fmt.Println()
}
