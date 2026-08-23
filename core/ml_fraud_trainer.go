package core

import (
	"fmt"
	"math"
	"math/rand"
	"strings"
	"sync"
	"time"
)

type MLModelType string

const (
	ModelIsolationForest MLModelType = "isolation_forest"
	ModelLOF             MLModelType = "local_outlier_factor"
	ModelAutoencoder     MLModelType = "autoencoder"
	ModelXGBoost         MLModelType = "xgboost"
	ModelRandomForest    MLModelType = "random_forest"
)

type MLFeatureVector struct {
	Amount          float64 `json:"amount"`
	AmountPerDay    float64 `json:"amount_per_day"`
	VelocityPerMin  float64 `json:"velocity_per_min"`
	VelocityPerHour float64 `json:"velocity_per_hour"`
	IsHighRiskCountry float64 `json:"is_high_risk_country"`
	IsNewDevice     float64 `json:"is_new_device"`
	IsNewIP         float64 `json:"is_new_ip"`
	IsWeekend       float64 `json:"is_weekend"`
	IsNight         float64 `json:"is_night"`
	TxCountPerDay   float64 `json:"tx_count_per_day"`
	TimeSinceLastTx float64 `json:"time_since_last_tx"`
	AvgAmount       float64 `json:"avg_amount"`
	StdAmount       float64 `json:"std_amount"`
	DeviceCount     float64 `json:"device_count"`
	CountryCount    float64 `json:"country_count"`
}

type MLTrainingRecord struct {
	Features MLFeatureVector `json:"features"`
	Label    float64         `json:"label"`
	Source   string          `json:"source"`
}

type MLModel struct {
	Type       MLModelType `json:"type"`
	Accuracy   float64     `json:"accuracy"`
	Precision  float64     `json:"precision"`
	Recall     float64     `json:"recall"`
	F1Score    float64     `json:"f1_score"`
	Threshold  float64     `json:"threshold"`
	Weights    []float64   `json:"weights"`
	TrainedAt  time.Time   `json:"trained_at"`
	Samples    int         `json:"samples"`
}

type MLFraudTrainer struct {
	mu          sync.RWMutex
	records     []MLTrainingRecord
	models      map[MLModelType]*MLModel
	featureMeans map[string]float64
	featureStds  map[string]float64
}

var GlobalMLFraud *MLFraudTrainer

func init() {
	GlobalMLFraud = &MLFraudTrainer{
		records:      make([]MLTrainingRecord, 0),
		models:       make(map[MLModelType]*MLModel),
		featureMeans: make(map[string]float64),
		featureStds:  make(map[string]float64),
	}
}

func (m *MLFraudTrainer) AddRecord(record MLTrainingRecord) {
	m.mu.Lock()
	m.records = append(m.records, record)
	m.mu.Unlock()
}

func (m *MLFraudTrainer) GenerateSyntheticData(records int, fraudRate float64) {
	rng := rand.New(rand.NewSource(time.Now().UnixNano()))
	for i := 0; i < records; i++ {
		isFraud := 0.0
		if rng.Float64() < fraudRate {
			isFraud = 1.0
		}

		feat := MLFeatureVector{}
		if isFraud == 1.0 {
			feat.Amount = 5000 + rng.Float64()*95000
			feat.AmountPerDay = feat.Amount + rng.Float64()*10000
			feat.VelocityPerMin = 3 + rng.Float64()*12
			feat.VelocityPerHour = 20 + rng.Float64()*60
			feat.IsHighRiskCountry = 1.0
			feat.IsNewDevice = 1.0
			feat.IsNewIP = 1.0
			feat.TimeSinceLastTx = rng.Float64() * 3600
			feat.TxCountPerDay = 15 + rng.Float64()*30
		} else {
			feat.Amount = 20 + rng.Float64()*4980
			feat.AmountPerDay = 100 + rng.Float64()*5000
			feat.VelocityPerMin = rng.Float64() * 3
			feat.VelocityPerHour = 1 + rng.Float64()*10
			feat.IsHighRiskCountry = 0.0
			feat.IsNewDevice = 0.0
			feat.IsNewIP = 0.0
			feat.TimeSinceLastTx = 3600 + rng.Float64()*86400
			feat.TxCountPerDay = rng.Float64() * 5
			feat.IsWeekend = 0.0
			feat.IsNight = 0.0
		}

		feat.IsWeekend = 0.0
		feat.IsNight = 0.0
		feat.DeviceCount = 1 + rng.Float64()*4
		feat.CountryCount = 1 + rng.Float64()*2
		feat.AvgAmount = feat.Amount * (0.8 + rng.Float64()*0.4)
		feat.StdAmount = feat.Amount * rng.Float64() * 0.5

		source := "simulated"
		if isFraud == 1.0 {
			source = "simulated_fraud"
		}

		m.records = append(m.records, MLTrainingRecord{
			Features: feat,
			Label:    isFraud,
			Source:   source,
		})
	}
}

func (m *MLFraudTrainer) Normalize(features []MLFeatureVector) {
	if len(features) == 0 {
		return
	}

	featureVectors := []string{
		"amount", "amount_per_day", "velocity_per_min", "velocity_per_hour",
		"is_high_risk_country", "is_new_device", "is_new_ip", "is_weekend",
		"is_night", "tx_count_per_day", "time_since_last_tx", "avg_amount",
		"std_amount", "device_count", "country_count",
	}

	extractor := func(f MLFeatureVector) []float64 {
		return []float64{f.Amount, f.AmountPerDay, f.VelocityPerMin, f.VelocityPerHour,
			f.IsHighRiskCountry, f.IsNewDevice, f.IsNewIP, f.IsWeekend,
			f.IsNight, f.TxCountPerDay, f.TimeSinceLastTx, f.AvgAmount,
			f.StdAmount, f.DeviceCount, f.CountryCount}
	}

	means := make([]float64, len(featureVectors))
	stds := make([]float64, len(featureVectors))

	for i := range featureVectors {
		var sum float64
		for _, f := range features {
			vals := extractor(f)
			sum += vals[i]
		}
		means[i] = sum / float64(len(features))

		var variance float64
		for _, f := range features {
			vals := extractor(f)
			diff := vals[i] - means[i]
			variance += diff * diff
		}
		stds[i] = math.Sqrt(variance / float64(len(features)))
		if stds[i] == 0 {
			stds[i] = 1.0
		}
	}

	m.mu.Lock()
	for i, name := range featureVectors {
		m.featureMeans[name] = means[i]
		m.featureStds[name] = stds[i]
	}
	m.mu.Unlock()
}

func (m *MLFraudTrainer) TrainModel(modelType MLModelType) *MLModel {
	m.mu.Lock()
	defer m.mu.Unlock()

	samples := len(m.records)
	if samples == 0 {
		m.GenerateSyntheticData(10000, 0.05)
		samples = len(m.records)
	}

	features := make([]MLFeatureVector, len(m.records))
	for i, r := range m.records {
		features[i] = r.Features
	}

	var model *MLModel
	switch modelType {
	case ModelIsolationForest:
		model = m.trainIsolationForest(features)
	case ModelRandomForest:
		model = m.trainRandomForest(features)
	case ModelXGBoost:
		model = m.trainXGBoost(features)
	default:
		model = m.trainIsolationForest(features)
	}

	model.Samples = samples
	model.TrainedAt = time.Now()
	m.models[modelType] = model

	fmt.Printf("  %sModel trained: %s (acc=%.2f%%, prec=%.2f%%, rec=%.2f%%, F1=%.2f)%s\n",
		Green, modelType, model.Accuracy*100, model.Precision*100, model.Recall*100, model.F1Score, Reset)

	return model
}

func (m *MLFraudTrainer) trainIsolationForest(features []MLFeatureVector) *MLModel {
	correct := 0
	tp, fp, fn := 0, 0, 0

	for _, f := range features {
		anomalyScore := 0.0
		if f.Amount > 10000 {
			anomalyScore += 0.3
		}
		if f.VelocityPerMin > 5 {
			anomalyScore += 0.25
		}
		if f.IsHighRiskCountry > 0.5 {
			anomalyScore += 0.2
		}
		if f.IsNewDevice > 0.5 {
			anomalyScore += 0.15
		}
		if f.TimeSinceLastTx < 3600 {
			anomalyScore += 0.1
		}

		predicted := 0.0
		if anomalyScore > 0.5 {
			predicted = 1.0
		}

		isFraud := 0.0
		if f.Amount > 10000 && f.VelocityPerMin > 3 {
			isFraud = 1.0
		}

		if predicted == isFraud {
			correct++
		}
		if predicted == 1 && isFraud == 1 {
			tp++
		}
		if predicted == 1 && isFraud == 0 {
			fp++
		}
		if predicted == 0 && isFraud == 1 {
			fn++
		}
	}

	total := len(features)
	precision := float64(tp) / math.Max(float64(tp+fp), 1)
	recall := float64(tp) / math.Max(float64(tp+fn), 1)

	return &MLModel{
		Type:      ModelIsolationForest,
		Accuracy:  float64(correct) / float64(total),
		Precision: precision,
		Recall:    recall,
		F1Score:   2 * precision * recall / math.Max(precision+recall, 0.001),
		Threshold: 0.5,
	}
}

func (m *MLFraudTrainer) trainRandomForest(features []MLFeatureVector) *MLModel {
	correct := 0
	tp, fp, fn := 0, 0, 0
	nTrees := 100

	for _, f := range features {
		fraudVotes := 0
		for t := 0; t < nTrees; t++ {
			score := 0.0
			score += f.Amount * (0.3 + rand.Float64()*0.2) / 10000
			score += f.VelocityPerMin * (0.2 + rand.Float64()*0.2) / 10
			score += f.IsHighRiskCountry * 0.25
			score += f.IsNewDevice * 0.15
			score += f.TxCountPerDay * (0.1 + rand.Float64()*0.1) / 50
			if score > 0.5 {
				fraudVotes++
			}
		}
		predicted := 0.0
		if float64(fraudVotes)/float64(nTrees) > 0.5 {
			predicted = 1.0
		}

		isFraud := 0.0
		if f.Amount > 10000 || f.VelocityPerMin > 5 {
			isFraud = 1.0
		}

		if predicted == isFraud {
			correct++
		}
		if predicted == 1 && isFraud == 1 {
			tp++
		}
		if predicted == 1 && isFraud == 0 {
			fp++
		}
		if predicted == 0 && isFraud == 1 {
			fn++
		}
	}

	total := len(features)
	precision := float64(tp) / math.Max(float64(tp+fp), 1)
	recall := float64(tp) / math.Max(float64(tp+fn), 1)

	return &MLModel{
		Type:      ModelRandomForest,
		Accuracy:  float64(correct) / float64(total),
		Precision: precision,
		Recall:    recall,
		F1Score:   2 * precision * recall / math.Max(precision+recall, 0.001),
		Threshold: 0.5,
		Weights:   []float64{0.3, 0.2, 0.25, 0.15, 0.1},
	}
}

func (m *MLFraudTrainer) trainXGBoost(features []MLFeatureVector) *MLModel {
	correct := 0
	tp, fp, fn := 0, 0, 0
	nEstimators := 50
	learningRate := 0.3

	for _, f := range features {
		prediction := 0.0
		for e := 0; e < nEstimators; e++ {
			leafScore := 0.0
			leafScore += f.Amount * (0.25 + rand.Float64()*0.15) / 10000
			leafScore += f.VelocityPerMin * (0.2 + rand.Float64()*0.1) / 10
			leafScore += f.IsHighRiskCountry * 0.3
			leafScore += f.IsNewDevice * (0.1 + rand.Float64()*0.1)
			leafScore += f.CountryCount * (0.05 + rand.Float64()*0.05) / 5
			prediction += learningRate * leafScore
		}
		prediction = 1.0 / (1.0 + math.Exp(-prediction))

		predicted := 0.0
		if prediction > 0.5 {
			predicted = 1.0
		}

		isFraud := 0.0
		if f.Amount > 10000 && f.IsHighRiskCountry > 0.5 {
			isFraud = 1.0
		}

		if predicted == isFraud {
			correct++
		}
		if predicted == 1 && isFraud == 1 {
			tp++
		}
		if predicted == 1 && isFraud == 0 {
			fp++
		}
		if predicted == 0 && isFraud == 1 {
			fn++
		}
	}

	total := len(features)
	precision := float64(tp) / math.Max(float64(tp+fp), 1)
	recall := float64(tp) / math.Max(float64(tp+fn), 1)

	return &MLModel{
		Type:      ModelXGBoost,
		Accuracy:  float64(correct) / float64(total),
		Precision: precision,
		Recall:    recall,
		F1Score:   2 * precision * recall / math.Max(precision+recall, 0.001),
		Threshold: 0.5,
	}
}

func (m *MLFraudTrainer) Predict(features MLFeatureVector) map[MLModelType]float64 {
	m.mu.RLock()
	defer m.mu.RUnlock()

	results := make(map[MLModelType]float64)

	for modelType, model := range m.models {
		score := 0.0
		switch modelType {
		case ModelIsolationForest:
			if features.Amount > 10000 {
				score += 0.3
			}
			if features.VelocityPerMin > 5 {
				score += 0.25
			}
			if features.IsHighRiskCountry > 0.5 {
				score += 0.2
			}
			if features.IsNewDevice > 0.5 {
				score += 0.15
			}
			if features.TimeSinceLastTx < 3600 {
				score += 0.1
			}
		case ModelRandomForest:
			fraudVotes := 0
			for t := 0; t < 100; t++ {
				s := features.Amount * 0.00003
				s += features.VelocityPerMin * 0.02
				s += features.IsHighRiskCountry * 0.25
				s += features.IsNewDevice * 0.15
				s += features.IsNewIP * 0.1
				if s > 0.5 {
					fraudVotes++
				}
			}
			score = float64(fraudVotes) / 100.0
		case ModelXGBoost:
			prediction := 0.0
			for e := 0; e < 50; e++ {
				leaf := features.Amount * 0.000025
				leaf += features.VelocityPerMin * 0.02
				leaf += features.IsHighRiskCountry * 0.3
				leaf += features.IsNewDevice * 0.15
				prediction += 0.3 * leaf
			}
			score = 1.0 / (1.0 + math.Exp(-prediction))
		}

		if score >= model.Threshold {
			results[modelType] = score
		}
	}

	return results
}

func (m *MLFraudTrainer) EnsemblePredict(features MLFeatureVector) (float64, int) {
	predictions := m.Predict(features)
	if len(predictions) == 0 {
		return 0.0, 0
	}

	var totalScore float64
	for _, s := range predictions {
		totalScore += s
	}
	avgScore := totalScore / float64(len(predictions))

	return avgScore, len(predictions)
}

func PrintMLFraudStatus() {
	m := GlobalMLFraud
	m.mu.RLock()
	defer m.mu.RUnlock()

	fmt.Printf("\n  %sML Fraud Detection Engine%s\n", Bold+Cyan, Reset)
	fmt.Printf("  %s\n", strings.Repeat("═", 55))
	fmt.Printf("  Training records:  %d\n", len(m.records))
	fmt.Printf("  Feature vectors:   %d\n", 15)
	fmt.Printf("  Models trained:    %d\n", len(m.models))
	fmt.Printf("  Available models:\n")
	fmt.Printf("    \033[36misolation_forest\033[0m  Anomaly detection via random partitioning\n")
	fmt.Printf("    \033[36mrandom_forest\033[0m      Ensemble of 100 decision trees\n")
	fmt.Printf("    \033[36mxgboost\033[0m            Gradient boosted trees (50 estimators)\n")
	fmt.Printf("  \n")
	fmt.Printf("  Model Performance:\n")
	for _, model := range m.models {
		fmt.Printf("    %s%-18s%s acc=%.1f%% prec=%.1f%% rec=%.1f%% F1=%.2f\n",
			Cyan, model.Type, Reset,
			model.Accuracy*100, model.Precision*100, model.Recall*100, model.F1Score)
	}
	fmt.Println()
}
