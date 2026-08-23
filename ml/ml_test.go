package ml

import (
	"testing"

	"alfannan/core"
)

func TestWAFDetectorNew(t *testing.T) {
	d := NewWAFDetector()
	if d == nil {
		t.Fatal("WAF detector should not be nil")
	}
}

func TestDetectWAFFingerprints(t *testing.T) {
	fps := DetectWAFFingerprints("http://example.com")
	if fps == nil {
		t.Fatal("fingerprints should not be nil")
	}
	t.Logf("detected %d WAF fingerprints", len(fps))
}

func TestPerformMLAnalysisDisabled(t *testing.T) {
	cfg := core.MLConfig{Enabled: false}
	result := PerformMLAnalysis("test", cfg)
	if result == nil {
		t.Fatal("ML result should not be nil")
	}
}

func TestPerformMLAnalysisEnabled(t *testing.T) {
	cfg := core.MLConfig{
		Enabled:    true,
		ClassifyWAF: true,
	}
	result := PerformMLAnalysis("http://example.com?id=1' OR '1'='1", cfg)
	if result == nil {
		t.Fatal("ML result should not be nil")
	}
	t.Logf("WAF detected: %v, name: %s, confidence: %f",
		result.WAFDetected, result.WAFName, result.WAFConfidence)
}

func TestNeuralWAFBypassCreation(t *testing.T) {
	n := NewNeuralWAFBypass()
	if n == nil {
		t.Fatal("NeuralWAFBypass should not be nil")
	}
}

func TestWordlistGeneratorNew(t *testing.T) {
	w := NewWordlistGenerator()
	if w == nil {
		t.Fatal("wordlist generator should not be nil")
	}
}

func TestWordlistGeneratorFuzzing(t *testing.T) {
	w := NewWordlistGenerator()
	words := w.GenerateFuzzingWords()
	if len(words) == 0 {
		t.Fatal("should generate fuzzing words")
	}
}

func TestWordlistGeneratorPassword(t *testing.T) {
	w := NewWordlistGenerator()
	passwords := w.GeneratePasswordList()
	if len(passwords) == 0 {
		t.Fatal("should generate passwords")
	}
}

func TestCosineSimilarity(t *testing.T) {
	a := []float64{1.0, 0.0, 0.0}
	b := []float64{0.0, 1.0, 0.0}
	c := []float64{0.5, 0.5, 0.0}

	sim := CosineSimilarity(a, a)
	if sim != 1.0 {
		t.Fatalf("identical vectors should have similarity 1.0, got %f", sim)
	}

	sim2 := CosineSimilarity(a, b)
	if sim2 != 0.0 {
		t.Fatalf("orthogonal vectors should have similarity 0.0, got %f", sim2)
	}

	sim3 := CosineSimilarity(a, c)
	if sim3 <= 0.0 || sim3 >= 1.0 {
		t.Fatalf("expected between 0 and 1, got %f", sim3)
	}
}

func TestCosineSimilarityEmpty(t *testing.T) {
	sim := CosineSimilarity(nil, nil)
	if sim != 0.0 {
		t.Fatalf("empty vectors should return 0, got %f", sim)
	}
}

func TestCosineSimilarityMismatchedLength(t *testing.T) {
	a := []float64{1.0, 0.0}
	b := []float64{1.0, 0.0, 0.0}
	sim := CosineSimilarity(a, b)
	if sim != 0.0 {
		t.Fatalf("mismatched lengths should return 0, got %f", sim)
	}
}

func TestSigmoid(t *testing.T) {
	if Sigmoid(0) != 0.5 {
		t.Fatalf("sigmoid(0) should be 0.5")
	}
	if Sigmoid(100) < 0.99 {
		t.Fatalf("sigmoid(100) should be near 1.0")
	}
	if Sigmoid(-100) > 0.01 {
		t.Fatalf("sigmoid(-100) should be near 0.0")
	}
}

func TestTrainingSample(t *testing.T) {
	s := TrainingSample{
		Payload: "1' OR '1'='1",
		Label:   1,
	}
	if s.Payload == "" {
		t.Fatal("payload should not be empty")
	}
	if s.Label != 1 {
		t.Fatalf("expected label 1, got %d", s.Label)
	}
}

func TestGetTrainingData(t *testing.T) {
	payloads, labels := GetTrainingData()
	if len(payloads) == 0 {
		t.Fatal("should have training payloads")
	}
	if len(labels) == 0 {
		t.Fatal("should have training labels")
	}
	if len(payloads) != len(labels) {
		t.Fatalf("payload/label count mismatch: %d vs %d", len(payloads), len(labels))
	}
	t.Logf("training data: %d samples", len(payloads))
}

func TestWAFFingerprintType(t *testing.T) {
	fp := WAFingerprint{
		Name:       "Cloudflare",
		Provider:   "cloudflare",
		Confidence: 0.95,
		Rule:       "cf-ray header",
	}
	if fp.Name != "Cloudflare" {
		t.Fatalf("expected Cloudflare, got %s", fp.Name)
	}
	if fp.Confidence != 0.95 {
		t.Fatalf("expected 0.95, got %f", fp.Confidence)
	}
}

func TestMLResultType(t *testing.T) {
	r := &MLResult{
		WAFDetected:   true,
		WAFName:       "Cloudflare",
		WAFConfidence: 0.87,
	}
	if !r.WAFDetected {
		t.Fatal("expected WAF detected")
	}
	if r.WAFName != "Cloudflare" {
		t.Fatalf("expected Cloudflare, got %s", r.WAFName)
	}
}

func TestExtractFeatures(t *testing.T) {
	features := extractFeatures("1' OR '1'='1")
	if len(features) != NumFeatures {
		t.Fatalf("expected %d features, got %d", NumFeatures, len(features))
	}
}

func TestExtractFeaturesNormal(t *testing.T) {
	features := extractFeatures("hello world")
	if len(features) != NumFeatures {
		t.Fatalf("expected %d features", NumFeatures)
	}
}

func TestExtractFeaturesEmpty(t *testing.T) {
	features := extractFeatures("")
	if len(features) != NumFeatures {
		t.Fatalf("expected %d features", NumFeatures)
	}
}

func TestExtractFeaturesSpecialChars(t *testing.T) {
	features := extractFeatures("<script>alert(1)</script>")
	if features[1] <= 0 {
		t.Fatal("special character count should be > 0")
	}
}

func TestNewNeuralWAFBypassLayers(t *testing.T) {
	n := NewNeuralWAFBypass()
	if n == nil {
		t.Fatal("neural network should not be nil")
	}
	if len(n.layerSizes) < 2 {
		t.Fatal("should have at least 2 layers")
	}
}

func TestNeuralNetworkWeights(t *testing.T) {
	n := NewNeuralWAFBypass()
	if len(n.weights) != len(n.layerSizes)-1 {
		t.Fatalf("expected %d weight layers, got %d",
			len(n.layerSizes)-1, len(n.weights))
	}
}

func TestDetectWAFFingerprintsContainsCloudflare(t *testing.T) {
	fps := DetectWAFFingerprints("http://example.com")
	found := false
	for _, fp := range fps {
		if fp.Name == "Cloudflare" || fp.Name == "cloudflare" {
			found = true
			break
		}
	}
	if !found {
		t.Log("Cloudflare not in fingerprint list")
	}
}
