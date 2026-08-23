package ml

import (
	"encoding/json"
	"fmt"
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"unicode"
)

type NeuralWAFBypass struct {
	weights      [][]float64
	biases       [][]float64
	layerSizes   []int
	learningRate float64
	vocab        map[string]int
	numLayers    int
}

type savedWeights struct {
	LayerSizes   []int       `json:"layer_sizes"`
	Weights      []float64   `json:"weights"`
	Biases       []float64   `json:"biases"`
	LearningRate float64     `json:"learning_rate"`
}

func NewNeuralWAFBypass() *NeuralWAFBypass {
	layerSizes := []int{50, 128, 64, 5}
	nw := &NeuralWAFBypass{
		layerSizes:   layerSizes,
		learningRate: 0.01,
		numLayers:    len(layerSizes),
		vocab:        make(map[string]int),
	}

	nw.weights = make([][]float64, nw.numLayers-1)
	nw.biases = make([][]float64, nw.numLayers-1)

	for l := 0; l < nw.numLayers-1; l++ {
		inputSize := nw.layerSizes[l]
		outputSize := nw.layerSizes[l+1]
		nw.weights[l] = make([]float64, inputSize*outputSize)
		nw.biases[l] = make([]float64, outputSize)

		limit := math.Sqrt(6.0 / float64(inputSize+outputSize))
		for i := 0; i < inputSize*outputSize; i++ {
			nw.weights[l][i] = (rand.Float64()*2 - 1) * limit
		}
		for i := 0; i < outputSize; i++ {
			nw.biases[l][i] = 0.0
		}
	}

	return nw
}

func tanh(x float64) float64 {
	return math.Tanh(x)
}

func tanhDerivative(x float64) float64 {
	t := math.Tanh(x)
	return 1.0 - t*t
}

func sigmoid(x float64) float64 {
	return 1.0 / (1.0 + math.Exp(-x))
}

func sigmoidDerivative(x float64) float64 {
	s := sigmoid(x)
	return s * (1.0 - s)
}

func (nw *NeuralWAFBypass) forward(input []float64) []float64 {
	current := make([]float64, len(input))
	copy(current, input)

	for l := 0; l < nw.numLayers-1; l++ {
		next := make([]float64, nw.layerSizes[l+1])
		inputSize := nw.layerSizes[l]
		outputSize := nw.layerSizes[l+1]

		for j := 0; j < outputSize; j++ {
			var sum float64
			for i := 0; i < inputSize; i++ {
				sum += current[i] * nw.weights[l][j*inputSize+i]
			}
			sum += nw.biases[l][j]

			if l == nw.numLayers-2 {
				next[j] = sigmoid(sum)
			} else {
				next[j] = tanh(sum)
			}
		}
		current = next
	}

	return current
}

func (nw *NeuralWAFBypass) Train(payloads []string, labels []int, epochs int) {
	if len(payloads) == 0 || len(labels) == 0 {
		return
	}

	n := len(labels)
	for epoch := 0; epoch < epochs; epoch++ {
		totalLoss := 0.0

		for idx := 0; idx < n; idx++ {
			input := extractFeatures(payloads[idx])
			target := make([]float64, 5)
			if labels[idx] >= 0 && labels[idx] < 5 {
				target[labels[idx]] = 1.0
			}

			activations := make([][]float64, nw.numLayers)
			activations[0] = input
			zValues := make([][]float64, nw.numLayers-1)

			current := input
			for l := 0; l < nw.numLayers-1; l++ {
				inputSize := nw.layerSizes[l]
				outputSize := nw.layerSizes[l+1]
				z := make([]float64, outputSize)
				next := make([]float64, outputSize)

				for j := 0; j < outputSize; j++ {
					var sum float64
					for i := 0; i < inputSize; i++ {
						sum += current[i] * nw.weights[l][j*inputSize+i]
					}
					sum += nw.biases[l][j]
					z[j] = sum

					if l == nw.numLayers-2 {
						next[j] = sigmoid(sum)
					} else {
						next[j] = tanh(sum)
					}
				}
				zValues[l] = z
				activations[l+1] = next
				current = next
			}

			output := activations[nw.numLayers-1]

			for j := 0; j < len(output); j++ {
				diff := output[j] - target[j]
				totalLoss += diff * diff
			}

			deltas := make([][]float64, nw.numLayers-1)

			lastDelta := make([]float64, nw.layerSizes[nw.numLayers-1])
			for j := 0; j < nw.layerSizes[nw.numLayers-1]; j++ {
				outputVal := activations[nw.numLayers-1][j]
				lastDelta[j] = (outputVal - target[j]) * sigmoidDerivative(zValues[nw.numLayers-2][j])
			}
			deltas[nw.numLayers-2] = lastDelta

			for l := nw.numLayers - 3; l >= 0; l-- {
				delta := make([]float64, nw.layerSizes[l+1])
				nextLayerSize := nw.layerSizes[l+2]
				for j := 0; j < nw.layerSizes[l+1]; j++ {
					var error float64
					for k := 0; k < nextLayerSize; k++ {
						error += deltas[l+1][k] * nw.weights[l+1][k*nw.layerSizes[l+1]+j]
					}
					delta[j] = error * tanhDerivative(zValues[l][j])
				}
				deltas[l] = delta
			}

			for l := 0; l < nw.numLayers-1; l++ {
				inputSize := nw.layerSizes[l]
				outputSize := nw.layerSizes[l+1]
				for j := 0; j < outputSize; j++ {
					for i := 0; i < inputSize; i++ {
						nw.weights[l][j*inputSize+i] -= nw.learningRate * deltas[l][j] * activations[l][i]
					}
					nw.biases[l][j] -= nw.learningRate * deltas[l][j]
				}
			}
		}

		if epoch%10 == 0 {
			avgLoss := totalLoss / float64(n)
			_ = avgLoss
		}
	}
}

func (nw *NeuralWAFBypass) Predict(payload string) (int, float64) {
	input := extractFeatures(payload)
	output := nw.forward(input)

	bestClass := 0
	bestConf := output[0]
	for i := 1; i < len(output); i++ {
		if output[i] > bestConf {
			bestConf = output[i]
			bestClass = i
		}
	}

	return bestClass, bestConf
}

func (nw *NeuralWAFBypass) GenerateBypass(originalPayload string) string {
	class, conf := nw.Predict(originalPayload)
	_ = conf

	methods := make([]func(string) string, 0)

	switch class {
	case 0:
		return originalPayload
	case 1:
		methods = []func(string) string{
			urlEncodeBypass,
			doubleURLEncodeBypass,
			unicodeBypass,
			caseVariationBypass,
			commentInjectionBypass,
		}
	case 2:
		methods = []func(string) string{
			commentInjectionBypass,
			newlineBypass,
			tabInjectionBypass,
			caseVariationBypass,
			paramPollutionBypass,
		}
	case 3:
		methods = []func(string) string{
			hexEncodeBypass,
			unicodeBypass,
			chunkedBypass,
			nullByteBypass,
			caseVariationBypass,
		}
	case 4:
		methods = []func(string) string{
			caseVariationBypass,
			paramPollutionBypass,
			commentInjectionBypass,
			bufferOverflowBypass,
			chunkedBypass,
		}
	}

	if len(methods) == 0 {
		return originalPayload
	}

	method := methods[rand.Intn(len(methods))]
	return method(originalPayload)
}

func urlEncodeBypass(p string) string {
	var r []string
	for _, c := range p {
		if rand.Float64() < 0.3 {
			r = append(r, fmt.Sprintf("%%%02X", c))
		} else {
			r = append(r, string(c))
		}
	}
	return strings.Join(r, "")
}

func doubleURLEncodeBypass(p string) string {
	var r []string
	for _, c := range p {
		if rand.Float64() < 0.25 {
			r = append(r, fmt.Sprintf("%%25%02X", c))
		} else {
			r = append(r, string(c))
		}
	}
	return strings.Join(r, "")
}

func unicodeBypass(p string) string {
	var r []string
	for _, c := range p {
		if rand.Float64() < 0.2 {
			r = append(r, fmt.Sprintf("%%u%04X", c))
		} else {
			r = append(r, string(c))
		}
	}
	return strings.Join(r, "")
}

func hexEncodeBypass(p string) string {
	var r []string
	for _, c := range p {
		if rand.Float64() < 0.2 {
			r = append(r, fmt.Sprintf("\\x%02x", c))
		} else {
			r = append(r, string(c))
		}
	}
	return strings.Join(r, "")
}

func caseVariationBypass(p string) string {
	var r []rune
	for _, c := range p {
		if unicode.IsLetter(c) {
			if rand.Float64() < 0.5 {
				r = append(r, unicode.ToUpper(c))
			} else {
				r = append(r, unicode.ToLower(c))
			}
		} else {
			r = append(r, c)
		}
	}
	return string(r)
}

func commentInjectionBypass(p string) string {
	return strings.ReplaceAll(p, " ", "/**/")
}

func newlineBypass(p string) string {
	return strings.ReplaceAll(p, " ", "%0a")
}

func tabInjectionBypass(p string) string {
	return strings.ReplaceAll(p, " ", "%09")
}

func paramPollutionBypass(p string) string {
	return p + "&" + p
}

func nullByteBypass(p string) string {
	return strings.ReplaceAll(p, " ", "%00")
}

func bufferOverflowBypass(p string) string {
	junk := ""
	for i := 0; i < 8192; i++ {
		junk += "A"
	}
	return junk + p
}

func chunkedBypass(p string) string {
	var r []string
	for _, c := range p {
		r = append(r, fmt.Sprintf("%%%02x%%00", c))
	}
	return strings.Join(r, "")
}

func (nw *NeuralWAFBypass) SaveWeights(path string) error {
	data := savedWeights{
		LayerSizes:   nw.layerSizes,
		LearningRate: nw.learningRate,
	}

	totalWeights := 0
	totalBiases := 0
	for l := 0; l < nw.numLayers-1; l++ {
		totalWeights += len(nw.weights[l])
		totalBiases += len(nw.biases[l])
	}

	flatWeights := make([]float64, 0, totalWeights)
	flatBiases := make([]float64, 0, totalBiases)
	for l := 0; l < nw.numLayers-1; l++ {
		flatWeights = append(flatWeights, nw.weights[l]...)
		flatBiases = append(flatBiases, nw.biases[l]...)
	}
	data.Weights = flatWeights
	data.Biases = flatBiases

	fullPath := path
	if path == "" {
		fullPath = "waf_weights.json"
	}
	dir := filepath.Dir(fullPath)
	if dir != "." {
		os.MkdirAll(dir, 0755)
	}

	f, err := os.Create(fullPath)
	if err != nil {
		return err
	}
	defer f.Close()

	encoder := json.NewEncoder(f)
	encoder.SetIndent("", "  ")
	return encoder.Encode(data)
}

func (nw *NeuralWAFBypass) LoadWeights(path string) error {
	fullPath := path
	if path == "" {
		fullPath = "waf_weights.json"
	}

	f, err := os.Open(fullPath)
	if err != nil {
		return err
	}
	defer f.Close()

	var data savedWeights
	if err := json.NewDecoder(f).Decode(&data); err != nil {
		return err
	}

	nw.layerSizes = data.LayerSizes
	nw.learningRate = data.LearningRate
	nw.numLayers = len(data.LayerSizes)
	nw.weights = make([][]float64, nw.numLayers-1)
	nw.biases = make([][]float64, nw.numLayers-1)

	offsetW := 0
	offsetB := 0
	for l := 0; l < nw.numLayers-1; l++ {
		inputSize := nw.layerSizes[l]
		outputSize := nw.layerSizes[l+1]
		wCount := inputSize * outputSize
		bCount := outputSize

		nw.weights[l] = make([]float64, wCount)
		nw.biases[l] = make([]float64, bCount)
		copy(nw.weights[l], data.Weights[offsetW:offsetW+wCount])
		copy(nw.biases[l], data.Biases[offsetB:offsetB+bCount])
		offsetW += wCount
		offsetB += bCount
	}

	return nil
}

func (nw *NeuralWAFBypass) WAFNameForClass(class int) string {
	names := map[int]string{
		0: "No WAF",
		1: "Cloudflare",
		2: "ModSecurity",
		3: "AWS WAF",
		4: "F5 BigIP",
	}
	if name, ok := names[class]; ok {
		return name
	}
	return "Unknown"
}
