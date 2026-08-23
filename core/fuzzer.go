package core

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"math/rand"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type FuzzPosition struct {
	Start int
	End   int
}

type FuzzRequest struct {
	Method    string
	URL       string
	Headers   map[string]string
	Body      string
	Positions []FuzzPosition
}

type FuzzResult struct {
	Payload    string
	URL        string
	StatusCode int
	BodyLength int
	BodyHash   string
	Duration   time.Duration
	Error      string
}

type FuzzOption func(*Fuzzer)

var positionDelim = "§"

func ParsePositions(template string) (string, []FuzzPosition) {
	var positions []FuzzPosition
	var result strings.Builder
	i := 0
	for i < len(template) {
		idx := strings.Index(template[i:], positionDelim)
		if idx == -1 {
			result.WriteString(template[i:])
			break
		}
		result.WriteString(template[i : i+idx])
		start := result.Len()
		i += idx + len(positionDelim)

		endIdx := strings.Index(template[i:], positionDelim)
		if endIdx == -1 {
			result.WriteString(template[i:])
			break
		}
		payload := template[i : i+endIdx]
		result.WriteString(payload)
		end := result.Len()
		positions = append(positions, FuzzPosition{Start: start, End: end})
		i += endIdx + len(positionDelim)
	}
	return result.String(), positions
}

func ApplyPayloads(base string, positions []FuzzPosition, payloads []string) []string {
	if len(positions) == 0 {
		return payloads
	}
	var results []string
	for _, p := range payloads {
		result := base[:positions[0].Start] + p + base[positions[0].End:]
		results = append(results, result)
	}
	return results
}

// Sniper: one payload per position, iterate all positions
func Sniper(base string, positions []FuzzPosition, payloads []string) []struct {
	Payload string
	URL     string
} {
	var results []struct {
		Payload string
		URL     string
	}
	for _, pos := range positions {
		for _, p := range payloads {
			url := base[:pos.Start] + p + base[pos.End:]
			results = append(results, struct {
				Payload string
				URL     string
			}{Payload: p, URL: url})
		}
	}
	return results
}

// BatteringRam: same payload in all positions simultaneously
func BatteringRam(base string, positions []FuzzPosition, payloads []string) []struct {
	Payload string
	URL     string
} {
	var results []struct {
		Payload string
		URL     string
	}
	for _, p := range payloads {
		url := base
		for i := len(positions) - 1; i >= 0; i-- {
			pos := positions[i]
			url = url[:pos.Start] + p + url[pos.End:]
		}
		results = append(results, struct {
			Payload string
			URL     string
		}{Payload: p, URL: url})
	}
	return results
}

type Fuzzer struct {
	maxConcurrent int
	delay         time.Duration
	stopFlag      int32
}

func WithConcurrency(n int) FuzzOption {
	return func(f *Fuzzer) {
		if n > 0 {
			f.maxConcurrent = n
		}
	}
}

func WithDelay(d time.Duration) FuzzOption {
	return func(f *Fuzzer) {
		f.delay = d
	}
}

func NewFuzzer(opts ...FuzzOption) *Fuzzer {
	f := &Fuzzer{
		maxConcurrent: 10,
		delay:         0,
	}
	for _, o := range opts {
		o(f)
	}
	return f
}

func (f *Fuzzer) Stop() {
	atomic.StoreInt32(&f.stopFlag, 1)
}

func (f *Fuzzer) IsStopped() bool {
	return atomic.LoadInt32(&f.stopFlag) == 1
}

func (f *Fuzzer) Fuzz(client *HTTPClient, method, target string, headers map[string]string, body string, payloads []string) []FuzzResult {
	template, positions := ParsePositions(target)
	attackURLs := Sniper(template, positions, payloads)

	var mu sync.Mutex
	var results []FuzzResult
	sem := make(chan struct{}, f.maxConcurrent)
	var wg sync.WaitGroup

	for _, attack := range attackURLs {
		if f.IsStopped() {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(payload, url string) {
			defer wg.Done()
			defer func() { <-sem }()

			if f.delay > 0 {
				time.Sleep(f.delay + time.Duration(rand.Intn(int(f.delay))))
			}

			start := time.Now()
			var statusCode int
			var bodyLen int
			var errStr string

			req, err := http.NewRequest(method, url, nil)
			if err != nil {
				errStr = err.Error()
			} else {
				for k, v := range headers {
					req.Header.Set(k, v)
				}
				resp, bodyBytes, err := client.Do(req)
				if err != nil {
					errStr = err.Error()
				} else {
					statusCode = resp.StatusCode
					bodyLen = len(bodyBytes)
				}
			}

			mu.Lock()
			results = append(results, FuzzResult{
				Payload:    payload,
				URL:        url,
				StatusCode: statusCode,
				BodyLength: bodyLen,
				Duration:   time.Since(start),
				Error:      errStr,
			})
			mu.Unlock()
		}(attack.Payload, attack.URL)
	}
	wg.Wait()

	return results
}

func PayloadNumbers(start, end, step int) []string {
	var p []string
	for i := start; i <= end; i += step {
		p = append(p, fmt.Sprintf("%d", i))
	}
	return p
}

func PayloadFile(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read payload file: %v", err)
	}
	lines := strings.Split(string(data), "\n")
	var result []string
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			result = append(result, line)
		}
	}
	return result, nil
}

var commonSQLiPayloads = []string{
	"' OR '1'='1", "' OR 1=1--", "\" OR \"1\"=\"1",
	"1' AND '1'='1", "1' AND 1=1--", "' UNION SELECT 1--",
	"' UNION SELECT NULL--", "'; DROP TABLE users--",
	"admin'--", "admin' #", "' OR SLEEP(5)--", "1' OR SLEEP(5)--",
}

var commonXSSPayloads = []string{
	"<script>alert(1)</script>",
	"<img src=x onerror=alert(1)>",
	"<svg onload=alert(1)>",
	"javascript:alert(1)",
	"\" onmouseover=alert(1)",
	"' onfocus=alert(1) autofocus",
	"<ScRiPt>alert(1)</sCrIpT>",
}

var commonLFIPayloads = []string{
	"../../../../etc/passwd",
	"....//....//....//etc/passwd",
	"..\\..\\..\\windows\\win.ini",
	"/etc/passwd",
	"../../../etc/shadow",
	"php://filter/convert.base64-encode/resource=index.php",
	"/proc/self/environ",
	"/proc/self/fd/0",
}

// ════════════════════════════════════════════════════════════
// Zero-Day AFL-Style Mutation Fuzzer Engine
// ════════════════════════════════════════════════════════════

type CrashRecord struct {
	Signature string `json:"signature"` // SHA1(URL + status + body_hash)
	Payload   string `json:"payload"`
	URL       string `json:"url"`
	Status    int    `json:"status"`
	BodyHash  string `json:"body_hash"`
	BodyLen   int    `json:"body_len"`
	Error     string `json:"error"`
	Count     int    `json:"count"`
}

type MutationFuzzer struct {
	seedPayloads   []string
	corpus         []string        // interesting payloads that triggered new coverage
	seenCoverage   map[string]bool // body hash + status code → coverage signature
	crashes        map[string]*CrashRecord
	iterations     int
	maxIterations  int
	mutationRate   float64
	maxPayloadSize int
	client         *HTTPClient
	target         string
	params         []string
	mu             sync.Mutex
	stopFlag       int32
	foundCrash     int32
}

func NewMutationFuzzer(client *HTTPClient, target string, params []string) *MutationFuzzer {
	seeds := []string{
		"1", "0", "-1", "null", "true", "false",
		"'", "\"", "`", ";", "|", "&", "$", "%00",
		"<", ">", "(", ")", "{", "}", "[", "]",
		"../../etc/passwd", "/etc/passwd",
		"<script>alert(1)</script>",
		"' OR '1'='1", "1 AND 1=1",
		strings.Repeat("A", 256), strings.Repeat("A", 1024),
		"%n%n%n%n", "%x%x%x%x",
	}
	seeds = append(seeds, commonSQLiPayloads...)
	seeds = append(seeds, commonXSSPayloads...)
	seeds = append(seeds, commonLFIPayloads...)

	return &MutationFuzzer{
		seedPayloads:   seeds,
		corpus:         make([]string, 0),
		seenCoverage:   make(map[string]bool),
		crashes:        make(map[string]*CrashRecord),
		maxIterations:  10000,
		mutationRate:   0.15,
		maxPayloadSize: 4096,
		client:         client,
		target:         target,
		params:         params,
	}
}

func (mf *MutationFuzzer) Stop() {
	atomic.StoreInt32(&mf.stopFlag, 1)
}

func (mf *MutationFuzzer) IsStopped() bool {
	return atomic.LoadInt32(&mf.stopFlag) == 1
}

func (mf *MutationFuzzer) HasFoundCrash() bool {
	return atomic.LoadInt32(&mf.foundCrash) > 0
}

func (mf *MutationFuzzer) Crashes() []*CrashRecord {
	mf.mu.Lock()
	defer mf.mu.Unlock()
	out := make([]*CrashRecord, 0, len(mf.crashes))
	for _, c := range mf.crashes {
		out = append(out, c)
	}
	return out
}

// CoverageSig: unique fingerprint based on response
func coverageSig(status int, bodyHash string) string {
	return fmt.Sprintf("%d|%s", status, bodyHash[:min(8, len(bodyHash))])
}

// isInteresting: returns true if payload triggered new coverage
func (mf *MutationFuzzer) isInteresting(status int, bodyHash string) bool {
	sig := coverageSig(status, bodyHash)
	mf.mu.Lock()
	defer mf.mu.Unlock()
	if !mf.seenCoverage[sig] {
		mf.seenCoverage[sig] = true
		return true
	}
	return false
}

func (mf *MutationFuzzer) recordCrash(payload, url string, status int, bodyHash string, bodyLen int, errStr string) {
	sigBytes := sha1.Sum([]byte(url + fmt.Sprintf("%d", status) + bodyHash))
	sig := hex.EncodeToString(sigBytes[:])

	mf.mu.Lock()
	defer mf.mu.Unlock()

	atomic.StoreInt32(&mf.foundCrash, 1)

	if existing, ok := mf.crashes[sig]; ok {
		existing.Count++
		return
	}
	mf.crashes[sig] = &CrashRecord{
		Signature: sig[:16],
		Payload:   payload[:min(128, len(payload))],
		URL:       url[:min(256, len(url))],
		Status:    status,
		BodyHash:  bodyHash[:min(16, len(bodyHash))],
		BodyLen:   bodyLen,
		Error:     errStr,
		Count:     1,
	}
}

func (mf *MutationFuzzer) sendPayload(payload string, param string) (int, string, int, string) {
	u := mf.target + "?" + param + "=" + payload
	req, err := http.NewRequest("GET", u, nil)
	if err != nil {
		return 0, "", 0, err.Error()
	}
	resp, body, err := mf.client.Do(req)
	if err != nil {
		return 0, "", 0, err.Error()
	}
	resp.Body.Close()
	h := sha1.Sum(body)
	bodyHash := hex.EncodeToString(h[:])
	return resp.StatusCode, bodyHash, len(body), ""
}

func (mf *MutationFuzzer) SeedCorpus() {
	for _, param := range mf.params {
		for _, seed := range mf.seedPayloads {
			if mf.IsStopped() {
				return
			}
			status, bodyHash, bodyLen, errStr := mf.sendPayload(seed, param)
			if errStr != "" {
				mf.recordCrash(seed, mf.target+"?"+param+"="+seed, status, bodyHash, bodyLen, errStr)
				continue
			}
			if mf.isInteresting(status, bodyHash) {
				mf.mu.Lock()
				mf.corpus = append(mf.corpus, seed)
				mf.mu.Unlock()
			}
		}
	}
}

// ─── Mutation Operators (AFL-style) ───────────────────────

func (mf *MutationFuzzer) randByte() byte {
	return byte(rand.Intn(256))
}

func (mf *MutationFuzzer) bitFlip(data []byte) []byte {
	if len(data) == 0 {
		return data
	}
	out := make([]byte, len(data))
	copy(out, data)
	pos := rand.Intn(len(out))
	bit := rand.Intn(8)
	out[pos] ^= 1 << bit
	return out
}

func (mf *MutationFuzzer) byteFlip(data []byte) []byte {
	if len(data) == 0 {
		return data
	}
	out := make([]byte, len(data))
	copy(out, data)
	pos := rand.Intn(len(out))
	out[pos] = mf.randByte()
	return out
}

func (mf *MutationFuzzer) arithmeticInc(data []byte) []byte {
	if len(data) == 0 {
		return data
	}
	out := make([]byte, len(data))
	copy(out, data)
	pos := rand.Intn(len(out))
	out[pos] += byte(rand.Intn(32) + 1)
	return out
}

func (mf *MutationFuzzer) arithmeticDec(data []byte) []byte {
	if len(data) == 0 {
		return data
	}
	out := make([]byte, len(data))
	copy(out, data)
	pos := rand.Intn(len(out))
	out[pos] -= byte(rand.Intn(32) + 1)
	return out
}

func (mf *MutationFuzzer) insertRandomBytes(data []byte) []byte {
	if len(data) >= mf.maxPayloadSize {
		return data
	}
	out := make([]byte, len(data)+1)
	pos := rand.Intn(len(data) + 1)
	copy(out[:pos], data[:pos])
	out[pos] = mf.randByte()
	copy(out[pos+1:], data[pos:])
	return out
}

func (mf *MutationFuzzer) deleteRandomBytes(data []byte) []byte {
	if len(data) <= 1 {
		return data
	}
	pos := rand.Intn(len(data))
	end := min(pos+1+rand.Intn(min(16, len(data)-pos)), len(data))
	out := make([]byte, 0, len(data)-(end-pos))
	out = append(out, data[:pos]...)
	out = append(out, data[end:]...)
	return out
}

func (mf *MutationFuzzer) duplicateBlock(data []byte) []byte {
	if len(data) < 4 || len(data) >= mf.maxPayloadSize {
		return data
	}
	start := rand.Intn(len(data) - 2)
	end := min(start+1+rand.Intn(min(32, len(data)-start)), len(data))
	block := make([]byte, end-start)
	copy(block, data[start:end])
	out := make([]byte, 0, len(data)+len(block))
	out = append(out, data...)
	out = append(out, block...)
	if len(out) > mf.maxPayloadSize {
		return data
	}
	return out
}

func (mf *MutationFuzzer) spliceTwoPayloads(data []byte) []byte {
	if len(mf.corpus) < 2 {
		return data
	}
	c1 := mf.corpus[rand.Intn(len(mf.corpus))]
	if len(c1) < 4 {
		return data
	}
	split := rand.Intn(len(c1))
	head := c1[:split]
	tail := ""
	if split < len(data) {
		tail = string(data[split:min(len(data), split+rand.Intn(64))])
	}
	mut := []byte(head + tail)
	if len(mut) > mf.maxPayloadSize {
		mut = mut[:mf.maxPayloadSize]
	}
	return mut
}

func (mf *MutationFuzzer) havoc(data []byte) []byte {
	out := make([]byte, len(data))
	copy(out, data)
	ops := rand.Intn(8) + 1
	for i := 0; i < ops; i++ {
		switch rand.Intn(7) {
		case 0:
			out = mf.bitFlip(out)
		case 1:
			out = mf.byteFlip(out)
		case 2:
			out = mf.arithmeticInc(out)
		case 3:
			out = mf.arithmeticDec(out)
		case 4:
			out = mf.insertRandomBytes(out)
		case 5:
			out = mf.deleteRandomBytes(out)
		case 6:
			out = mf.duplicateBlock(out)
		}
	}
	return out
}

func (mf *MutationFuzzer) mutate(data []byte) []byte {
	if rand.Float64() > mf.mutationRate {
		return data
	}
	switch rand.Intn(8) {
	case 0:
		return mf.bitFlip(data)
	case 1:
		return mf.byteFlip(data)
	case 2:
		return mf.arithmeticInc(data)
	case 3:
		return mf.arithmeticDec(data)
	case 4:
		return mf.insertRandomBytes(data)
	case 5:
		return mf.deleteRandomBytes(data)
	case 6:
		return mf.havoc(data)
	case 7:
		return mf.spliceTwoPayloads(data)
	}
	return data
}

func (mf *MutationFuzzer) FuzzLoop() []*CrashRecord {
	mf.SeedCorpus()

	if len(mf.corpus) == 0 {
		mf.corpus = append(mf.corpus, mf.seedPayloads...)
	}

	for mf.iterations = 0; mf.iterations < mf.maxIterations; mf.iterations++ {
		if mf.IsStopped() {
			break
		}

		base := mf.corpus[rand.Intn(len(mf.corpus))]
		mutated := mf.mutate([]byte(base))
		payload := string(mutated)

		param := mf.params[rand.Intn(len(mf.params))]

		status, bodyHash, bodyLen, errStr := mf.sendPayload(payload, param)

		if errStr != "" || status >= 500 || status == 0 {
			mf.recordCrash(payload, mf.target+"?"+param+"="+payload, status, bodyHash, bodyLen, errStr)
		}

		if mf.isInteresting(status, bodyHash) {
			mf.mu.Lock()
			mf.corpus = append(mf.corpus, payload)
			mf.mu.Unlock()
		}

		// adaptive mutation rate
		if len(mf.crashes) > 0 && mf.iterations%100 == 0 {
			mf.mutationRate = 0.05 // more conservative when finding crashes
		} else if mf.iterations%100 == 0 && len(mf.corpus) > len(mf.seedPayloads)*2 {
			mf.mutationRate = 0.25 // more aggressive when exploring
		}
	}

	return mf.Crashes()
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
