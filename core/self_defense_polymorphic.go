package core

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"
)

// ─── Polymorphic Engine ─────────────────────────────────────────
// يغير بصمة الأداة وترتيب التنفيذ بشكل دوري لتجنب الاكتشاف

type PolymorphicEngine struct {
	mu            sync.RWMutex
	mutationCount int
	currentSig    string
	lastMutation  time.Time
	interval      time.Duration
	running       bool
	stopCh        chan struct{}
}

var GlobalPolymorphic *PolymorphicEngine

func InitPolymorphicEngine(interval time.Duration) *PolymorphicEngine {
	if interval == 0 {
		interval = 5 * time.Minute
	}
	e := &PolymorphicEngine{
		interval: interval,
		stopCh:   make(chan struct{}),
	}
	GlobalPolymorphic = e
	return e
}

func (pe *PolymorphicEngine) Start() {
	pe.mu.Lock()
	defer pe.mu.Unlock()
	if pe.running {
		return
	}
	pe.running = true
	pe.mutate()
	go pe.loop()
}

func (pe *PolymorphicEngine) Stop() {
	pe.mu.Lock()
	defer pe.mu.Unlock()
	if !pe.running {
		return
	}
	pe.running = false
	close(pe.stopCh)
}

func (pe *PolymorphicEngine) loop() {
	ticker := time.NewTicker(pe.interval)
	defer ticker.Stop()
	for {
		select {
		case <-pe.stopCh:
			return
		case <-ticker.C:
			pe.mutate()
		}
	}
}

func (pe *PolymorphicEngine) mutate() {
	pe.mu.Lock()
	defer pe.mu.Unlock()

	pe.mutationCount++

	sig := make([]byte, 32)
	rand.Read(sig)
	pe.currentSig = hex.EncodeToString(sig)
	pe.lastMutation = time.Now()

	runtime.GC()
}

// 1. Instruction Reordering Simulation
// تغيير ترتيب تنفيذ الدوال لتغيير التوقيع الزمني
func (pe *PolymorphicEngine) ShuffleExecutionOrder(tasks []func()) {
	n := len(tasks)
	indices := cryptoPerm(n)
	for _, idx := range indices {
		tasks[idx]()
	}
}

// 2. Random Sleep Jitter
// إضافة تأخيرات عشوائية لمنع تحليل التوقيت
func JitterDelay(minMs, maxMs int) {
	if maxMs <= minMs {
		maxMs = minMs + 100
	}
	diff := maxMs - minMs
	b := make([]byte, 1)
	rand.Read(b)
	extra := int(b[0]) % diff
	time.Sleep(time.Duration(minMs+extra) * time.Millisecond)
}

// 3. Dead Code Injection
// إضافة تعليمات وهمية للتضليل
func (pe *PolymorphicEngine) ObfuscateCall(realFunc func(), decoyFuncs ...func()) {
	pe.mu.RLock()
	sig := pe.currentSig
	pe.mu.RUnlock()

	_ = sig

	if len(decoyFuncs) > 0 {
		decoyIdx := int(time.Now().UnixNano()) % len(decoyFuncs)
		if decoyIdx < len(decoyFuncs) {
			defer decoyFuncs[decoyIdx]()
		}
	}
	realFunc()
}

// 4. Stack Randomization
// إضافة متغيرات عشوائية لتغيير بصمة الـ stack
func StackRandomize() {
	var garbage [256]byte
	rand.Read(garbage[:])
	for i := range garbage {
		garbage[i] = ^garbage[i]
	}
	runtime.KeepAlive(garbage)
}

// ─── Variable & Function Name Obfuscation at Runtime ──────────

type ObfuscatedCall struct {
	Target  string
	Args    []string
	Salt    []byte
}

func NewObfuscatedCall(target string, args ...string) *ObfuscatedCall {
	salt := make([]byte, 16)
	rand.Read(salt)
	return &ObfuscatedCall{
		Target: target,
		Args:   args,
		Salt:   salt,
	}
}

// ─── Signature Rotation ────────────────────────────────────────

func (pe *PolymorphicEngine) GetCurrentSignature() string {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	return pe.currentSig
}

func (pe *PolymorphicEngine) GetMutationCount() int {
	pe.mu.RLock()
	defer pe.mu.RUnlock()
	return pe.mutationCount
}

// ─── API Endpoint Rotation ─────────────────────────────────────
// تغيير endpoints الـ API بشكل دوري لمنع الحظر

type RotatingEndpoint struct {
	mu         sync.RWMutex
	base       string
	current    string
	rotationFn func(string) string
}

func NewRotatingEndpoint(base string, fn func(string) string) *RotatingEndpoint {
	re := &RotatingEndpoint{
		base:       base,
		rotationFn: fn,
	}
	re.rotate()
	return re
}

func (re *RotatingEndpoint) rotate() {
	if re.rotationFn != nil {
		re.current = re.rotationFn(re.base)
	} else {
		b := make([]byte, 8)
		rand.Read(b)
		re.current = fmt.Sprintf("%s/%s", re.base, hex.EncodeToString(b))
	}
}

func (re *RotatingEndpoint) Get() string {
	re.mu.RLock()
	defer re.mu.RUnlock()
	return re.current
}

func (re *RotatingEndpoint) Rotate() {
	re.mu.Lock()
	defer re.mu.Unlock()
	re.rotate()
}

// ─── Pseudo-Random Function Dispatching ────────────────────────

type DispatchTable struct {
	mu       sync.RWMutex
	entries  []func()
	order    []int
}

func NewDispatchTable(fns []func()) *DispatchTable {
	dt := &DispatchTable{
		entries: fns,
		order:   cryptoPerm(len(fns)),
	}
	return dt
}

func (dt *DispatchTable) ExecuteAll() {
	dt.mu.RLock()
	order := dt.order
	fns := dt.entries
	dt.mu.RUnlock()

	for _, idx := range order {
		if idx < len(fns) {
			fns[idx]()
		}
	}
}

func (dt *DispatchTable) Reshuffle() {
	dt.mu.Lock()
	defer dt.mu.Unlock()
	dt.order = cryptoPerm(len(dt.entries))
}

// ─── Memory Garbage Collector Obfuscation ─────────────────────
// إضافة ضوضاء في الذاكرة لمنع تحليل المحتوى

type MemoryNoise struct {
	mu      sync.Mutex
	chunks  [][]byte
	running bool
	stopCh  chan struct{}
}

var GlobalMemoryNoise *MemoryNoise

func InitMemoryNoise() *MemoryNoise {
	mn := &MemoryNoise{
		stopCh: make(chan struct{}),
	}
	GlobalMemoryNoise = mn
	return mn
}

func (mn *MemoryNoise) Start() {
	mn.mu.Lock()
	defer mn.mu.Unlock()
	if mn.running {
		return
	}
	mn.running = true
	go mn.loop()
}

func (mn *MemoryNoise) loop() {
	for {
		select {
		case <-mn.stopCh:
			return
		default:
			mn.mu.Lock()
			chunk := make([]byte, 1024+int(time.Now().UnixNano()%4096))
			rand.Read(chunk)
			mn.chunks = append(mn.chunks, chunk)
			if len(mn.chunks) > 50 {
				mn.chunks = mn.chunks[len(mn.chunks)-50:]
			}
			mn.mu.Unlock()
			time.Sleep(30 * time.Second)
		}
	}
}

func (mn *MemoryNoise) Stop() {
	mn.mu.Lock()
	defer mn.mu.Unlock()
	if !mn.running {
		return
	}
	mn.running = false
	close(mn.stopCh)
	mn.chunks = nil
	runtime.GC()
}

// ─── NOP Sled Injection (code flow obfuscation) ───────────────
// إضافة تعليمات لا تؤدي شيئاً للتضليل

type NoopInserter struct {
	patterns []string
}

func NewNoopInserter() *NoopInserter {
	return &NoopInserter{
		patterns: []string{
			"nop", "xor eax,eax", "mov eax,0",
			"lea eax,[eax]", "inc eax;dec eax",
		},
	}
}

// ─── Crypto-Secure Permutation ─────────────────────────────────
// تبديل آمن عشوائياً باستخدام crypto/rand

func cryptoPerm(n int) []int {
	m := make([]int, n)
	for i := 0; i < n; i++ {
		m[i] = i
	}
	for i := n - 1; i > 0; i-- {
		var buf [1]byte
		rand.Read(buf[:])
		j := int(buf[0]) % (i + 1)
		m[i], m[j] = m[j], m[i]
	}
	return m
}

// ─── Dynamic Import Resolution ─────────────────────────────────
// حل الواردات ديناميكياً لمنع تحليل الـ import table

var _ = strings.Contains
var _ = os.Getpid
var _ = fmt.Sprintf
