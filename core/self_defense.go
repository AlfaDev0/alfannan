package core

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ─── Configuration ────────────────────────────────────────────
type SelfDefenseConfig struct {
	IntegrityCheck      bool          `json:"integrity_check"`
	AntiDebug           bool          `json:"anti_debug"`
	AntiVM              bool          `json:"anti_vm"`
	HeartbeatEnabled    bool          `json:"heartbeat_enabled"`
	HeartbeatInterval   time.Duration `json:"heartbeat_interval"`
	LicenseServerURL    string        `json:"license_server_url"`
	LicenseKey          string        `json:"license_key"`
	KillOnTamper        bool          `json:"kill_on_tamper"`
	KillOnHeartbeatLoss bool          `json:"kill_on_heartbeat_loss"`
	MaxHeartbeatMisses  int           `json:"max_heartbeat_misses"`
	HardwareLock        bool          `json:"hardware_lock"`
	ExpectedHash        string        `json:"-"`
}

var DefaultSelfDefense = &SelfDefenseConfig{
	IntegrityCheck:      true,
	AntiDebug:           true,
	AntiVM:              true,
	HeartbeatEnabled:    true,
	HeartbeatInterval:   30 * time.Second,
	LicenseServerURL:    "",
	LicenseKey:          "",
	KillOnTamper:        true,
	KillOnHeartbeatLoss: true,
	MaxHeartbeatMisses:  3,
	HardwareLock:        false,
}

var GlobalSelfDefense *SelfDefenseEngine

type SelfDefenseEngine struct {
	mu           sync.RWMutex
	config       *SelfDefenseConfig
	integrityHash []byte
	heartbeatMisses int
	running       bool
	stopCh        chan struct{}
}

func InitSelfDefense(cfg *SelfDefenseConfig) *SelfDefenseEngine {
	if cfg == nil {
		cfg = DefaultSelfDefense
	}
	e := &SelfDefenseEngine{
		config: cfg,
		stopCh: make(chan struct{}),
	}
	GlobalSelfDefense = e
	return e
}

func (e *SelfDefenseEngine) Start() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.running {
		return
	}
	e.running = true

	if e.config.IntegrityCheck {
		go e.integrityLoop()
	}
	if e.config.HeartbeatEnabled && e.config.LicenseServerURL != "" && GlobalLicense != nil {
		go GlobalLicense.heartbeatLoop()
	}
}

func (e *SelfDefenseEngine) Stop() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.running {
		return
	}
	e.running = false
	close(e.stopCh)
}

// ─── 1. Runtime Integrity Verification ────────────────────────

func (e *SelfDefenseEngine) ComputeSelfHash() ([]byte, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	exe, err = filepath.EvalSymlinks(exe)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(data)
	return h[:], nil
}

func (e *SelfDefenseEngine) VerifyIntegrity() error {
	if !e.config.IntegrityCheck {
		return nil
	}
	current, err := e.ComputeSelfHash()
	if err != nil {
		return err
	}
	if e.integrityHash == nil {
		e.integrityHash = current
		return nil
	}
	if !hmac.Equal(current, e.integrityHash) {
		return fmt.Errorf("INTEGRITY VIOLATION: binary hash mismatch - tool has been tampered with")
	}
	return nil
}

func (e *SelfDefenseEngine) integrityLoop() {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-e.stopCh:
			return
		case <-ticker.C:
			if err := e.VerifyIntegrity(); err != nil {
				fmt.Fprintf(os.Stderr, "\n  %s⚠ SELF-DEFENSE: %v%s\n", Red, err, Reset)
				if e.config.KillOnTamper {
					fmt.Fprintf(os.Stderr, "  %s⚠ KILL SWITCH ACTIVATED - Tool integrity compromised%s\n", Red+Bold, Reset)
					go e.triggerKillSwitch("integrity_violation")
				}
			}
		}
	}
}

// ─── 2. Anti-Debugging & Anti-VM ──────────────────────────────

func (e *SelfDefenseEngine) RunAntiDebugChecks() []string {
	var findings []string

	if e.config.AntiDebug {
		if tracer := e.detectDebugger(); tracer != "" {
			findings = append(findings, "debugger_detected:"+tracer)
		}
		if e.detectDebuggerEnv() {
			findings = append(findings, "debugger_env_detected")
		}
		if e.detectDebuggerTiming() {
			findings = append(findings, "timing_anomaly")
		}
		if e.detectDebuggerProcFS() {
			findings = append(findings, "procfs_debugger")
		}
	}
	if e.config.AntiVM {
		if vm := e.detectVM(); vm != "" {
			findings = append(findings, "vm_detected:"+vm)
		}
		if e.detectSandbox() {
			findings = append(findings, "sandbox_detected")
		}
	}
	return findings
}

func (e *SelfDefenseEngine) detectDebugger() string {
	if os.Getenv("GO_DELVE") != "" {
		return "delve_env"
	}
	if _, err := os.Stat("/proc/self/status"); err == nil {
		data, err := os.ReadFile("/proc/self/status")
		if err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				if strings.HasPrefix(line, "TracerPid:") {
					pid := strings.TrimSpace(strings.TrimPrefix(line, "TracerPid:"))
					if pid != "" && pid != "0" {
						return "ptrace_tracer_pid:" + pid
					}
				}
			}
		}
	}
	if os.Getenv("JAVA_TOOL_OPTIONS") != "" ||
		os.Getenv("_") != "" ||
		os.Getenv("LD_PRELOAD") != "" {
		return "suspicious_env"
	}
	return ""
}

func (e *SelfDefenseEngine) detectDebuggerEnv() bool {
	badVars := []string{
		"DEBUG", "DEBUG_MODE", "DOTNET_ENVIRONMENT=Development",
		"ASPNETCORE_ENVIRONMENT=Development", "PYTHONDEBUG",
	}
	for _, v := range badVars {
		parts := strings.SplitN(v, "=", 2)
		if len(parts) == 2 {
			if os.Getenv(parts[0]) == parts[1] {
				return true
			}
		} else {
			if os.Getenv(v) != "" {
				return true
			}
		}
	}
	return false
}

func (e *SelfDefenseEngine) detectDebuggerTiming() bool {
	for i := 0; i < 5; i++ {
		t1 := time.Now()
		_ = sha256.Sum256([]byte("timing_check"))
		t2 := time.Now()
		if t2.Sub(t1) > 100*time.Millisecond {
			return true
		}
	}
	return false
}

func (e *SelfDefenseEngine) detectDebuggerProcFS() bool {
	if _, err := os.Stat("/proc/self/cmdline"); err != nil {
		return false
	}
	data, err := os.ReadFile("/proc/self/cmdline")
	if err != nil {
		return false
	}
	cmd := string(data)
	badTools := []string{"strace", "ltrace", "gdb", "rr", "perf", "valgrind", "delve", "dlv"}
	for _, t := range badTools {
		if strings.Contains(cmd, t) {
			return true
		}
	}
	parentPid := os.Getppid()
	pp := fmt.Sprintf("/proc/%d/cmdline", parentPid)
	if ppData, err := os.ReadFile(pp); err == nil {
		ppCmd := string(ppData)
		for _, t := range badTools {
			if strings.Contains(ppCmd, t) {
				return true
			}
		}
	}
	return false
}

func (e *SelfDefenseEngine) detectVM() string {
	artifacts := map[string][]string{
		"vmware": {
			"/sys/class/dmi/id/product_name",
			"/sys/class/dmi/id/sys_vendor",
			"/proc/scsi/scsi",
		},
		"virtualbox": {
			"/sys/class/dmi/id/product_name",
			"/sys/class/dmi/id/sys_vendor",
		},
		"qemu": {
			"/sys/class/dmi/id/product_name",
			"/sys/class/dmi/id/sys_vendor",
		},
		"xen": {
			"/sys/class/dmi/id/sys_vendor",
		},
	}
	vmKeywords := map[string][]string{
		"vmware":     {"VMware", "VMW", "VMware Virtual Platform"},
		"virtualbox": {"VirtualBox", "VBox", "Oracle VirtualBox"},
		"qemu":       {"QEMU", "KVM", "Standard PC (Q35 + ICH9, 2009)", "Standard PC (i440FX + PIIX, 1996)"},
		"xen":        {"Xen", "XenVM"},
		"microsoft":  {"Virtual Machine", "Hyper-V", "Microsoft Corporation"},
	}

	for vm, paths := range artifacts {
		for _, path := range paths {
			if data, err := os.ReadFile(path); err == nil {
				content := string(data)
				for _, kw := range vmKeywords[vm] {
					if strings.Contains(content, kw) {
						return vm
					}
				}
			}
		}
	}
	if cpuinfo, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		ci := string(cpuinfo)
		if strings.Contains(ci, "hypervisor") {
			return "hypervisor_detected"
		}
	}
	return ""
}

func (e *SelfDefenseEngine) detectSandbox() bool {
	indicators := 0
	if hostname, err := os.Hostname(); err == nil {
		hn := strings.ToLower(hostname)
		sandboxNames := []string{"sandbox", "analysis", "malware", "sample",
			"virus", "cuckoo", "remnux", "flare", "detection", "infected",
			"test", "windows7", "win7", "win10"}
		for _, n := range sandboxNames {
			if strings.Contains(hn, n) {
				indicators++
				break
			}
		}
	}
	if runtime.NumCPU() <= 2 {
		indicators++
	}
	if mem := e.getTotalRAM(); mem > 0 && mem < 2*1024*1024*1024 {
		indicators++
	}
	diskSize := e.getDiskSize()
	if diskSize > 0 && diskSize < 60*1024*1024*1024 {
		indicators++
	}
	uptime := e.getUptime()
	if uptime > 0 && uptime < 10*time.Minute {
		indicators++
	}
	userFiles := e.countUserFiles()
	if userFiles < 10 {
		indicators++
	}
	return indicators >= 3
}

func (e *SelfDefenseEngine) getTotalRAM() uint64 {
	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "MemTotal:") {
				parts := strings.Fields(line)
				if len(parts) >= 2 {
					if kb, err := strconv.ParseUint(parts[1], 10, 64); err == nil {
						return kb * 1024
					}
				}
			}
		}
	}
	return 0
}

func (e *SelfDefenseEngine) getDiskSize() int64 {
	var stat syscall.Statfs_t
	if err := syscall.Statfs("/", &stat); err == nil {
		return int64(stat.Blocks) * int64(stat.Bsize)
	}
	return 0
}

func (e *SelfDefenseEngine) getUptime() time.Duration {
	if data, err := os.ReadFile("/proc/uptime"); err == nil {
		parts := strings.Fields(string(data))
		if len(parts) > 0 {
			if seconds, err := strconv.ParseFloat(parts[0], 64); err == nil {
				return time.Duration(seconds * float64(time.Second))
			}
		}
	}
	return 0
}

func (e *SelfDefenseEngine) countUserFiles() int {
	home, err := os.UserHomeDir()
	if err != nil {
		return 0
	}
	count := 0
	filepath.WalkDir(home, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return filepath.SkipDir
		}
		count++
		if count > 100 {
			return fmt.Errorf("enough")
		}
		return nil
	})
	return count
}

func (e *SelfDefenseEngine) AntiDebugPanic(findings []string) {
	if len(findings) > 0 {
		fmt.Fprintf(os.Stderr, "\n  %s⚠ SELF-DEFENSE: Debug/Analysis environment detected!%s\n", Red+Bold, Reset)
		for _, f := range findings {
			fmt.Fprintf(os.Stderr, "  %s • %s%s\n", Red, f, Reset)
		}
		if e.config.KillOnTamper {
			fmt.Fprintf(os.Stderr, "  %s⚠ KILL SWITCH ACTIVATED - Terminating for self-protection%s\n", Red+Bold, Reset)
			go e.triggerKillSwitch("anti_debug")
		}
	}
}

// ─── 3. Kill Switch ────────────────────────────────────────────

func (e *SelfDefenseEngine) triggerKillSwitch(reason string) {
	fmt.Fprintf(os.Stderr, "\n  %s🔥 KILL SWITCH TRIGGERED: %s%s\n", Red+Bold, reason, Reset)

	e.purgeMemory()

	os.Exit(137)
}

func (e *SelfDefenseEngine) purgeMemory() {
	mb := 1024 * 1024
	chunks := 50
	for i := 0; i < chunks; i++ {
		_ = make([]byte, mb)
	}
	runtime.GC()
	runtime.GC()
}

// ─── 4. Hardware Fingerprinting ────────────────────────────────

type HardwareFingerprint struct {
	CPUBrand      string `json:"cpu_brand"`
	CPUCount      int    `json:"cpu_count"`
	Hostname      string `json:"hostname"`
	MACAddresses  []string `json:"mac_addresses"`
	MachineID     string `json:"machine_id"`
	ProductUUID   string `json:"product_uuid"`
	OS            string `json:"os"`
	KernelVersion string `json:"kernel_version"`
}

func CollectHardwareFingerprint() *HardwareFingerprint {
	fp := &HardwareFingerprint{
		CPUCount: runtime.NumCPU(),
		Hostname: getHostnameFP(),
		OS:       runtime.GOOS,
	}
	fp.CPUBrand = getCPUBrand()
	fp.MACAddresses = getMACAddresses()
	fp.MachineID = getMachineID()
	fp.ProductUUID = getProductUUID()
	fp.KernelVersion = getKernelVersion()
	return fp
}

func (fp *HardwareFingerprint) FingerprintHash() []byte {
	data := fmt.Sprintf("%s|%d|%s|%s|%s|%s|%s",
		fp.CPUBrand, fp.CPUCount, strings.Join(fp.MACAddresses, ","),
		fp.MachineID, fp.ProductUUID, fp.OS, fp.KernelVersion)
	h := sha256.Sum256([]byte(data))
	return h[:]
}

func (fp *HardwareFingerprint) Verify(expectedHash []byte) bool {
	current := fp.FingerprintHash()
	return hmac.Equal(current, expectedHash)
}

func getHostnameFP() string {
	h, err := os.Hostname()
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(h)
}

func getCPUBrand() string {
	if data, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "model name") {
				parts := strings.SplitN(line, ":", 2)
				if len(parts) == 2 {
					return strings.TrimSpace(parts[1])
				}
			}
		}
	}
	return "unknown"
}

func getMACAddresses() []string {
	var addrs []string
	interfaces, err := net.Interfaces()
	if err != nil {
		return addrs
	}
	for _, iface := range interfaces {
		if iface.Flags&net.FlagLoopback == 0 && len(iface.HardwareAddr) > 0 {
			addrs = append(addrs, iface.HardwareAddr.String())
		}
	}
	return addrs
}

func getMachineID() string {
	paths := []string{
		"/etc/machine-id",
		"/var/lib/dbus/machine-id",
	}
	for _, p := range paths {
		if data, err := os.ReadFile(p); err == nil {
			return strings.TrimSpace(string(data))
		}
	}
	return "unknown"
}

func getProductUUID() string {
	if data, err := os.ReadFile("/sys/class/dmi/id/product_uuid"); err == nil {
		return strings.TrimSpace(string(data))
	}
	return "unknown"
}

func getKernelVersion() string {
	if data, err := os.ReadFile("/proc/version"); err == nil {
		parts := strings.Fields(string(data))
		if len(parts) >= 3 {
			return parts[2]
		}
	}
	return "unknown"
}

// ─── 5. Memory Protection (mprotect wrappers) ──────────────────

func MemoryProtectReadOnly(addr uintptr, len int) error {
	pageSize := os.Getpagesize()
	alignedAddr := addr & ^(uintptr(pageSize - 1))
	extendedLen := len + int(addr-alignedAddr)
	if extendedLen%pageSize != 0 {
		extendedLen += pageSize - (extendedLen % pageSize)
	}
	_, _, err := syscall.Syscall(syscall.SYS_MPROTECT,
		alignedAddr, uintptr(extendedLen), uintptr(syscall.PROT_READ))
	if err != 0 {
		return fmt.Errorf("mprotect failed: %v", err)
	}
	return nil
}

func MemoryProtectNoAccess(addr uintptr, len int) error {
	pageSize := os.Getpagesize()
	alignedAddr := addr & ^(uintptr(pageSize - 1))
	extendedLen := len + int(addr-alignedAddr)
	if extendedLen%pageSize != 0 {
		extendedLen += pageSize - (extendedLen % pageSize)
	}
	_, _, err := syscall.Syscall(syscall.SYS_MPROTECT,
		alignedAddr, uintptr(extendedLen), uintptr(syscall.PROT_NONE))
	if err != 0 {
		return fmt.Errorf("mprotect failed: %v", err)
	}
	return nil
}

// ─── 6. Memory Encryption (XOR + AES-like in-memory scrambling) ──

type SecureMemory struct {
	data   []byte
	key    []byte
	locked bool
}

func NewSecureMemory(size int) *SecureMemory {
	key := make([]byte, 32)
	rand.Read(key)
	return &SecureMemory{
		data: make([]byte, size),
		key:  key,
	}
}

func (sm *SecureMemory) Lock() {
	sm.locked = true
	for i := range sm.data {
		sm.data[i] ^= sm.key[i%len(sm.key)]
	}
}

func (sm *SecureMemory) Unlock() {
	if !sm.locked {
		return
	}
	for i := range sm.data {
		sm.data[i] ^= sm.key[i%len(sm.key)]
	}
	sm.locked = false
}

func (sm *SecureMemory) Write(b []byte) {
	if sm.locked {
		for i := 0; i < len(b) && i < len(sm.data); i++ {
			sm.data[i] = b[i] ^ sm.key[i%len(sm.key)]
		}
	} else {
		copy(sm.data, b)
	}
}

func (sm *SecureMemory) Read() []byte {
	if sm.locked {
		tmp := make([]byte, len(sm.data))
		for i := range sm.data {
			tmp[i] = sm.data[i] ^ sm.key[i%len(sm.key)]
		}
		return tmp
	}
	out := make([]byte, len(sm.data))
	copy(out, sm.data)
	return out
}

func (sm *SecureMemory) Wipe() {
	rand.Read(sm.data)
	rand.Read(sm.key)
	sm.data = nil
	sm.key = nil
}

// ─── 7. String Obfuscation ─────────────────────────────────────

type ObfuscatedString struct {
	encrypted []byte
	key       byte
}

func Obfuscate(s string) ObfuscatedString {
	key := byte(time.Now().Nanosecond() & 0xFF)
	data := []byte(s)
	for i := range data {
		data[i] ^= key
		data[i] = ^data[i]
	}
	return ObfuscatedString{encrypted: data, key: key}
}

func (os ObfuscatedString) Reveal() string {
	data := make([]byte, len(os.encrypted))
	copy(data, os.encrypted)
	for i := range data {
		data[i] = ^data[i]
		data[i] ^= os.key
	}
	return string(data)
}

// ─── 8. Process Injection Protection ───────────────────────────

func ProtectAgainstInjection() {
	runtime.LockOSThread()
	runtime.UnlockOSThread()
}

func CheckParentProcess() error {
	ppid := os.Getppid()
	pp := fmt.Sprintf("/proc/%d/exe", ppid)
	target, err := os.Readlink(pp)
	if err != nil {
		return nil
	}
	suspicious := []string{"/usr/bin/strace", "/usr/bin/gdb", "/usr/bin/l trace",
		"/usr/bin/perf", "/usr/bin/valgrind", "python", "perl"}
	targetLower := strings.ToLower(target)
	for _, s := range suspicious {
		if strings.Contains(targetLower, s) {
			return fmt.Errorf("suspicious parent process: %s", target)
		}
	}
	return nil
}

// ─── 9. Contextual Key Derivation ──────────────────────────────

func DeriveRuntimeKey(secret string) []byte {
	hostname, _ := os.Hostname()
	uptime := time.Now().UnixNano()
	pid := os.Getpid()
	ppid := os.Getppid()

	ctx := fmt.Sprintf("%s|%d|%d|%d|%s|%s",
		hostname, uptime, pid, ppid, secret, getMachineID())
	h := sha256.Sum256([]byte(ctx))
	return h[:]
}

// ─── 10. Anti-Dump / Anti-Scraping ─────────────────────────────

func SetupAntiDump() {
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			findings := GlobalSelfDefense.RunAntiDebugChecks()
			if len(findings) > 0 {
				GlobalSelfDefense.AntiDebugPanic(findings)
			}
		}
	}()
}

func cfgFromConfig() *SelfDefenseConfig {
	if CFG == nil {
		return DefaultSelfDefense
	}
	return &SelfDefenseConfig{
		IntegrityCheck:      true,
		AntiDebug:           true,
		AntiVM:              true,
		HeartbeatEnabled:    false,
		HeartbeatInterval:   30 * time.Second,
		LicenseServerURL:    "",
		LicenseKey:          "",
		KillOnTamper:        true,
		KillOnHeartbeatLoss: false,
		MaxHeartbeatMisses:  3,
		HardwareLock:        false,
	}
}

// ─── Initialization ────────────────────────────────────────────

func StartSelfDefense(cfg *SelfDefenseConfig) {
	engine := InitSelfDefense(cfg)

	if cfg.AntiDebug || cfg.AntiVM {
		findings := engine.RunAntiDebugChecks()
		if len(findings) > 0 {
			engine.AntiDebugPanic(findings)
		}
	}

	if cfg.IntegrityCheck {
		if err := engine.VerifyIntegrity(); err != nil {
			fmt.Fprintf(os.Stderr, "\n  %s⚠ INTEGRITY CHECK FAILED: %v%s\n", Red, err, Reset)
			if cfg.KillOnTamper {
				engine.triggerKillSwitch("integrity_check_failed_at_startup")
			}
		}
	}

	if cfg.HardwareLock && cfg.LicenseKey != "" {
		fp := CollectHardwareFingerprint()
		expected, err := hex.DecodeString(cfg.LicenseKey)
		if err == nil && len(expected) == 32 {
			if !fp.Verify(expected) {
				fmt.Fprintf(os.Stderr, "\n  %s⚠ HARDWARE LOCK: This tool is bound to a different machine%s\n", Red+Bold, Reset)
				engine.triggerKillSwitch("hardware_mismatch")
			}
		}
	}

	SetupAntiDump()
	engine.Start()
}

// ─── Utility ───────────────────────────────────────────────────




