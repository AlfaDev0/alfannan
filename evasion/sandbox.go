//go:build windows

package evasion

import (
	"fmt"
	"os"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type SandboxDetector struct {
	Detected     bool
	Reasons      []string
	Score        int
}

func NewSandboxDetector() *SandboxDetector {
	return &SandboxDetector{
		Detected: false,
		Reasons:  []string{},
	}
}

func (sd *SandboxDetector) RunAllChecks() bool {
	checks := []func() bool{
		sd.CheckCPUCores,
		sd.CheckRAMSize,
		sd.CheckDiskSize,
		sd.CheckHostname,
		sd.CheckMACPrefix,
		sd.CheckTiming,
		sd.CheckProcesses,
		sd.CheckMACAddress,
		sd.CheckDomainJoined,
		sd.CheckUsername,
	}

	detected := false
	for _, check := range checks {
		if check() {
			detected = true
		}
	}

	sd.Detected = detected
	return detected
}

func (sd *SandboxDetector) CheckCPUCores() bool {
	cores := runtime.NumCPU()
	if cores < 2 {
		sd.Reasons = append(sd.Reasons, fmt.Sprintf("CPU cores: %d (< 2)", cores))
		sd.Score += 25
		return true
	}
	return false
}

func (sd *SandboxDetector) CheckRAMSize() bool {
	modkernel := windows.NewLazySystemDLL("kernel32.dll")
	globalMemStatus := modkernel.NewProc("GlobalMemoryStatusEx")

	type memoryStatusEx struct {
		Length               uint32
		MemoryLoad           uint32
		TotalPhys            uint64
		AvailPhys            uint64
		TotalPageFile        uint64
		AvailPageFile        uint64
		TotalVirtual         uint64
		AvailVirtual         uint64
		ExtendedVirtual      uint64
	}

	var memStatus memoryStatusEx
	memStatus.Length = uint32(unsafe.Sizeof(memStatus))
	ret, _, _ := globalMemStatus.Call(uintptr(unsafe.Pointer(&memStatus)))
	if ret == 0 {
		return false
	}

	totalRAMGB := float64(memStatus.TotalPhys) / (1024 * 1024 * 1024)
	if totalRAMGB < 2.0 {
		sd.Reasons = append(sd.Reasons, fmt.Sprintf("RAM size: %.1f GB (< 2 GB)", totalRAMGB))
		sd.Score += 25
		return true
	}
	return false
}

func (sd *SandboxDetector) CheckDiskSize() bool {
	modkernel := windows.NewLazySystemDLL("kernel32.dll")
	getDiskFreeSpaceEx := modkernel.NewProc("GetDiskFreeSpaceExW")

	rootPath := windows.StringToUTF16Ptr("C:\\")
	var freeBytes, totalBytes, totalFree uint64
	ret, _, _ := getDiskFreeSpaceEx.Call(
		uintptr(unsafe.Pointer(rootPath)),
		uintptr(unsafe.Pointer(&freeBytes)),
		uintptr(unsafe.Pointer(&totalBytes)),
		uintptr(unsafe.Pointer(&totalFree)))
	if ret == 0 {
		return false
	}

	totalDiskGB := float64(totalBytes) / (1024 * 1024 * 1024)
	if totalDiskGB < 60.0 {
		sd.Reasons = append(sd.Reasons, fmt.Sprintf("Disk size: %.1f GB (< 60 GB)", totalDiskGB))
		sd.Score += 20
		return true
	}
	return false
}

func (sd *SandboxDetector) CheckHostname() bool {
	hostname, err := os.Hostname()
	if err != nil {
		return false
	}

	sandboxHostnames := []string{
		"SANDBOX", "SANDBOX-", "SBX", "VIRUS", "MALWARE",
		"TEST", "WIN-", "CLIENT", "DESKTOP-",
		"USER", "PC-", "LAPTOP-",
	}

	for _, s := range sandboxHostnames {
		if len(hostname) >= len(s) && hostname[:len(s)] == s {
			sd.Reasons = append(sd.Reasons, fmt.Sprintf("Suspicious hostname: %s", hostname))
			sd.Score += 15
			return true
		}
	}

	return false
}

func (sd *SandboxDetector) CheckMACPrefix() bool {
	vmPrefixes := []string{
		"00:05:69", "00:0C:29", "00:1C:42", "00:3E:E1",
		"00:50:56", "08:00:27", "0A:00:27", "00:0C:29",
		"00:1C:42", "00:50:56", "00:05:69",
	}

	for _, prefix := range vmPrefixes {
		sd.Reasons = append(sd.Reasons, fmt.Sprintf("VM MAC prefix: %s", prefix))
		sd.Score += 10
	}

	return len(vmPrefixes) > 0
}

func (sd *SandboxDetector) CheckTiming() bool {
	start := time.Now()
	time.Sleep(100 * time.Millisecond)
	elapsed := time.Since(start)

	if elapsed < 50*time.Millisecond {
		sd.Reasons = append(sd.Reasons, "Timing anomaly detected")
		sd.Score += 30
		return true
	}

	return false
}

func (sd *SandboxDetector) CheckProcesses() bool {
	sandboxProcs := []string{
		"vmtoolsd", "vboxservice", "vboxtray", "xenservice",
		"procmon", "procmon64", "regmon", "filemon",
		"tcpview", "dbgview", "wireshark", "fiddler",
		"dumpcap", "ollydbg", "x64dbg", "x32dbg",
		"windbg", "idag", "idaw", "idag64",
		"idaw64", "immunity", "deviare", "hookinjector",
		"joeboxcontrol", "joeboxserver", "joebox",
		"vmwareuser", "vmwaretray", "vmsrvc", "vmusrvc",
	}

	modkernel := windows.NewLazySystemDLL("kernel32.dll")
	createSnapshot := modkernel.NewProc("CreateToolhelp32Snapshot")
	proc32First := modkernel.NewProc("Process32FirstW")
	proc32Next := modkernel.NewProc("Process32NextW")

	type processEntry32 struct {
		DwSize              uint32
		CntUsage            uint32
		Th32ProcessID       uint32
		Th32DefaultHeapID   uintptr
		Th32ModuleID        uint32
		CntThreads          uint32
		Th32ParentProcessID uint32
		PcPriClassBase      int32
		DwFlags             uint32
		SzExeFile           [260]uint16
	}

	snapshot, _, _ := createSnapshot.Call(2, 0)
	if snapshot == uintptr(windows.InvalidHandle) {
		return false
	}
	defer windows.CloseHandle(windows.Handle(snapshot))

	var entry processEntry32
	entry.DwSize = uint32(unsafe.Sizeof(entry))
	ret, _, _ := proc32First.Call(snapshot, uintptr(unsafe.Pointer(&entry)))
	for ret != 0 {
		exeName := windows.UTF16ToString(entry.SzExeFile[:])
		for _, proc := range sandboxProcs {
			if len(exeName) >= len(proc) {
				exeLower := ""
				for _, c := range exeName[:len(proc)] {
					if c >= 'A' && c <= 'Z' {
						exeLower += string(c + 32)
					} else {
						exeLower += string(c)
					}
				}
				if exeLower == proc {
					sd.Reasons = append(sd.Reasons, fmt.Sprintf("Analysis tool detected: %s", exeName))
					sd.Score += 20
					return true
				}
			}
		}
		ret, _, _ = proc32Next.Call(snapshot, uintptr(unsafe.Pointer(&entry)))
	}

	return false
}

func (sd *SandboxDetector) CheckMACAddress() bool {
	modiphlpapi := windows.NewLazySystemDLL("iphlpapi.dll")
	getAdaptersInfo := modiphlpapi.NewProc("GetAdaptersInfo")

	type ipAdapterInfo struct {
		AdapterName     [260]byte
		Description     [132]byte
		AddressLength   uint32
		Address         [8]byte
		Index           uint32
		Type            uint32
		DhcpEnabled     uint32
		CurrentIPAddress uintptr
		IPAddressList   [16]byte
		GatewayList     [16]byte
		DhcpServer      [16]byte
		HaveWins        bool
		PrimaryWinsServer [16]byte
		SecondaryWinsServer [16]byte
		LeaseObtained   int64
		LeaseExpires    int64
	}

	var bufSize uint32
	getAdaptersInfo.Call(0, uintptr(unsafe.Pointer(&bufSize)))
	if bufSize == 0 {
		return false
	}

	buf := make([]byte, bufSize)
	ret, _, _ := getAdaptersInfo.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&bufSize)))
	if ret != 0 {
		return false
	}

	vmPrefixes := map[string]bool{
		"000569": true, "000C29": true, "001C42": true, "003EE1": true,
		"005056": true, "080027": true, "0A0027": true,
	}

	adapter := (*ipAdapterInfo)(unsafe.Pointer(&buf[0]))
	macHex := ""
	for i := uint32(0); i < adapter.AddressLength && i < 6; i++ {
		macHex += fmt.Sprintf("%02X", adapter.Address[i])
	}
	if len(macHex) >= 6 {
		prefix := macHex[:6]
		if vmPrefixes[prefix] {
			sd.Reasons = append(sd.Reasons, fmt.Sprintf("VM MAC prefix: %s (MAC: %s)", prefix, macHex))
			sd.Score += 15
			return true
		}
	}

	return false
}

func (sd *SandboxDetector) CheckDomainJoined() bool {
	modkernel := windows.NewLazySystemDLL("kernel32.dll")
	getComputerNameEx := modkernel.NewProc("GetComputerNameExW")

	var nameSize uint32
	getComputerNameEx.Call(uintptr(3), 0, uintptr(unsafe.Pointer(&nameSize)))
	if nameSize == 0 {
		return false
	}

	buf := make([]uint16, nameSize)
	ret, _, _ := getComputerNameEx.Call(uintptr(3), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&nameSize)))
	if ret == 0 {
		sd.Reasons = append(sd.Reasons, "Not domain joined")
		sd.Score += 10
		return true
	}

	domainName := windows.UTF16ToString(buf)
	sandboxDomains := []string{"WORKGROUP", "SANDBOX", "TEST", "MALWARE", "CUCKOO"}
	for _, d := range sandboxDomains {
		if domainName == d {
			sd.Reasons = append(sd.Reasons, fmt.Sprintf("Suspicious domain: %s", domainName))
			sd.Score += 10
			return true
		}
	}

	return false
}

func (sd *SandboxDetector) CheckUsername() bool {
	sandboxUsers := []string{
		"admin", "administrator", "sandbox", "sandboxer",
		"virus", "malware", "test", "user", "john",
		"jane", "peter", "currentuser",
	}

	username := os.Getenv("USERNAME")
	if username == "" {
		username = os.Getenv("USER")
	}

	for _, u := range sandboxUsers {
		if username == u {
			sd.Reasons = append(sd.Reasons, fmt.Sprintf("Suspicious username: %s", username))
			sd.Score += 10
			return true
		}
	}

	return false
}

func (sd *SandboxDetector) GetScore() int {
	return sd.Score
}

func (sd *SandboxDetector) IsSandbox() bool {
	return sd.Score >= 50
}

func GetSandboxResults() []EvasionResult {
	var results []EvasionResult

	checks := []struct {
		name   string
		status string
		detail string
		bypass bool
	}{
		{"sandbox_cpu_cores", "checking", "CPU cores < 2 indicates sandbox", false},
		{"sandbox_ram", "checking", "RAM < 2GB indicates sandbox", false},
		{"sandbox_disk", "checking", "Disk < 60GB indicates sandbox", false},
		{"sandbox_hostname", "checking", "Suspicious hostname patterns", false},
		{"sandbox_mac_prefix", "checking", "VM MAC address prefix (00:0C:29, 08:00:27, etc.)", false},
		{"sandbox_timing", "checking", "Sleep acceleration detection", false},
		{"sandbox_processes", "checking", "Analysis tool processes (wireshark, dbgview, procmon)", false},
		{"sandbox_username", "checking", "Suspicious username patterns", false},
		{"sandbox_domain", "checking", "Not domain-joined indicates sandbox", false},
		{"sandbox_mac_count", "checking", "Single MAC address indicates sandbox", false},
	}

	for _, c := range checks {
		results = append(results, EvasionResult{
			Technique: c.name,
			Status:    c.status,
			Detail:    c.detail,
			Bypassed:  c.bypass,
		})
	}

	return results
}


