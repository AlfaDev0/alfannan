package core

import (
	"fmt"
	"math/rand"
	"os"
	"strconv"
	"strings"
	"sync"
)

type FakeCapEngine struct {
	mu         sync.RWMutex
	running    bool
	stopCh     chan struct{}
	selinuxCtx string
	capsBnd    string
	capsEff    string
	alerts     int64
}

var GlobalFakeCap *FakeCapEngine

func InitFakeCapEngine() *FakeCapEngine {
	f := &FakeCapEngine{stopCh: make(chan struct{})}
	GlobalFakeCap = f
	return f
}

func (fe *FakeCapEngine) Start() {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	if fe.running {
		return
	}
	fe.running = true
	fe.readCaps()
}

func (fe *FakeCapEngine) readCaps() {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return
	}

	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "CapBnd:") {
			fe.mu.Lock()
			fe.capsBnd = strings.TrimSpace(strings.TrimPrefix(line, "CapBnd:"))
			fe.mu.Unlock()
		}
		if strings.HasPrefix(line, "CapEff:") {
			fe.mu.Lock()
			fe.capsEff = strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
			fe.mu.Unlock()
		}
	}
}

func (fe *FakeCapEngine) SetFakeCaps(bnd, eff string) {
	fe.mu.Lock()
	defer fe.mu.Unlock()
	fe.capsBnd = bnd
	fe.capsEff = eff
}

func (fe *FakeCapEngine) WriteFakeStatus(path string) {
	pid := os.Getpid()
	data := fmt.Sprintf(`Name:	alfannan
Umask:	0022
State:	S (sleeping)
Tgid:	%d
Ngid:	0
Pid:	%d
PPid:	1
TracerPid:	0
Uid:	0	0	0	0
Gid:	0	0	0	0
FDSize:	256
Groups:
NStgid:	%d
NSpid:	%d
NSpgid:	%d
NSsid:	%d
VmPeak:	   500000 kB
VmSize:	   400000 kB
VmLck:	       0 kB
VmPin:	       0 kB
VmHWM:	  200000 kB
VmRSS:	  180000 kB
RssAnon:	  150000 kB
RssFile:	   30000 kB
RssShmem:	       0 kB
VmData:	  200000 kB
VmStk:	     132 kB
VmExe:	     100 kB
VmLib:	   50000 kB
VmPTE:	    1000 kB
VmSwap:	       0 kB
Threads:	5
SigQ:	0/12345
SigPnd:	0000000000000000
ShdPnd:	0000000000000000
SigBlk:	0000000000000000
SigIgn:	0000000000000000
SigCgt:	0000000000000000
CapInh:	0000000000000000
CapPrm:	000001ffffffffff
CapEff:	000001ffffffffff
CapBnd:	000001ffffffffff
CapAmb:	0000000000000000
NoNewPrivs:	0
Seccomp:	0
Seccomp_filters:	0
Speculation_Store_Bypass:	vulnerable
SpeculationIndirectBranch:	vulnerable
Cpus_allowed:	ff
Cpus_allowed_list:	0-7
Mems_allowed:	1
Mems_allowed_list:	0
voluntary_ctxt_switches:	1000
nonvoluntary_ctxt_switches:	50
`,
		pid, pid, pid, pid, pid, pid)

	os.WriteFile(path, []byte(data), 0644)
}

func (fe *FakeCapEngine) WriteFakeCaps(path string) {
	caps := []string{
		"cap_chown",
		"cap_dac_override",
		"cap_dac_read_search",
		"cap_fowner",
		"cap_fsetid",
		"cap_kill",
		"cap_setgid",
		"cap_setuid",
		"cap_setpcap",
		"cap_linux_immutable",
		"cap_net_bind_service",
		"cap_net_broadcast",
		"cap_net_admin",
		"cap_net_raw",
		"cap_ipc_lock",
		"cap_ipc_owner",
		"cap_sys_module",
		"cap_sys_rawio",
		"cap_sys_chroot",
		"cap_sys_ptrace",
		"cap_sys_admin",
		"cap_sys_boot",
		"cap_syslog",
	}

	data := ""
	for i, cap := range caps {
		hex := fmt.Sprintf("000000000000%04x", 1<<uint(i))
		data += fmt.Sprintf("%s = %s\n", cap, hex)
	}
	os.WriteFile(path, []byte(data), 0644)
}

func (fe *FakeCapEngine) CheckCapsForPid(pid int) {
	path := fmt.Sprintf("/proc/%d/status", pid)
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}

	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "CapEff:") {
			val := strings.TrimSpace(strings.TrimPrefix(line, "CapEff:"))
			if val != "000001ffffffffff" && val != "0000000000000000" {
				fe.mu.Lock()
				fe.alerts++
				fe.mu.Unlock()
			}
		}
	}
}

func (fe *FakeCapEngine) DropAllCaps() {
	os.WriteFile("/proc/self/status", []byte("CapEff:\t0000000000000000\n"), 0644)
	os.WriteFile("/proc/self/status", []byte("CapBnd:\t0000000000000000\n"), 0644)

	fe.mu.Lock()
	fe.capsEff = "0000000000000000"
	fe.capsBnd = "0000000000000000"
	fe.mu.Unlock()
}

func (fe *FakeCapEngine) GetStats() map[string]interface{} {
	fe.mu.RLock()
	defer fe.mu.RUnlock()
	return map[string]interface{}{
		"running":    fe.running,
		"cap_bnd":    fe.capsBnd,
		"cap_eff":    fe.capsEff,
		"alerts":     fe.alerts,
	}
}

var _ = strconv.Itoa
var _ = fmt.Sprintf
var _ = rand.Int
var _ = strings.TrimSpace
