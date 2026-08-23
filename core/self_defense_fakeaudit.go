package core

import (
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

type FakeAuditEngine struct {
	mu         sync.RWMutex
	running    bool
	stopCh     chan struct{}
	entries    int64
	lastEntry  time.Time
}

var GlobalFakeAudit *FakeAuditEngine

var auditTypes = []string{
	"USER_AUTH", "USER_ACCT", "USER_LOGIN", "USER_END",
	"CRED_ACQ", "CRED_DISP", "USER_START", "USER_ERR",
	"CRYPTO_SESSION", "MAC_UNLBL_STAT", "MAC_STATUS",
	"ANOM_ABEND", "ANOM_PROMISCUOUS", "AVC",
	"SYSTEM_SHUTDOWN", "SYSTEM_BOOT", "DAEMON_START",
	"PROCTITLE", "PATH", "CWD", "SYSCALL",
}

func InitFakeAuditEngine() *FakeAuditEngine {
	f := &FakeAuditEngine{stopCh: make(chan struct{})}
	GlobalFakeAudit = f
	return f
}

func (fa *FakeAuditEngine) Start() {
	fa.mu.Lock()
	defer fa.mu.Unlock()
	if fa.running {
		return
	}
	fa.running = true
}

func (fa *FakeAuditEngine) Stop() {
	close(fa.stopCh)
	fa.mu.Lock()
	fa.running = false
	fa.mu.Unlock()
}

func (fa *FakeAuditEngine) InjectRecord() {
	auditType := auditTypes[rand.Intn(len(auditTypes))]
	msg := fa.generateRecord(auditType)
	exec.Command("logger", "-t", "audit", msg).Run()

	fa.mu.Lock()
	fa.entries++
	fa.lastEntry = time.Now()
	fa.mu.Unlock()
}

func (fa *FakeAuditEngine) generateRecord(auType string) string {
	uid := rand.Intn(60000)
	pid := 1000 + rand.Intn(50000)

	switch auType {
	case "USER_AUTH":
		return fmt.Sprintf("op=PAM:authentication acct=\"root\" exe=\"/usr/sbin/sshd\" hostname=? addr=10.0.%d.%d terminal=ssh res=success",
			rand.Intn(255), 1+rand.Intn(254))
	case "USER_LOGIN":
		return fmt.Sprintf("op=login id=%d exe=\"/usr/sbin/sshd\" hostname=server-%d addr=%d.%d.%d.%d terminal=ssh res=success",
			uid, rand.Intn(100), rand.Intn(223)+1, rand.Intn(256), rand.Intn(256), rand.Intn(256))
	case "SYSCALL":
		return fmt.Sprintf("arch=c000003e syscall=%d success=yes exit=%d a0=%x a1=%x a2=%x a3=%x items=%d pid=%d auid=%d uid=%d gid=%d",
			rand.Intn(300), rand.Intn(99999), rand.Intn(9999), rand.Intn(9999),
			rand.Intn(9999), rand.Intn(9999), rand.Intn(5), pid, uid, uid, rand.Intn(100))
	case "PATH":
		return fmt.Sprintf("item=%d name=\"/etc/%s\" inode=%d dev=%s mode=%x ouid=%d ogid=%d rdev=%x nametype=NORMAL",
			rand.Intn(5), randomConfigFile(), rand.Intn(999999),
			fmt.Sprintf("%02x:%02x", rand.Intn(256), rand.Intn(256)),
			rand.Intn(0x1FF), rand.Intn(60000), rand.Intn(60000), 0)
	case "AVC":
		return fmt.Sprintf("avc:  denied  { %s } for  pid=%d comm=\"%s\" name=\"%s\" dev=sda1 ino=%d scontext=system_u:system_r:%s_t:s0 tcontext=system_u:object_r:%s_t:s0 tclass=%s",
			randomAVCPerm(), pid, randomProcess(),
			randomConfigFile(), rand.Intn(999999),
			randomSELinuxType(), randomSELinuxType(), randomSELinuxClass())
	case "ANOM_ABEND":
		return fmt.Sprintf("op=terminate reason=\"memory violation\" pid=%d uid=%d auid=%d ses=%d",
			pid, uid, uid, rand.Intn(9999))
	default:
		return fmt.Sprintf("op=%s id=%d pid=%d auid=%d res=success", auType, uid, pid, uid)
	}
}

func randomConfigFile() string {
	files := []string{"passwd", "shadow", "hosts", "resolv.conf", "sshd_config",
		"nginx/nginx.conf", "mysql/my.cnf", "apache2/apache2.conf"}
	return files[rand.Intn(len(files))]
}

func randomProcess() string {
	procs := []string{"sshd", "nginx", "apache2", "mysqld", "named", "postfix",
		"cron", "systemd-logind", "dbus-daemon", "polkitd"}
	return procs[rand.Intn(len(procs))]
}

func randomAVCPerm() string {
	perms := []string{"read", "write", "execute", "append", "create", "delete",
		"open", "link", "rename", "mount", "unmount", "ptrace", "signal",
		"sys_admin", "sys_rawio", "sys_module", "net_admin"}
	return perms[rand.Intn(len(perms))]
}

func randomSELinuxType() string {
	types := []string{"sshd", "httpd", "mysqld", "named", "syslogd", "kernel",
		"init", "user", "usr_t", "etc_t", "var_log_t", "shadow_t"}
	return types[rand.Intn(len(types))]
}

func randomSELinuxClass() string {
	classes := []string{"file", "dir", "sock_file", "unix_stream_socket",
		"tcp_socket", "process", "capability", "system"}
	return classes[rand.Intn(len(classes))]
}

func (fa *FakeAuditEngine) InjectBatch(count int) {
	for i := 0; i < count; i++ {
		fa.InjectRecord()
		time.Sleep(time.Duration(200+rand.Intn(800)) * time.Millisecond)
	}
}

func (fa *FakeAuditEngine) WriteAuditRules(path string) {
	rules := `# Audit rules for secure system
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/sudoers -p wa -k identity
-w /var/log/auth.log -p wa -k auth
-w /var/log/syslog -p wa -k system
-w /etc/ssh/sshd_config -p wa -k sshd
-a exit,always -F arch=b64 -S execve -k process_exec
-a exit,always -F arch=b32 -S execve -k process_exec
-w /bin/su -p x -k priv_esc
-w /usr/bin/sudo -p x -k priv_esc
-e 2
`
	os.WriteFile(path, []byte(rules), 0600)

	fa.mu.Lock()
	fa.entries++
	fa.lastEntry = time.Now()
	fa.mu.Unlock()
}

func (fa *FakeAuditEngine) GetStats() map[string]interface{} {
	fa.mu.RLock()
	defer fa.mu.RUnlock()
	return map[string]interface{}{
		"running":   fa.running,
		"entries":   fa.entries,
		"last_entry": fa.lastEntry,
	}
}

var _ = strings.Join
