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

// ─── Fake Journal Engine ───────────────────────────────────────
// حقن سجلات وهمية في systemd journal للتضليل

type FakeJournalEngine struct {
	mu          sync.RWMutex
	running     bool
	stopCh      chan struct{}
	entries     int64
	lastEntry   time.Time
	lastMessage string
	totalBytes  int64
}

var GlobalFakeJournal *FakeJournalEngine

var fakeJournalMessages = []string{
	"sshd[%d]: Accepted publickey for admin from 10.0.%d.%d port %d ssh2: RSA SHA256:%x",
	"systemd[1]: Started User Manager for UID %d.",
	"kernel: [%.6f] usb %d-%d: new high-speed USB device number %d using xhci_hcd",
	"CRON[%d]: (root) CMD ( cd / && run-parts --report /etc/cron.hourly )",
	"systemd-logind[%d]: New session %d of user root.",
	"NetworkManager[%d]: <info> [%d.%d] device %s: state change: disconnected -> prepare (reason 'none')",
	"audit[%d]: AVC avc:  denied  { read } for  pid=%d comm=\"%s\" name=\"%s\" dev=sda1 ino=%d scontext=system_u:system_r:sshd_t:s0 tcontext=system_u:object_r:var_log_t:s0",
	"dbus-daemon[%d]: [system] Activating service name='org.freedesktop.hostname1' requested by ':1.%d'",
	"rsyslogd[%d]: [origin software=\"rsyslogd\" swVersion=\"8.2001.0\" x-pid=\"%d\" x-info=\"https://www.rsyslog.com\"] start",
	"polkitd[%d]: Registered Authentication Agent for unix-process:%d:%d",
	"systemd[1]: Started Daily apt download activities.",
	"avahi-daemon[%d]: Joining mDNS multicast group on interface %s.%d.IPv4 with address 10.0.%d.%d.",
	"systemd[1]: Started Session %d of user nobody.",
	"kernel: [%.6f] ------------[ cut here ]------------",
	"kernel: [%.6f] WARNING: CPU: %d PID: %d at %s+0x%x/0x%x",
	"ntpd[%d]: time reset %+.6f s",
	"dhclient[%d]: DHCPREQUEST on %s to 10.0.%d.1 port 67 (xid=0x%x)",
	"sshd[%d]: Failed password for invalid user guest from ::1 port %d ssh2",
	"systemd[1]: apt-daily.service: Succeeded.",
	"CRON[%d]: (root) CMD ( test -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.daily ))",
}

func InitFakeJournalEngine() *FakeJournalEngine {
	f := &FakeJournalEngine{
		stopCh: make(chan struct{}),
	}
	GlobalFakeJournal = f
	return f
}

func (fj *FakeJournalEngine) Start() {
	fj.mu.Lock()
	defer fj.mu.Unlock()
	if fj.running {
		return
	}
	fj.running = true
}

func (fj *FakeJournalEngine) Stop() {
	close(fj.stopCh)
	fj.mu.Lock()
	fj.running = false
	fj.mu.Unlock()
}

func (fj *FakeJournalEngine) InjectEntry() error {
	msg := fj.generateJournalMessage()

	cmd := exec.Command("logger", "-t", "kernel", msg)
	cmd.Run()

	cmd2 := exec.Command("logger", "-t", "systemd", msg)
	cmd2.Run()

	fj.mu.Lock()
	fj.entries++
	fj.lastEntry = time.Now()
	fj.lastMessage = msg
	fj.totalBytes += int64(len(msg))
	fj.mu.Unlock()

	return nil
}

func (fj *FakeJournalEngine) InjectBatch(count int) {
	for i := 0; i < count; i++ {
		fj.InjectEntry()
		time.Sleep(time.Duration(100+rand.Intn(400)) * time.Millisecond)
	}
}

func (fj *FakeJournalEngine) generateJournalMessage() string {
	idx := rand.Intn(len(fakeJournalMessages))
	template := fakeJournalMessages[idx]

	args := make([]interface{}, 0)
	for i := 0; i < 10; i++ {
		args = append(args, rand.Intn(65535))
	}

	return fmt.Sprintf(template, args[:strings.Count(template, "%")]...)
}

func (fj *FakeJournalEngine) InjectSystemdService(name string) {
	serviceContent := fmt.Sprintf(`[Unit]
Description=%s Service
After=network.target

[Service]
Type=simple
ExecStart=/usr/bin/%s --daemon
Restart=always
RestartSec=5s

[Install]
WantedBy=multi-user.target
`, name, name)

	path := fmt.Sprintf("/etc/systemd/system/%s.service", name)
	os.WriteFile(path, []byte(serviceContent), 0644)
	exec.Command("systemctl", "daemon-reload").Run()
}

func (fj *FakeJournalEngine) InjectAuditRecord() {
	auditMsg := fmt.Sprintf("op=login id=%d exe=\"/usr/sbin/sshd\" hostname=localhost addr=127.0.0.1 terminal=ssh res=success",
		rand.Intn(60000))
	exec.Command("logger", "-t", "audit", auditMsg).Run()

	fj.mu.Lock()
	fj.entries++
	fj.lastEntry = time.Now()
	fj.totalBytes += int64(len(auditMsg))
	fj.mu.Unlock()
}

func (fj *FakeJournalEngine) GetStats() map[string]interface{} {
	fj.mu.RLock()
	defer fj.mu.RUnlock()
	return map[string]interface{}{
		"running":     fj.running,
		"entries":     fj.entries,
		"last_entry":  fj.lastEntry,
		"total_bytes": fj.totalBytes,
	}
}
