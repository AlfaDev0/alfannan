package core

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

// ─── Network Faker Engine ──────────────────────────────────────
// معلومات شبكة وأجهزة وهمية للتضليل

type NetFakerEngine struct {
	mu           sync.RWMutex
	running      bool
	stopCh       chan struct{}
	fakeHostname string
	fakeMac      string
	fakeIP       string
	ifaces       []fakeInterface
	injects      int64
	lastInject   time.Time
}

type fakeInterface struct {
	name    string
	mac     string
	ip      string
	mask    string
	status  string
}

var GlobalNetFaker *NetFakerEngine

func InitNetFakerEngine() *NetFakerEngine {
	n := &NetFakerEngine{
		stopCh: make(chan struct{}),
	}
	GlobalNetFaker = n
	return n
}

func (nf *NetFakerEngine) Start() {
	nf.mu.Lock()
	defer nf.mu.Unlock()
	if nf.running {
		return
	}
	nf.running = true
	nf.generateFakes()
}

func (nf *NetFakerEngine) Stop() {
	close(nf.stopCh)
	nf.mu.Lock()
	nf.running = false
	nf.mu.Unlock()
}

func (nf *NetFakerEngine) generateFakes() {
	nf.fakeHostname = nf.randomHostname()
	nf.fakeMac = nf.randomMAC()
	nf.fakeIP = fmt.Sprintf("10.0.%d.%d", rand.Intn(255), 1+rand.Intn(254))

	nf.ifaces = []fakeInterface{
		{name: "lo", mac: "00:00:00:00:00:00", ip: "127.0.0.1", mask: "255.0.0.0", status: "UP"},
		{name: "eth0", mac: nf.randomMAC(), ip: nf.fakeIP, mask: "255.255.255.0", status: "UP"},
		{name: "eth1", mac: nf.randomMAC(), ip: fmt.Sprintf("10.0.%d.%d", rand.Intn(255), 1+rand.Intn(254)), mask: "255.255.255.0", status: "DOWN"},
	}
}

func (nf *NetFakerEngine) randomHostname() string {
	prefixes := []string{"ubuntu", "debian", "centos", "fedora", "rhel", "srv", "mail", "web", "db", "backup"}
	domains := []string{"example.com", "internal.net", "corp.local", "prod.cloud", "dev.local"}
	p := prefixes[rand.Intn(len(prefixes))]
	d := domains[rand.Intn(len(domains))]
	return fmt.Sprintf("%s-%04d.%s", p, rand.Intn(9999), d)
}

func (nf *NetFakerEngine) randomMAC() string {
	parts := make([]string, 6)
	for i := range parts {
		parts[i] = fmt.Sprintf("%02x", rand.Intn(256))
	}
	parts[0] = fmt.Sprintf("%02x", rand.Intn(256)&0xFE|0x02)
	return strings.Join(parts, ":")
}

func (nf *NetFakerEngine) WriteFakeHostname(path string) error {
	err := os.WriteFile(path, []byte(nf.fakeHostname+"\n"), 0644)
	if err != nil {
		return err
	}

	nf.mu.Lock()
	nf.injects++
	nf.lastInject = time.Now()
	nf.mu.Unlock()

	return nil
}

func (nf *NetFakerEngine) WriteFakeResolve(path string) error {
	content := fmt.Sprintf("nameserver 8.8.8.8\nnameserver 8.8.4.4\nsearch %s\n", nf.fakeHostname)
	err := os.WriteFile(path, []byte(content), 0644)
	if err != nil {
		return err
	}

	nf.mu.Lock()
	nf.injects++
	nf.lastInject = time.Now()
	nf.mu.Unlock()

	return nil
}

func (nf *NetFakerEngine) OverrideHostname() error {
	old, err := os.ReadFile("/proc/sys/kernel/hostname")
	if err != nil {
		return err
	}
	_ = old

	err = os.WriteFile("/proc/sys/kernel/hostname", []byte(nf.fakeHostname), 0644)
	if err != nil {
		return err
	}

	nf.mu.Lock()
	nf.injects++
	nf.lastInject = time.Now()
	nf.mu.Unlock()

	return nil
}

func (nf *NetFakerEngine) FakeSSHConfig() {
	sshConfig := fmt.Sprintf(`Host *
    Hostname %s
    User root
    Port 22
    IdentityFile ~/.ssh/id_rsa
    StrictHostKeyChecking no
    UserKnownHostsFile /dev/null
`, nf.fakeHostname)
	os.WriteFile("/root/.ssh/config", []byte(sshConfig), 0600)
}

func (nf *NetFakerEngine) FakeBashHistory() {
	now := time.Now()
	var history []string

	for i := 0; i < 50; i++ {
		t := now.Add(-time.Duration(i) * time.Minute)
		cmd := nf.randomCommand()
		history = append(history, fmt.Sprintf("#%d\n%s\n", t.Unix(), cmd))
	}

	os.WriteFile("/root/.bash_history", []byte(strings.Join(history, "")), 0600)
	os.WriteFile("/home/admin/.bash_history", []byte(strings.Join(history, "")), 0600)
}

func (nf *NetFakerEngine) randomCommand() string {
	cmds := []string{
		"ls -la",
		"cd /var/log",
		"tail -f syslog",
		"systemctl status sshd",
		"apt update",
		"apt upgrade -y",
		"vim /etc/nginx/nginx.conf",
		"systemctl restart nginx",
		"df -h",
		"free -m",
		"ps auxf",
		"netstat -tlnp",
		"top",
		"ping -c 4 8.8.8.8",
		"tcpdump -i eth0 -n port 80",
		"grep ERROR /var/log/syslog",
		"journalctl -xe",
		"systemctl status postfix",
		"cat /etc/passwd",
		"who",
		"last",
		"uptime",
		"dmesg -T",
		"ip a",
		"ss -tlnp",
	}
	return cmds[rand.Intn(len(cmds))]
}

func (nf *NetFakerEngine) GetStats() map[string]interface{} {
	nf.mu.RLock()
	defer nf.mu.RUnlock()
	return map[string]interface{}{
		"running":      nf.running,
		"fake_hostname": nf.fakeHostname,
		"fake_mac":     nf.fakeMac,
		"fake_ip":      nf.fakeIP,
		"interfaces":   len(nf.ifaces),
		"injects":      nf.injects,
		"last_inject":  nf.lastInject,
	}
}
