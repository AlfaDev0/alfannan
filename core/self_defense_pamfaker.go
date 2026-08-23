package core

import (
	"fmt"
	"math/rand"
	"os"
	"strings"
	"sync"
	"time"
)

type PamFakerEngine struct {
	mu         sync.RWMutex
	running    bool
	stopCh     chan struct{}
	injects    int64
	lastInject time.Time
}

var GlobalPamFaker *PamFakerEngine

func InitPamFakerEngine() *PamFakerEngine {
	p := &PamFakerEngine{stopCh: make(chan struct{})}
	GlobalPamFaker = p
	return p
}

func (pf *PamFakerEngine) Start() {
	pf.mu.Lock()
	defer pf.mu.Unlock()
	if pf.running {
		return
	}
	pf.running = true
}

func (pf *PamFakerEngine) Stop() {
	close(pf.stopCh)
	pf.mu.Lock()
	pf.running = false
	pf.mu.Unlock()
}

func (pf *PamFakerEngine) WriteFakePamConfig(path string) {
	config := `# PAM configuration for sshd
auth     required     pam_securetty.so
auth     requisite    pam_nologin.so
auth     requisite    pam_unix.so nullok try_first_pass
auth     required     pam_env.so
auth     required     pam_mail.so
account  requisite    pam_unix.so
account  required     pam_time.so
password requisite    pam_unix.so try_first_pass sha512
session  required     pam_unix.so
session  required     pam_limits.so
session  optional     pam_motd.so
session  optional     pam_mail.so
`
	os.WriteFile(path, []byte(config), 0644)
	pf.logInject()
}

func (pf *PamFakerEngine) WriteFakePamSystem(path string) {
	config := `# PAM system configuration
auth     sufficient   pam_unix.so nullok try_first_pass
auth     requisite    pam_succeed_if.so uid >= 1000 quiet_success
auth     required     pam_deny.so

account  required     pam_unix.so
account  sufficient   pam_localuser.so
account  sufficient   pam_succeed_if.so uid < 1000 quiet
account  required     pam_permit.so

password requisite   pam_unix.so try_first_pass sha512 shadow nullok
password sufficient  pam_deny.so

session  required     pam_unix.so
session  optional     pam_systemd.so
session  optional     pam_motd.so
`
	os.WriteFile(path, []byte(config), 0644)
	pf.logInject()
}

func (pf *PamFakerEngine) WriteFakePamSudo(path string) {
	config := `# PAM configuration for sudo
auth     sufficient   pam_unix.so nullok try_first_pass
auth     required     pam_env.so
auth     sufficient   pam_succeed_if.so uid = 0 quiet
auth     required     pam_deny.so

account  required     pam_unix.so
account  sufficient   pam_succeed_if.so uid = 0 quiet
account  required     pam_permit.so

password requisite   pam_unix.so nullok sha512

session  required     pam_unix.so
session  required     pam_limits.so
session  optional     pam_motd.so
`
	os.WriteFile(path, []byte(config), 0644)
	pf.logInject()
}

func (pf *PamFakerEngine) WriteFakeLimits(path string) {
	config := `# /etc/security/limits.conf
*               soft    core            0
*               hard    core            0
*               soft    nproc           65535
*               hard    nproc           65535
*               soft    nofile          65535
*               hard    nofile          65535
*               soft    memlock         unlimited
*               hard    memlock         unlimited
root            soft    nproc           unlimited
root            hard    nproc           unlimited
@admin          soft    nproc           65535
@admin          hard    nproc           65535
`
	os.WriteFile(path, []byte(config), 0644)
	pf.logInject()
}

func (pf *PamFakerEngine) WriteFakeNsswitch(path string) {
	config := `# /etc/nsswitch.conf
passwd:         files systemd
group:          files systemd
shadow:         files
gshadow:        files

hosts:          files dns mdns4_minimal [NOTFOUND=return]
networks:       files

protocols:      files
services:       files
ethers:         files
rpc:            files

netgroup:       nis
`
	os.WriteFile(path, []byte(config), 0644)
	pf.logInject()
}

func (pf *PamFakerEngine) WriteFakeLoginDefs(path string) {
	config := `# /etc/login.defs
MAIL_DIR        /var/mail
FAILLOG_ENAB            yes
LOG_UNKFAIL_ENAB        no
LOG_OK_LOGINS           no
SYSLOG_SU_ENAB          yes
SYSLOG_SG_ENAB          yes
FTMP_FILE       /var/log/btmp
SU_NAME         su
SU_WHEEL_ONLY   no
HUSHLOGIN_FILE  .hushlogin
ENV_SUPATH      PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ENV_PATH        PATH=/usr/local/bin:/usr/bin:/bin
TTYGROUPPROG    /usr/sbin/ttygroup
PASS_MAX_DAYS   99999
PASS_MIN_DAYS   0
PASS_MIN_LEN    5
PASS_WARN_AGE   7
UID_MIN                  1000
UID_MAX                 60000
GID_MIN                  1000
GID_MAX                 60000
LOGIN_TIMEOUT           60
CHFN_RESTRICT           rwh
DEFAULT_HOME            yes
USERGROUPS_ENAB         yes
FAKE_SHELL /bin/bash
`
	os.WriteFile(path, []byte(config), 0644)
	pf.logInject()
}

func (pf *PamFakerEngine) WriteFakeSulog(path string) {
	var lines []string
	now := time.Now()

	for i := 0; i < 10; i++ {
		t := now.Add(-time.Duration(i) * time.Hour)
		user := fmt.Sprintf("user%d", 1000+rand.Intn(10))
		lines = append(lines, fmt.Sprintf("SU %s %s - %s %s",
			t.Format("Jan _2 15:04"), user, "pts/"+fmt.Sprint(rand.Intn(10)), "root"))
	}

	content := strings.Join(lines, "\n") + "\n"
	os.WriteFile(path, []byte(content), 0644)
	pf.logInject()
}

func (pf *PamFakerEngine) logInject() {
	pf.mu.Lock()
	pf.injects++
	pf.lastInject = time.Now()
	pf.mu.Unlock()
}

func (pf *PamFakerEngine) GetStats() map[string]interface{} {
	pf.mu.RLock()
	defer pf.mu.RUnlock()
	return map[string]interface{}{
		"running":     pf.running,
		"injects":     pf.injects,
		"last_inject": pf.lastInject,
	}
}
