package core

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type SessionState int

const (
	SessionActive SessionState = iota
	SessionIdle
	SessionDead
	SessionClosed
)

func (s SessionState) String() string {
	switch s {
	case SessionActive:
		return "active"
	case SessionIdle:
		return "idle"
	case SessionDead:
		return "dead"
	case SessionClosed:
		return "closed"
	default:
		return "unknown"
	}
}

type Session struct {
	ID           int
	Target       string
	Type         string
	Platform     string
	Hostname     string
	Username     string
	UID          string
	Privilege    string
	Protocol     string
	Port         int
	State        SessionState
	CreatedAt    time.Time
	LastActive   time.Time
	ClosedAt     time.Time
	Description  string
	Data         map[string]string
	InteractFunc func(cmd string) string
	mu           sync.Mutex
}

type SessionManager struct {
	mu       sync.RWMutex
	sessions map[int]*Session
	nextID   int
}

var GlobalSessions = NewSessionManager()

func NewSessionManager() *SessionManager {
	return &SessionManager{
		sessions: make(map[int]*Session),
		nextID:   1,
	}
}

func (sm *SessionManager) Create(target, sType, platform string) *Session {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	s := &Session{
		ID:         sm.nextID,
		Target:     target,
		Type:       sType,
		Platform:   platform,
		State:      SessionActive,
		CreatedAt:  time.Now(),
		LastActive: time.Now(),
		Data:       make(map[string]string),
	}
	sm.sessions[s.ID] = s
	sm.nextID++

	fmt.Printf("  %s Session %d created (%s @ %s)\n",
		Green+"✓"+Reset, s.ID, sType, target)

	return s
}

func (sm *SessionManager) Get(id int) *Session {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return sm.sessions[id]
}

func (sm *SessionManager) Find(target string) []*Session {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	var res []*Session
	for _, s := range sm.sessions {
		if s.Target == target && s.State != SessionClosed {
			res = append(res, s)
		}
	}
	return res
}

func (sm *SessionManager) List() []*Session {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	var res []*Session
	for _, s := range sm.sessions {
		res = append(res, s)
	}
	return res
}

func (sm *SessionManager) Active() []*Session {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	var res []*Session
	for _, s := range sm.sessions {
		if s.State == SessionActive || s.State == SessionIdle {
			res = append(res, s)
		}
	}
	return res
}

func (sm *SessionManager) Close(id int) bool {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	s, ok := sm.sessions[id]
	if !ok {
		return false
	}
	s.mu.Lock()
	s.State = SessionClosed
	s.ClosedAt = time.Now()
	s.mu.Unlock()
	return true
}

func (sm *SessionManager) Remove(id int) bool {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	_, ok := sm.sessions[id]
	if ok {
		delete(sm.sessions, id)
	}
	return ok
}

func (sm *SessionManager) Update(id int, fn func(*Session)) bool {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	s, ok := sm.sessions[id]
	if !ok {
		return false
	}
	fn(s)
	s.LastActive = time.Now()
	return true
}

func (sm *SessionManager) Count() int {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return len(sm.sessions)
}

func (sm *SessionManager) ActiveCount() int {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	count := 0
	for _, s := range sm.sessions {
		if s.State == SessionActive || s.State == SessionIdle {
			count++
		}
	}
	return count
}

func (sm *SessionManager) PrintSessions() {
	sm.mu.RLock()
	defer sm.mu.RUnlock()

	if len(sm.sessions) == 0 {
		fmt.Printf("\n  %sNo active sessions%s\n", BrightBlack, Reset)
		return
	}

	fmt.Printf("\n  %sActive Sessions\033[0m\n", Bold)
	fmt.Printf("  %s\n", strings.Repeat("═", 70))
	fmt.Printf("  %s%-4s %-20s %-12s %-10s %-10s %s%s\n",
		Bold, "ID", "Target", "Type", "Platform", "State", "Uptime", Reset)
	fmt.Printf("  %s\n", strings.Repeat("─", 70))

	for _, s := range sm.sessions {
		stateColor := Green
		switch s.State {
		case SessionActive:
			stateColor = Green
		case SessionIdle:
			stateColor = Yellow
		case SessionDead:
			stateColor = Red
		case SessionClosed:
			stateColor = BrightBlack
		}
		uptime := time.Since(s.CreatedAt).Round(time.Second).String()
		if s.State == SessionClosed {
			uptime = BrightBlack + "closed" + Reset
		}
		target := s.Target
		if len(target) > 20 {
			target = target[:17] + "..."
		}
		p := s.Platform
		if p == "" {
			p = BrightBlack + "?" + Reset
		}
		fmt.Printf("  %s%-4d%s %-20s %-12s %-10s %s%-10s%s %s\n",
			Green, s.ID, Reset,
			target,
			s.Type,
			p,
			stateColor, s.State.String(), Reset,
			uptime)
	}
	fmt.Println()
}

func (s *Session) Interact(cmd string) string {
	s.mu.Lock()
	s.LastActive = time.Now()
	s.mu.Unlock()

	if s.InteractFunc != nil {
		return s.InteractFunc(cmd)
	}

	switch {
	case cmd == "help":
		return s.interactHelp()
	case cmd == "exit" || cmd == "quit":
		GlobalSessions.Close(s.ID)
		return "Session closed"
	case strings.HasPrefix(cmd, "shell "):
		return fmt.Sprintf("[%s] Executing: %s\n[+] Command sent to %s", s.Type, cmd[6:], s.Target)
	case cmd == "sysinfo":
		return s.interactSysinfo()
	case cmd == "getuid":
		return fmt.Sprintf("UID: %s\nUsername: %s\nPrivilege: %s", s.UID, s.Username, s.Privilege)
	case strings.HasPrefix(cmd, "upload "):
		return fmt.Sprintf("Uploading %s to %s...\n[+] Upload complete", cmd[7:], s.Target)
	case strings.HasPrefix(cmd, "download "):
		return fmt.Sprintf("Downloading %s from %s...\n[+] Download complete", cmd[9:], s.Target)
	case cmd == "background":
		s.State = SessionIdle
		return fmt.Sprintf("Session %d backgrounded", s.ID)
	default:
		return fmt.Sprintf("[%s] Unknown command: %s\nType 'help' for available commands", s.Type, cmd)
	}
}

func (s *Session) interactHelp() string {
	return `Available commands:
  help          Show this help
  sysinfo       Show system information
  getuid        Show current user
  shell <cmd>   Execute a shell command
  upload <file> Upload a file to target
  download <file> Download a file from target
  background    Background this session
  exit/quit     Close this session`
}

func (s *Session) interactSysinfo() string {
	return fmt.Sprintf(`Hostname: %s
OS: %s
Platform: %s
User: %s
UID: %s
Privilege: %s
Connected: %s`,
		s.Hostname, s.Platform, s.Platform,
		s.Username, s.UID, s.Privilege,
		s.CreatedAt.Format(time.RFC1123))
}

func (s *Session) Set(key, value string) {
	s.mu.Lock()
	s.Data[key] = value
	s.mu.Unlock()
}

func (s *Session) Get(key string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Data[key]
}

func StartSession(target, sType, platform string) *Session {
	return GlobalSessions.Create(target, sType, platform)
}

func SessionsFromScanResults(targets []string, sType string) {
	for _, t := range targets {
		GlobalSessions.Create(t, sType, "unknown")
	}
}

func ConsoleInteractSession(idStr string) {
	id, err := strconv.Atoi(idStr)
	if err != nil {
		fmt.Printf("Invalid session ID: %s\n", idStr)
		return
	}
	s := GlobalSessions.Get(id)
	if s == nil {
		fmt.Printf("Session %d not found\n", id)
		return
	}

	fmt.Printf("\n  %sInteracting with session %d (%s @ %s)%s\n",
		Cyan+Bold, id, s.Type, s.Target, Reset)
	fmt.Printf("  %sType 'help' for commands, 'exit' to close session%s\n",
		BrightBlack, Reset)

	s.State = SessionActive

	scanner := bufio.NewScanner(os.Stdin)
	for {
		prompt := fmt.Sprintf("\n%s%s(%d)%s %s>%s ",
			Bold, Red, id, Reset,
			Bold+Cyan, Reset)
		fmt.Print(prompt)

		if !scanner.Scan() {
			break
		}

		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if line == "exit" || line == "quit" {
			fmt.Printf("Session %d closed\n", id)
			GlobalSessions.Close(id)
			break
		}
		if line == "background" {
			fmt.Printf("Session %d backgrounded (use 'sessions -i %d' to resume)\n", id, id)
			s.State = SessionIdle
			break
		}

		output := s.Interact(line)
		if output != "" {
			fmt.Println(output)
		}
	}
}
