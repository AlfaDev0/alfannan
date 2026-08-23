package report

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

type RemediationStatus string

const (
	StatusOpen       RemediationStatus = "OPEN"
	StatusInProgress RemediationStatus = "IN_PROGRESS"
	StatusResolved   RemediationStatus = "RESOLVED"
	StatusAccepted   RemediationStatus = "ACCEPTED"
	StatusClosed     RemediationStatus = "CLOSED"
)

type RemediationSeverity string

const (
	SevCritical RemediationSeverity = "Critical"
	SevHigh     RemediationSeverity = "High"
	SevMedium   RemediationSeverity = "Medium"
	SevLow      RemediationSeverity = "Low"
)

type RemediationTicket struct {
	ID           string
	Title        string
	Description  string
	Severity     RemediationSeverity
	Status       RemediationStatus
	Assignee     string
	Department   string
	Source       string
	Target       string
	CreatedAt    time.Time
	UpdatedAt    time.Time
	DueDate      time.Time
	ResolvedAt   *time.Time
	Notes        []RemediationNote
	References   []string
	Category     string
	ComplianceRef string
}

type RemediationNote struct {
	Author    string
	Content   string
	Timestamp time.Time
}

type RemediationTracker struct {
	mu       sync.Mutex
	tickets  map[string]*RemediationTicket
	counter  int
	Keywords []string
}

var GlobalRemediation *RemediationTracker

func init() {
	GlobalRemediation = NewRemediationTracker()
}

func NewRemediationTracker() *RemediationTracker {
	return &RemediationTracker{
		tickets: make(map[string]*RemediationTicket),
		Keywords: []string{"patch", "update", "configure", "implement", "disable",
			"enable", "restrict", "remove", "upgrade", "migrate"},
	}
}

func (rt *RemediationTracker) CreateTicket(title, description string, severity RemediationSeverity, source, target string) *RemediationTicket {
	rt.mu.Lock()
	defer rt.mu.Unlock()

	rt.counter++
	id := fmt.Sprintf("ALF-%s-%04d", time.Now().Format("20060102"), rt.counter)

	ticket := &RemediationTicket{
		ID:          id,
		Title:       title,
		Description: description,
		Severity:    severity,
		Status:      StatusOpen,
		Assignee:    "Unassigned",
		Department:  "Security",
		Source:      source,
		Target:      target,
		CreatedAt:   time.Now(),
		UpdatedAt:   time.Now(),
	}

	dueMap := map[RemediationSeverity]time.Duration{
		SevCritical: 7 * 24 * time.Hour,
		SevHigh:     30 * 24 * time.Hour,
		SevMedium:   90 * 24 * time.Hour,
		SevLow:      180 * 24 * time.Hour,
	}
	if due, ok := dueMap[severity]; ok {
		ticket.DueDate = time.Now().Add(due)
	}

	rt.tickets[id] = ticket
	return ticket
}

func (rt *RemediationTracker) GetTicket(id string) *RemediationTicket {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.tickets[id]
}

func (rt *RemediationTracker) UpdateStatus(id string, status RemediationStatus, assignee string) error {
	rt.mu.Lock()
	defer rt.mu.Unlock()

	t, ok := rt.tickets[id]
	if !ok {
		return fmt.Errorf("ticket %s not found", id)
	}

	t.Status = status
	t.UpdatedAt = time.Now()
	if assignee != "" {
		t.Assignee = assignee
	}
	if status == StatusResolved {
		now := time.Now()
		t.ResolvedAt = &now
	}
	return nil
}

func (rt *RemediationTracker) AddNote(id, author, content string) error {
	rt.mu.Lock()
	defer rt.mu.Unlock()

	t, ok := rt.tickets[id]
	if !ok {
		return fmt.Errorf("ticket %s not found", id)
	}

	t.Notes = append(t.Notes, RemediationNote{
		Author:    author,
		Content:   content,
		Timestamp: time.Now(),
	})
	t.UpdatedAt = time.Now()
	return nil
}

func (rt *RemediationTracker) FindVulnID(vulnType string) string {
	rt.mu.Lock()
	defer rt.mu.Unlock()

	for _, t := range rt.tickets {
		if strings.Contains(t.Title, vulnType) || strings.Contains(t.Description, vulnType) {
			return t.ID
		}
	}
	return ""
}

func (rt *RemediationTracker) CreateFromVuln(v VulnEntry, target string) *RemediationTicket {
	return rt.CreateTicket(v.Type, v.Detail,
		map[string]RemediationSeverity{
			"Critical": SevCritical, "High": SevHigh,
			"Medium": SevMedium, "Low": SevLow,
		}[v.Severity],
		"scan", target)
}

func (rt *RemediationTracker) ListByStatus(status RemediationStatus) []*RemediationTicket {
	rt.mu.Lock()
	defer rt.mu.Unlock()

	result := make([]*RemediationTicket, 0)
	for _, t := range rt.tickets {
		if t.Status == status {
			result = append(result, t)
		}
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].CreatedAt.After(result[j].CreatedAt)
	})
	return result
}

func (rt *RemediationTracker) ListBySeverity(severity RemediationSeverity) []*RemediationTicket {
	rt.mu.Lock()
	defer rt.mu.Unlock()

	result := make([]*RemediationTicket, 0)
	for _, t := range rt.tickets {
		if t.Severity == severity {
			result = append(result, t)
		}
	}
	return result
}

func (rt *RemediationTracker) ListOverdue() []*RemediationTicket {
	rt.mu.Lock()
	defer rt.mu.Unlock()

	result := make([]*RemediationTicket, 0)
	now := time.Now()
	for _, t := range rt.tickets {
		if !t.DueDate.IsZero() && now.After(t.DueDate) && t.Status != StatusClosed && t.Status != StatusResolved {
			result = append(result, t)
		}
	}
	return result
}

func (rt *RemediationTracker) Summary() string {
	rt.mu.Lock()
	defer rt.mu.Unlock()

	var sb strings.Builder
	sb.WriteString("\n  " + BoldCyan + "═══ Remediation Tracking Summary ═══" + Reset + "\n\n")

	statusCount := map[RemediationStatus]int{}
	sevCount := map[RemediationSeverity]int{}
	overdue := 0
	now := time.Now()

	for _, t := range rt.tickets {
		statusCount[t.Status]++
		sevCount[t.Severity]++
		if !t.DueDate.IsZero() && now.After(t.DueDate) && t.Status != StatusClosed && t.Status != StatusResolved {
			overdue++
		}
	}

	sb.WriteString(fmt.Sprintf("  %sTotal Tickets:%s %d\n", Bold, Reset, len(rt.tickets)))
	sb.WriteString(fmt.Sprintf("  %sOpen:%s %d  %sIn Progress:%s %d  %sResolved:%s %d  %sClosed:%s %d\n",
		Red, Reset, statusCount[StatusOpen],
		Yellow, Reset, statusCount[StatusInProgress],
		Green, Reset, statusCount[StatusResolved],
		BrightBlack, Reset, statusCount[StatusClosed]))
	sb.WriteString(fmt.Sprintf("  %sOverdue:%s %d\n\n", Red, Reset, overdue))

	sb.WriteString(fmt.Sprintf("  %sSeverity Breakdown:%s\n", Bold, Reset))
	for _, sev := range []RemediationSeverity{SevCritical, SevHigh, SevMedium, SevLow} {
		color := map[RemediationSeverity]string{
			SevCritical: Red, SevHigh: Yellow,
			SevMedium: BrightBlack, SevLow: BrightBlack,
		}[sev]
		sb.WriteString(fmt.Sprintf("    %s%s:%s %d\n", color, sev, Reset, sevCount[sev]))
	}

	sb.WriteString("\n")
	return sb.String()
}

func (rt *RemediationTracker) ReportByDepartment() string {
	rt.mu.Lock()
	defer rt.mu.Unlock()

	depts := map[string]int{}
	for _, t := range rt.tickets {
		if t.Status != StatusClosed && t.Status != StatusResolved {
			depts[t.Department]++
		}
	}

	var sb strings.Builder
	sb.WriteString("\n  " + Bold + "Open Tickets by Department:" + Reset + "\n")
	for d, c := range depts {
		sb.WriteString(fmt.Sprintf("    %-20s %d\n", d, c))
	}
	return sb.String()
}

var (
	BoldCyan    = "\033[1;36m"
	Bold        = "\033[1m"
	Reset       = "\033[0m"
	Red         = "\033[31m"
	Green       = "\033[32m"
	Yellow      = "\033[33m"
	BrightBlack = "\033[90m"
)
