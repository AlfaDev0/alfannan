package core

import (
	"fmt"
	"strings"
)

const (
	Reset     = "\033[0m"
	Bold      = "\033[1m"
	Dim       = "\033[2m"
	Italic    = "\033[3m"
	Underline = "\033[4m"
	Blink     = "\033[5m"
	Reverse   = "\033[7m"
	Hidden    = "\033[8m"
	Strike    = "\033[9m"

	Black   = "\033[30m"
	Red     = "\033[31m"
	Green   = "\033[32m"
	Yellow  = "\033[33m"
	Blue    = "\033[34m"
	Magenta = "\033[35m"
	Cyan    = "\033[36m"
	White   = "\033[37m"

	BrightBlack   = "\033[90m"
	BrightRed     = "\033[91m"
	BrightGreen   = "\033[92m"
	BrightYellow  = "\033[93m"
	BrightBlue    = "\033[94m"
	BrightMagenta = "\033[95m"
	BrightCyan    = "\033[96m"
	BrightWhite   = "\033[97m"

	BgBlack   = "\033[40m"
	BgRed     = "\033[41m"
	BgGreen   = "\033[42m"
	BgYellow  = "\033[43m"
	BgBlue    = "\033[44m"
	BgMagenta = "\033[45m"
	BgCyan    = "\033[46m"
	BgWhite   = "\033[47m"

	BgBrightBlack = "\033[100m"
	BgBrightRed   = "\033[101m"
)

var (
	RedTeam = map[string]string{
		"blood":       "\033[38;5;196m",
		"dark_blood":  "\033[38;5;52m",
		"crimson":     "\033[38;5;160m",
		"bright_red":  "\033[38;5;197m",
		"gold":        "\033[38;5;220m",
		"silver":      "\033[38;5;250m",
		"matrix":      "\033[38;5;46m",
		"neon_cyan":   "\033[38;5;51m",
		"neon_pink":   "\033[38;5;201m",
		"neon_purple": "\033[38;5;129m",
		"dark_gray":   "\033[38;5;236m",
		"steel":       "\033[38;5;244m",
		"orange":      "\033[38;5;214m",
		"amber":       "\033[38;5;172m",
		"shadow":      "\033[38;5;235m",
		"phantom":     "\033[38;5;239m",
	}
	BoldRed     = Bold + Red
	BoldGreen   = Bold + Green
	BoldGold    = Bold + RedTeam["gold"]
	BoldBlood   = Bold + RedTeam["blood"]
	BoldCrimson = Bold + RedTeam["crimson"]
	BoldCyan    = Bold + Cyan
	BoldWhite   = Bold + White
	BoldYellow  = Bold + Yellow

	SMBullet     = RedTeam["blood"] + "►" + Reset
	SMBulletOk   = Green + "✓" + Reset
	SMBulletWarn = Yellow + "⚠" + Reset
	SMBulletErr  = BoldRed + "✘" + Reset
	SMBulletInfo = Cyan + "ℹ" + Reset
	SMBulletRed  = Bold + RedTeam["crimson"] + "◆" + Reset
	SMBulletGold = Bold + RedTeam["gold"] + "⬥" + Reset

	SMBracket   = RedTeam["dark_gray"] + "[" + Reset
	SMBracketR  = RedTeam["dark_gray"] + "]" + Reset
	SMSeparator = RedTeam["dark_gray"] + "|" + Reset
)

var BoxTopLeft = RedTeam["dark_gray"] + "╔" + Reset
var BoxTopRight = RedTeam["dark_gray"] + "╗" + Reset
var BoxBottomLeft = RedTeam["dark_gray"] + "╚" + Reset
var BoxBottomRight = RedTeam["dark_gray"] + "╝" + Reset
var BoxH = RedTeam["dark_gray"] + "═" + Reset
var BoxV = RedTeam["dark_gray"] + "║" + Reset
var BoxT = RedTeam["dark_gray"] + "╠" + Reset
var BoxX = RedTeam["dark_gray"] + "╬" + Reset

func RT(s string, color string) string {
	return color + s + Reset
}

func GradientText(text string, colors ...string) string {
	result := ""
	for i, ch := range text {
		c := colors[i%len(colors)]
		result += c + string(ch) + Reset
	}
	return result
}

func BloodDrip(text string) string {
	colors := []string{
		RedTeam["blood"],
		RedTeam["crimson"],
		RedTeam["dark_blood"],
		RedTeam["bright_red"],
		RedTeam["crimson"],
		RedTeam["blood"],
		RedTeam["dark_blood"],
	}
	return GradientText(text, colors...)
}

func RTHeader(title string) string {
	line := RedTeam["dark_gray"] + strings.Repeat("━", 50) + Reset
	return fmt.Sprintf("\n  %s\n  %s%s %s %s%s\n  %s\n",
		line,
		RedTeam["blood"], Bold, title, Reset, RedTeam["blood"],
		line)
}

func RTCheck(label string, ok bool, detail string) string {
	if ok {
		return fmt.Sprintf("  %s %s%s%s %s", Green+"✓"+Reset, Bold, label, Reset, BrightBlack+detail+Reset)
	}
	return fmt.Sprintf("  %s %s%s%s %s", Red+"✗"+Reset, Bold, label, Reset, BrightBlack+detail+Reset)
}

func RTBadge(severity string) string {
	badges := map[string]string{
		"critical": Bold + Red + "CRITICAL" + Reset,
		"high":     Bold + RedTeam["orange"] + "HIGH" + Reset,
		"medium":   Bold + Yellow + "MEDIUM" + Reset,
		"low":      Bold + Blue + "LOW" + Reset,
		"info":     Bold + Cyan + "INFO" + Reset,
	}
	if b, ok := badges[severity]; ok {
		return b
	}
	return Bold + White + severity + Reset
}

func RTProgress(phase string, current, total int) string {
	pct := 0
	if total > 0 {
		pct = current * 100 / total
	}
	barLen := 20
	filled := current * barLen / total
	if filled > barLen {
		filled = barLen
	}
	bar := ""
	for i := 0; i < barLen; i++ {
		if i < filled {
			bar += RedTeam["blood"] + "█" + Reset
		} else {
			bar += RedTeam["dark_gray"] + "░" + Reset
		}
	}
	return fmt.Sprintf("\r  %s %s %s%3d%%%s %s%d/%d%s",
		RedTeam["crimson"]+"▶"+Reset,
		phase,
		RedTeam["gold"], pct, Reset,
		BrightBlack, current, total, Reset)
}
